"""HTTP-клиент ModalCloud Vault API с подписью запросов по протоколу v2."""

from __future__ import annotations

import base64
import hashlib
import hmac
import math
import secrets
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Callable, Optional
from urllib.parse import quote, unquote, urlsplit

import httpx

AUTH_LABEL = "modalcloud-auth-v2"
AUTH_SCHEME = "ModalCloud"
AUTH_VERSION = "v2"
AUTH_ITERATIONS = 600_000
AUTH_NONCE_BYTES = 16

SINGLE_UPLOAD_LIMIT = 8 * 1024 * 1024
UPLOAD_CHUNK_SIZE = 8 * 1024 * 1024
RETRYABLE_STATUS_CODES = (408, 429, 500, 502, 503, 504)


class ModalApiError(RuntimeError):
    """Ошибка взаимодействия с сервером ModalCloud."""

    def __init__(self, message: str, status_code: Optional[int] = None):
        super().__init__(message)
        self.status_code = status_code


class UnauthorizedError(ModalApiError):
    """Неверный мастер-пароль или отклонённая подпись."""


class CancelledError(RuntimeError):
    """Операция отменена (например, при отсоединении диска)."""


@dataclass(slots=True)
class RemoteFile:
    """Метаданные файла на сервере ModalCloud."""

    path: str
    name: str
    size: int
    modified: int
    scope: str = "master"
    locked: bool = False


@dataclass(slots=True)
class RemoteFolder:
    """Метаданные папки на сервере ModalCloud."""

    path: str
    name: str
    modified: int


def derive_auth_key(password: str, salt_b64: str, iterations: int = AUTH_ITERATIONS) -> bytes:
    """Выводит 32-байтный ключ подписи из мастер-пароля и соли хранилища."""
    salt = base64.b64decode(salt_b64)
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations, 32)


def encode_url_path(rel_path: str) -> str:
    """Percent-encoding пути файла/папки с сохранением разделителей /."""
    clean = str(rel_path or "").strip("/")
    return quote(clean, safe="/")


def _extract_detail(response: httpx.Response) -> str:
    try:
        data = response.json()
        if isinstance(data, dict) and data.get("detail"):
            return str(data["detail"])
    except Exception:
        pass
    return f"HTTP {response.status_code}"


class ModalCloudClient:
    """Потокобезопасный клиент API ModalCloud."""

    def __init__(
        self,
        base_url: str,
        timeout: float = 120.0,
        extra_headers: Optional[dict[str, str]] = None,
    ):
        self.base_url = self._normalize_base_url(base_url)
        self._lock = threading.Lock()
        self._client = httpx.Client(
            base_url=self.base_url,
            timeout=httpx.Timeout(timeout, connect=30.0),
            limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
            headers=dict(extra_headers or {}),
            follow_redirects=True,
        )
        self._auth_key: Optional[bytes] = None
        self._label: str = AUTH_LABEL
        self._iterations: int = AUTH_ITERATIONS
        self._server_offset: float = 0.0
        self.salt_b64: Optional[str] = None
        self.key_id: Optional[str] = None
        self.retry_base_delay: float = 1.5
        self.retry_max_delay: float = 15.0
        self.max_network_retries: Optional[int] = None

    @staticmethod
    def _normalize_base_url(url: str) -> str:
        raw = (url or "").strip().rstrip("/")
        if not raw:
            raise ValueError("Не указан URL сервера ModalCloud.")
        if not raw.startswith(("http://", "https://")):
            raw = "https://" + raw
        return raw

    def close(self) -> None:
        self._client.close()

    def clear_credentials(self) -> None:
        """Стирает ключ подписи из памяти (используется при отсоединении диска)."""
        with self._lock:
            self._auth_key = None

    def get_auth_status(self) -> dict:
        """Читает публичный статус хранилища и синхронизирует поправку времени."""
        try:
            resp = self._client.get("/api/auth/status")
        except httpx.HTTPError as exc:
            raise ModalApiError(f"Нет связи с сервером: {exc}") from exc
        if resp.status_code != 200:
            raise ModalApiError(_extract_detail(resp), resp.status_code)
        data = resp.json()
        server_time = data.get("server_time")
        if isinstance(server_time, (int, float)):
            self._server_offset = float(server_time) - time.time()
        if data.get("label"):
            self._label = str(data["label"])
        if data.get("iterations"):
            self._iterations = int(data["iterations"])
        self.salt_b64 = data.get("salt")
        self.key_id = data.get("key_id")
        return data

    def init_vault(self, password: str, setup_code: str) -> dict:
        """Первичная инициализация нового хранилища ModalCloud."""
        if not password:
            raise UnauthorizedError("Введите мастер-пароль.", 401)
        code = (setup_code or "").strip()
        if not code:
            raise ModalApiError("Введите код первичной настройки (setup code).", 400)

        status = self.get_auth_status()
        if status.get("initialized"):
            return self.unlock(password)

        salt_b64 = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
        key = derive_auth_key(password, salt_b64, self._iterations)
        key_b64 = base64.b64encode(key).decode("ascii")

        try:
            resp = self._client.post(
                "/api/auth/init",
                json={"salt": salt_b64, "key": key_b64, "setup_code": code},
            )
        except httpx.HTTPError as exc:
            raise ModalApiError(f"Нет связи с сервером: {exc}") from exc
        if resp.status_code != 200:
            raise ModalApiError(_extract_detail(resp), resp.status_code)

        self.salt_b64 = salt_b64
        with self._lock:
            self._auth_key = key
        try:
            state = self.get_auth_state()
        except ModalApiError:
            self.clear_credentials()
            raise
        if state.get("key_id"):
            self.key_id = state["key_id"]
        return state

    def unlock(self, password: str) -> dict:
        """Проверяет мастер-пароль и сохраняет в памяти только ключ подписи."""
        if not password:
            raise UnauthorizedError("Введите мастер-пароль.", 401)
        status = self.get_auth_status()
        if not status.get("initialized") or not status.get("salt"):
            raise ModalApiError("Хранилище на сервере ещё не инициализировано.", 409)

        key = derive_auth_key(password, status["salt"], self._iterations)
        with self._lock:
            self._auth_key = key

        try:
            state = self.get_auth_state()
        except ModalApiError:
            self.clear_credentials()
            raise
        if state.get("key_id"):
            self.key_id = state["key_id"]
        return state

    def _sign_headers(self, method: str, path: str) -> dict[str, str]:
        with self._lock:
            key = self._auth_key
            label = self._label
            offset = self._server_offset
        if key is None:
            raise UnauthorizedError("Клиент не авторизован (диск отсоединён).", 401)

        stamp = int(time.time() + offset)
        nonce = secrets.token_hex(AUTH_NONCE_BYTES)
        clean_path = unquote(urlsplit(path).path or "/")
        msg = f"{label}:{stamp}:{nonce}:{method.upper()}:{clean_path}".encode("utf-8")
        sig = hmac.new(key, msg, hashlib.sha256).hexdigest()
        return {"Authorization": f"{AUTH_SCHEME} {AUTH_VERSION}:{stamp}:{nonce}:{sig}"}

    def _request(self, method: str, path: str, *, retries: int = 2, **kwargs) -> httpx.Response:
        last_exc: Optional[Exception] = None
        for attempt in range(retries + 1):
            headers = dict(kwargs.pop("headers", None) or {})
            headers.update(self._sign_headers(method, path))
            try:
                resp = self._client.request(method, path, headers=headers, **kwargs)
            except httpx.HTTPError as exc:
                last_exc = exc
                if attempt < retries:
                    time.sleep(0.7 * (attempt + 1))
                    continue
                raise ModalApiError(f"Сетевая ошибка ({method} {path}): {exc}") from exc

            if resp.status_code == 401:
                raise UnauthorizedError(_extract_detail(resp), 401)
            if resp.status_code >= 500 and attempt < retries:
                time.sleep(0.8 * (attempt + 1))
                continue
            return resp
        raise ModalApiError(f"Не удалось выполнить запрос {method} {path}: {last_exc}")

    def get_auth_state(self) -> dict:
        resp = self._request("GET", "/api/auth/state", retries=1)
        if resp.status_code != 200:
            raise ModalApiError(_extract_detail(resp), resp.status_code)
        data = resp.json()
        if data.get("key_id"):
            self.key_id = data["key_id"]
        return data

    def get_stats(self) -> dict:
        resp = self._request("GET", "/api/stats")
        if resp.status_code != 200:
            raise ModalApiError(_extract_detail(resp), resp.status_code)
        return resp.json()

    def list_dir(self, path: str = "") -> dict:
        params = {"path": path} if path else {"path": ""}
        resp = self._request("GET", "/api/files", params=params)
        if resp.status_code == 404:
            return {"folders": [], "files": [], "missing": True}
        if resp.status_code != 200:
            raise ModalApiError(_extract_detail(resp), resp.status_code)
        return resp.json()

    def list_folder_tree(self) -> list[dict]:
        resp = self._request("GET", "/api/folders/tree")
        if resp.status_code != 200:
            raise ModalApiError(_extract_detail(resp), resp.status_code)
        return resp.json().get("tree", [])

    def list_all_folders(self) -> list[str]:
        """Возвращает плоский отсортированный список всех папок на Modal (с fallback на tree)."""
        try:
            resp = self._request("GET", "/api/folders", retries=1)
            if resp.status_code == 200:
                raw_folders = resp.json().get("folders") or []
                cleaned = {str(p).strip("/") for p in raw_folders if str(p).strip("/")}
                return sorted(cleaned, key=str.lower)
        except ModalApiError:
            pass

        tree = self.list_folder_tree()
        found: set[str] = set()

        def walk(nodes: list[dict]) -> None:
            for node in nodes:
                rel = str(node.get("path") or "").strip("/")
                if rel:
                    found.add(rel)
                walk(node.get("children") or [])

        walk(tree)
        return sorted(found, key=str.lower)

    def list_remote_tree(
        self,
        cloud_base: str = "",
        max_workers: int = 6,
    ) -> tuple[dict[str, RemoteFolder], dict[str, RemoteFile]]:
        """Возвращает плоский индекс всех папок и файлов внутри cloud_base.

        Ключи словарей — пути относительно cloud_base (в облачной нотации).
        """
        base = cloud_base.strip("/")

        def rel_to_base(full_path: str) -> str:
            clean = full_path.strip("/")
            if not base:
                return clean
            if clean == base:
                return ""
            prefix = f"{base}/"
            return clean[len(prefix) :] if clean.startswith(prefix) else clean

        # Пробуем опциональный быстрый индекс на сервере, если он есть.
        try:
            fast_resp = self._request("GET", "/api/sync/tree", params={"base": base}, retries=0)
            if fast_resp.status_code == 200:
                payload = fast_resp.json()
                folders: dict[str, RemoteFolder] = {}
                for f in payload.get("folders", []):
                    full_p = str(f.get("path") or "").strip("/")
                    rel_p = rel_to_base(full_p)
                    if rel_p:
                        folders[rel_p] = RemoteFolder(
                            path=full_p,
                            name=str(f.get("name") or rel_p.split("/")[-1]),
                            modified=int(f.get("modified") or 0),
                        )
                files: dict[str, RemoteFile] = {}
                for f in payload.get("files", []):
                    full_p = str(f.get("path") or "").strip("/")
                    rel_p = rel_to_base(full_p)
                    if rel_p:
                        files[rel_p] = RemoteFile(
                            path=full_p,
                            name=str(f.get("name") or rel_p.split("/")[-1]),
                            size=int(f.get("size") or 0),
                            modified=int(f.get("modified") or 0),
                            scope=str(f.get("scope") or "master"),
                            locked=bool(f.get("locked") or f.get("scope") == "file"),
                        )
                return folders, files
        except ModalApiError:
            pass

        # Совместимый обход через /api/folders/tree + параллельные /api/files.
        tree_nodes = self.list_folder_tree()
        dirs_to_scan: list[str] = [base] if base else [""]

        def collect_dirs(nodes: list[dict]) -> None:
            for node in nodes:
                node_path = str(node.get("path") or "").strip("/")
                if not node_path:
                    continue
                if not base or node_path == base or node_path.startswith(f"{base}/"):
                    if node_path not in dirs_to_scan:
                        dirs_to_scan.append(node_path)
                collect_dirs(node.get("children") or [])

        collect_dirs(tree_nodes)

        folders_out: dict[str, RemoteFolder] = {}
        files_out: dict[str, RemoteFile] = {}

        with ThreadPoolExecutor(max_workers=max(1, min(max_workers, len(dirs_to_scan)))) as pool:
            futures = {pool.submit(self.list_dir, d): d for d in dirs_to_scan}
            for fut in as_completed(futures):
                data = fut.result()
                if data.get("missing"):
                    continue
                for folder in data.get("folders") or []:
                    full_p = str(folder.get("path") or "").strip("/")
                    rel_p = rel_to_base(full_p)
                    if rel_p:
                        folders_out[rel_p] = RemoteFolder(
                            path=full_p,
                            name=str(folder.get("name") or rel_p.split("/")[-1]),
                            modified=int(folder.get("modified") or 0),
                        )
                for file_item in data.get("files") or []:
                    full_p = str(file_item.get("path") or "").strip("/")
                    rel_p = rel_to_base(full_p)
                    if rel_p:
                        files_out[rel_p] = RemoteFile(
                            path=full_p,
                            name=str(file_item.get("name") or rel_p.split("/")[-1]),
                            size=int(file_item.get("size") or 0),
                            modified=int(file_item.get("modified") or 0),
                            scope=str(file_item.get("scope") or "master"),
                            locked=bool(file_item.get("locked") or file_item.get("scope") == "file"),
                        )

        return folders_out, files_out

    def create_folder(self, full_cloud_path: str) -> dict:
        clean = full_cloud_path.strip("/")
        if not clean:
            return {"ok": True, "path": ""}
        if "/" in clean:
            parent, name = clean.rsplit("/", 1)
        else:
            parent, name = "", clean
        resp = self._request("POST", "/api/folders", json={"name": name, "path": parent})
        if resp.status_code == 409:
            return {"ok": True, "path": clean, "existed": True}
        if resp.status_code != 200:
            raise ModalApiError(_extract_detail(resp), resp.status_code)
        return resp.json()

    def delete_folder(self, full_cloud_path: str, use_trash: bool = True) -> dict:
        clean = full_cloud_path.strip("/")
        if not clean:
            raise ValueError("Нельзя удалить корневой каталог хранилища.")
        if use_trash:
            return self.move_to_trash([clean])
        encoded = encode_url_path(clean)
        resp = self._request("DELETE", f"/api/folders/{encoded}", params={"recursive": "true"})
        if resp.status_code == 404:
            return {"ok": True, "missing": True}
        if resp.status_code != 200:
            raise ModalApiError(_extract_detail(resp), resp.status_code)
        return resp.json()

    def delete_file(self, full_cloud_path: str, use_trash: bool = True) -> dict:
        clean = full_cloud_path.strip("/")
        if use_trash:
            return self.move_to_trash([clean])
        encoded = encode_url_path(clean)
        resp = self._request("DELETE", f"/api/files/{encoded}")
        if resp.status_code == 404:
            return {"ok": True, "missing": True}
        if resp.status_code != 200:
            raise ModalApiError(_extract_detail(resp), resp.status_code)
        return resp.json()

    def move_to_trash(self, cloud_paths: list[str]) -> dict:
        clean_paths = [p.strip("/") for p in cloud_paths if p and p.strip("/")]
        if not clean_paths:
            return {"ok": True, "moved": [], "failed": []}
        resp = self._request("POST", "/api/trash", json={"paths": clean_paths})
        if resp.status_code != 200:
            raise ModalApiError(_extract_detail(resp), resp.status_code)
        return resp.json()

    def rename_item(self, full_cloud_path: str, new_name: str) -> dict:
        """Переименовывает файл или папку в той же родительской директории на сервере."""
        clean = full_cloud_path.strip("/")
        clean_name = (new_name or "").strip()
        if not clean or not clean_name:
            raise ValueError("Путь и новое имя не могут быть пустыми.")
        resp = self._request("POST", "/api/rename", json={"path": clean, "new_name": clean_name})
        if resp.status_code != 200:
            raise ModalApiError(_extract_detail(resp), resp.status_code)
        return resp.json()

    def move_item(
        self,
        source_cloud_path: str,
        destination_folder: str = "",
        new_name: Optional[str] = None,
    ) -> dict:
        """Перемещает (и опционально переименовывает) файл или папку на сервере."""
        clean_src = source_cloud_path.strip("/")
        clean_dst = (destination_folder or "").strip("/")
        if not clean_src:
            raise ValueError("Исходный путь не может быть пустым.")
        payload: dict[str, object] = {
            "source": clean_src,
            "destination": clean_dst,
        }
        if new_name is not None and new_name.strip():
            payload["new_name"] = new_name.strip()
        resp = self._request("POST", "/api/move", json=payload)
        if resp.status_code != 200:
            raise ModalApiError(_extract_detail(resp), resp.status_code)
        return resp.json()

    @staticmethod
    def _sleep_cancelable(seconds: float, cancel_event: Optional[threading.Event]) -> None:
        if cancel_event is not None:
            if cancel_event.wait(seconds):
                raise CancelledError("Загрузка отменена.")
        else:
            time.sleep(seconds)

    def _retry_delay(self, attempt: int) -> float:
        factor = 2 ** min(max(0, attempt - 1), 4)
        return min(self.retry_max_delay, self.retry_base_delay * factor)

    def _refresh_time_offset_quiet(self) -> None:
        try:
            self.get_auth_status()
        except Exception:
            pass

    def get_upload_status(
        self,
        file_id: str,
        filename: str,
        folder: str = "",
        rel_dir: str = "",
    ) -> dict:
        """Запрашивает у сервера подтверждённый прогресс незавершённой чанковой загрузки."""
        params = {
            "file_id": file_id,
            "filename": filename,
        }
        if folder:
            params["folder"] = folder.strip("/")
        if rel_dir:
            params["rel_path"] = rel_dir.strip("/")
        resp = self._request("GET", "/api/upload/status", params=params, retries=0)
        if resp.status_code != 200:
            raise ModalApiError(_extract_detail(resp), resp.status_code)
        return resp.json()

    def upload_container(
        self,
        container_bytes: bytes,
        filename: str,
        folder: str = "",
        rel_dir: str = "",
        progress_cb: Optional[Callable[[int, int], None]] = None,
        cancel_event: Optional[threading.Event] = None,
        status_cb: Optional[Callable[[str], None]] = None,
    ) -> dict:
        """Загружает готовый контейнер MODALCLOUD с автодокачкой после разрыва связи."""
        if cancel_event and cancel_event.is_set():
            raise CancelledError("Загрузка отменена.")

        total_size = len(container_bytes)
        clean_folder = folder.strip("/")
        clean_rel = rel_dir.strip("/")

        if total_size <= SINGLE_UPLOAD_LIMIT:
            data = {}
            if clean_folder:
                data["folder"] = clean_folder
            if clean_rel:
                data["rel_path"] = clean_rel

            attempt = 0
            auth_refreshed = False
            while True:
                if cancel_event and cancel_event.is_set():
                    raise CancelledError("Загрузка отменена.")
                files = {"file": (filename, container_bytes, "application/octet-stream")}
                try:
                    resp = self._request("POST", "/api/upload", data=data, files=files, retries=0)
                except UnauthorizedError:
                    if not auth_refreshed:
                        auth_refreshed = True
                        self._refresh_time_offset_quiet()
                        continue
                    raise
                except ModalApiError as exc:
                    if exc.status_code is not None and exc.status_code not in RETRYABLE_STATUS_CODES:
                        raise
                    attempt += 1
                    if self.max_network_retries is not None and attempt > self.max_network_retries:
                        raise
                    if status_cb:
                        status_cb(f"Нет связи — ожидание восстановления (попытка {attempt})…")
                    self._sleep_cancelable(self._retry_delay(attempt), cancel_event)
                    self._refresh_time_offset_quiet()
                    continue

                if resp.status_code == 200:
                    if progress_cb:
                        progress_cb(total_size, total_size)
                    return resp.json()
                if resp.status_code in RETRYABLE_STATUS_CODES:
                    attempt += 1
                    if self.max_network_retries is not None and attempt > self.max_network_retries:
                        raise ModalApiError(_extract_detail(resp), resp.status_code)
                    if status_cb:
                        status_cb(f"Сервер временно недоступен — повтор (попытка {attempt})…")
                    self._sleep_cancelable(self._retry_delay(attempt), cancel_event)
                    continue
                raise ModalApiError(_extract_detail(resp), resp.status_code)

        total_chunks = math.ceil(total_size / UPLOAD_CHUNK_SIZE)
        file_id = f"{int(time.time())}_{uuid.uuid4().hex[:10]}"
        last_result: dict = {"ok": True}

        idx = 0
        attempt = 0
        auth_refreshed = False
        while idx < total_chunks:
            if cancel_event and cancel_event.is_set():
                try:
                    abort_params = {"file_id": file_id, "filename": filename, "folder": clean_folder}
                    if clean_rel:
                        abort_params["rel_path"] = clean_rel
                    self._request(
                        "DELETE",
                        "/api/upload/abort",
                        params=abort_params,
                        retries=0,
                    )
                except Exception:
                    pass
                raise CancelledError("Загрузка отменена.")

            start = idx * UPLOAD_CHUNK_SIZE
            end = min(start + UPLOAD_CHUNK_SIZE, total_size)
            chunk = container_bytes[start:end]

            form_data = {
                "file_id": file_id,
                "chunk_index": str(idx),
                "total_chunks": str(total_chunks),
                "total_size": str(total_size),
                "offset": str(start),
                "chunk_size": str(UPLOAD_CHUNK_SIZE),
            }
            if clean_folder:
                form_data["folder"] = clean_folder
            if clean_rel:
                form_data["rel_path"] = clean_rel

            files = {"file": (filename, chunk, "application/octet-stream")}
            try:
                resp = self._request("POST", "/api/upload/chunk", data=form_data, files=files, retries=0)
            except UnauthorizedError:
                if not auth_refreshed:
                    auth_refreshed = True
                    self._refresh_time_offset_quiet()
                    continue
                raise
            except ModalApiError as exc:
                if exc.status_code is not None and exc.status_code not in RETRYABLE_STATUS_CODES:
                    raise
                attempt += 1
                if self.max_network_retries is not None and attempt > self.max_network_retries:
                    raise
                if status_cb:
                    status_cb(f"Нет связи — ожидание восстановления (чанк {idx + 1}/{total_chunks}, попытка {attempt})…")
                self._sleep_cancelable(self._retry_delay(attempt), cancel_event)
                self._refresh_time_offset_quiet()
                # После восстановления связи сверяем с сервером, с какого чанка продолжать.
                try:
                    st = self.get_upload_status(file_id, filename, clean_folder, clean_rel)
                    if st.get("exists"):
                        srv_next = int(st.get("next_chunk_index", 0))
                        idx = max(0, min(total_chunks - 1, srv_next))
                    elif idx > 0:
                        idx = 0
                    if progress_cb:
                        progress_cb(min(idx * UPLOAD_CHUNK_SIZE, total_size), total_size)
                except Exception:
                    pass
                continue

            if resp.status_code == 200:
                attempt = 0
                auth_refreshed = False
                last_result = resp.json()
                if progress_cb:
                    progress_cb(end, total_size)
                idx += 1
                continue

            if resp.status_code == 409:
                # Рассинхрон смещения — синхронизируемся с сервером и продолжаем с нужного чанка.
                try:
                    st = self.get_upload_status(file_id, filename, clean_folder, clean_rel)
                    if st.get("exists"):
                        idx = max(0, min(total_chunks - 1, int(st.get("next_chunk_index", 0))))
                    else:
                        idx = 0
                    if progress_cb:
                        progress_cb(min(idx * UPLOAD_CHUNK_SIZE, total_size), total_size)
                    continue
                except Exception:
                    pass

            if resp.status_code in RETRYABLE_STATUS_CODES:
                attempt += 1
                if self.max_network_retries is not None and attempt > self.max_network_retries:
                    raise ModalApiError(_extract_detail(resp), resp.status_code)
                if status_cb:
                    status_cb(f"Сервер временно недоступен — повтор (чанк {idx + 1}/{total_chunks}, попытка {attempt})…")
                self._sleep_cancelable(self._retry_delay(attempt), cancel_event)
                continue

            raise ModalApiError(_extract_detail(resp), resp.status_code)

        return last_result

    def download_container(
        self,
        full_cloud_path: str,
        progress_cb: Optional[Callable[[int, int], None]] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> bytes:
        """Скачивает контейнер из хранилища с поддержкой отмены и прогресса."""
        if cancel_event and cancel_event.is_set():
            raise CancelledError("Скачивание отменено.")

        encoded = encode_url_path(full_cloud_path)
        path = f"/api/download/{encoded}"
        headers = self._sign_headers("GET", path)

        chunks: list[bytes] = []
        try:
            with self._client.stream("GET", path, headers=headers) as resp:
                if resp.status_code == 401:
                    raise UnauthorizedError("Сессия отклонена сервером (401).", 401)
                if resp.status_code != 200:
                    resp.read()
                    raise ModalApiError(_extract_detail(resp), resp.status_code)
                total = int(resp.headers.get("content-length") or 0)
                loaded = 0
                for part in resp.iter_bytes(chunk_size=1024 * 1024):
                    if cancel_event and cancel_event.is_set():
                        raise CancelledError("Скачивание отменено.")
                    chunks.append(part)
                    loaded += len(part)
                    if progress_cb:
                        progress_cb(loaded, total)
        except httpx.HTTPError as exc:
            raise ModalApiError(f"Ошибка скачивания {full_cloud_path}: {exc}") from exc

        return b"".join(chunks)

    # ---------- Прямой перенос Google Drive <-> Modal ----------

    def get_gdrive_config(self) -> dict:
        resp = self._request("GET", "/api/gdrive/config", retries=1)
        if resp.status_code != 200:
            raise ModalApiError(_extract_detail(resp), resp.status_code)
        return resp.json()

    def get_gdrive_container_header(self, cloud_path: str) -> dict:
        resp = self._request("GET", "/api/gdrive/container-header", params={"path": cloud_path}, retries=1)
        if resp.status_code != 200:
            raise ModalApiError(_extract_detail(resp), resp.status_code)
        return resp.json()

    def start_gdrive_import(
        self,
        mode: str,
        key_b64: str,
        salt_b64: str,
        iterations: int = 600_000,
        *,
        file_id: Optional[str] = None,
        url: Optional[str] = None,
        access_token: Optional[str] = None,
        refresh_token: Optional[str] = None,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
        target_folder: str = "",
        custom_name: Optional[str] = None,
        expected_total_bytes: Optional[int] = None,
        target_modal_token_id: Optional[str] = None,
        target_modal_token_secret: Optional[str] = None,
        target_modal_volume_name: Optional[str] = None,
        target_modal_environment: Optional[str] = None,
    ) -> dict:
        payload: dict[str, object] = {
            "mode": mode,
            "target_folder": target_folder or "",
            "key_b64": key_b64,
            "salt_b64": salt_b64,
            "iterations": iterations,
        }
        if file_id is not None:
            payload["file_id"] = file_id
        if url is not None:
            payload["url"] = url
        if access_token is not None:
            payload["access_token"] = access_token
        if refresh_token:
            payload["refresh_token"] = refresh_token
        if client_id:
            payload["client_id"] = client_id
        if client_secret:
            payload["client_secret"] = client_secret
        if custom_name is not None:
            payload["custom_name"] = custom_name
        if expected_total_bytes is not None and expected_total_bytes > 0:
            payload["expected_total_bytes"] = int(expected_total_bytes)
        if target_modal_token_id and target_modal_token_secret:
            payload["target_modal_token_id"] = target_modal_token_id
            payload["target_modal_token_secret"] = target_modal_token_secret
            if target_modal_volume_name:
                payload["target_modal_volume_name"] = target_modal_volume_name
            if target_modal_environment:
                payload["target_modal_environment"] = target_modal_environment

        resp = self._request("POST", "/api/gdrive/import", json=payload, retries=0)
        if resp.status_code != 200:
            raise ModalApiError(_extract_detail(resp), resp.status_code)
        return resp.json()

    def start_gdrive_export(
        self,
        cloud_path: str,
        key_b64: str,
        access_token: str,
        *,
        refresh_token: Optional[str] = None,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
        drive_folder_id: Optional[str] = None,
        custom_name: Optional[str] = None,
    ) -> dict:
        payload: dict[str, object] = {
            "path": cloud_path,
            "key_b64": key_b64,
            "access_token": access_token,
        }
        if refresh_token:
            payload["refresh_token"] = refresh_token
        if client_id:
            payload["client_id"] = client_id
        if client_secret:
            payload["client_secret"] = client_secret
        if drive_folder_id is not None:
            payload["drive_folder_id"] = drive_folder_id
        if custom_name is not None:
            payload["custom_name"] = custom_name

        resp = self._request("POST", "/api/gdrive/export", json=payload, retries=0)
        if resp.status_code != 200:
            raise ModalApiError(_extract_detail(resp), resp.status_code)
        return resp.json()

    def start_gdrive_export_batch(
        self,
        *,
        folders: Optional[list[str]] = None,
        files: Optional[list[str]] = None,
        password: str = "",
        file_password: str = "",
        access_token: str,
        refresh_token: Optional[str] = None,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
        drive_folder_id: Optional[str] = None,
    ) -> dict:
        """Запускает пакетный параллельный экспорт папок и файлов Modal -> Google Drive за 1 запрос."""
        payload: dict[str, object] = {
            "folders": list(folders or []),
            "files": list(files or []),
            "access_token": access_token,
        }
        if password:
            payload["password"] = password
        if file_password:
            payload["file_password"] = file_password
        if refresh_token:
            payload["refresh_token"] = refresh_token
        if client_id:
            payload["client_id"] = client_id
        if client_secret:
            payload["client_secret"] = client_secret
        if drive_folder_id is not None:
            payload["drive_folder_id"] = drive_folder_id

        resp = self._request("POST", "/api/gdrive/export-batch", json=payload, retries=0)
        if resp.status_code != 200:
            raise ModalApiError(_extract_detail(resp), resp.status_code)
        return resp.json()

    def start_gdrive_transfer(
        self,
        *,
        items: list[dict],
        src_access_token: str,
        dst_access_token: str,
        src_refresh_token: Optional[str] = None,
        src_client_id: Optional[str] = None,
        src_client_secret: Optional[str] = None,
        src_email: Optional[str] = None,
        dst_refresh_token: Optional[str] = None,
        dst_client_id: Optional[str] = None,
        dst_client_secret: Optional[str] = None,
        dst_email: Optional[str] = None,
        dst_folder_id: Optional[str] = None,
    ) -> dict:
        """Запускает гибридный прямой перенос папок и файлов Google Drive -> Google Drive."""
        payload: dict[str, object] = {
            "items": list(items or []),
            "src_access_token": src_access_token,
            "dst_access_token": dst_access_token,
        }
        if src_refresh_token:
            payload["src_refresh_token"] = src_refresh_token
        if src_client_id:
            payload["src_client_id"] = src_client_id
        if src_client_secret:
            payload["src_client_secret"] = src_client_secret
        if src_email:
            payload["src_email"] = src_email
        if dst_refresh_token:
            payload["dst_refresh_token"] = dst_refresh_token
        if dst_client_id:
            payload["dst_client_id"] = dst_client_id
        if dst_client_secret:
            payload["dst_client_secret"] = dst_client_secret
        if dst_email:
            payload["dst_email"] = dst_email
        if dst_folder_id is not None:
            payload["dst_folder_id"] = dst_folder_id

        resp = self._request("POST", "/api/gdrive/transfer", json=payload, retries=0)
        if resp.status_code != 200:
            raise ModalApiError(_extract_detail(resp), resp.status_code)
        return resp.json()

    def start_modal_import(
        self,
        source_url: str,
        source_auth_key_b64: str,
        items: list[dict],
        *,
        source_folders: Optional[list[str]] = None,
        source_auth_label: str = "modalcloud-auth-v2",
        target_folder: str = "",
        delete_source: bool = False,
        skip_existing: bool = False,
        source_remote_headers: Optional[dict[str, str]] = None,
        source_password: Optional[str] = None,
        target_key_b64: Optional[str] = None,
        target_salt_b64: Optional[str] = None,
        target_iterations: int = 600_000,
        target_modal_token_id: Optional[str] = None,
        target_modal_token_secret: Optional[str] = None,
        target_modal_volume_name: Optional[str] = None,
        target_modal_environment: Optional[str] = None,
    ) -> dict:
        payload: dict[str, object] = {
            "source_url": source_url.strip().rstrip("/"),
            "source_auth_key_b64": source_auth_key_b64,
            "source_auth_label": source_auth_label,
            "items": items,
            "target_folder": target_folder or "",
            "delete_source": bool(delete_source),
            "skip_existing": bool(skip_existing),
        }
        if source_folders:
            payload["source_folders"] = list(source_folders)
        if source_remote_headers:
            payload["source_remote_headers"] = source_remote_headers
        if source_password:
            payload["source_password"] = source_password
        if target_key_b64 and target_salt_b64:
            payload["target_key_b64"] = target_key_b64
            payload["target_salt_b64"] = target_salt_b64
            payload["target_iterations"] = int(target_iterations)
        if target_modal_token_id and target_modal_token_secret:
            payload["target_modal_token_id"] = target_modal_token_id
            payload["target_modal_token_secret"] = target_modal_token_secret
            if target_modal_volume_name:
                payload["target_modal_volume_name"] = target_modal_volume_name
            if target_modal_environment:
                payload["target_modal_environment"] = target_modal_environment

        resp = self._request("POST", "/api/modal/import", json=payload, retries=0)
        if resp.status_code != 200:
            raise ModalApiError(_extract_detail(resp), resp.status_code)
        return resp.json()

    def get_gdrive_job(self, job_id: str) -> dict:
        resp = self._request("GET", f"/api/gdrive/jobs/{job_id}", retries=1)
        if resp.status_code != 200:
            raise ModalApiError(_extract_detail(resp), resp.status_code)
        return resp.json()

    def list_gdrive_jobs(self) -> list[dict]:
        resp = self._request("GET", "/api/gdrive/jobs", retries=1)
        if resp.status_code != 200:
            raise ModalApiError(_extract_detail(resp), resp.status_code)
        data = resp.json()
        return list(data.get("jobs") or [])

    def cancel_gdrive_job(self, job_id: str) -> dict:
        resp = self._request("POST", f"/api/gdrive/jobs/{job_id}/cancel", retries=0)
        if resp.status_code != 200:
            raise ModalApiError(_extract_detail(resp), resp.status_code)
        return resp.json()

    def delete_gdrive_job(self, job_id: str) -> dict:
        resp = self._request("DELETE", f"/api/gdrive/jobs/{job_id}", retries=0)
        if resp.status_code != 200:
            raise ModalApiError(_extract_detail(resp), resp.status_code)
        return resp.json()

    def clear_gdrive_jobs(self, statuses: Optional[list[str]] = None) -> dict:
        payload = {"statuses": statuses} if statuses else {}
        resp = self._request("POST", "/api/gdrive/jobs/clear", json=payload, retries=0)
        if resp.status_code != 200:
            raise ModalApiError(_extract_detail(resp), resp.status_code)
        return resp.json()
