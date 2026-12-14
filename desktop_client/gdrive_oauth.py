"""Настольная OAuth 2.0 (PKCE + loopback) авторизация и листинг Google Drive.

Поддерживает несколько аккаунтов Google (переключение между разными Google Дисками),
хранение refresh_token под защитой Windows DPAPI и автоматическое обновление
access_token. Сами файлы в этом модуле никогда не скачиваются и не загружаются —
весь файловый трафик идёт напрямую между серверами Google Drive и Modal.
"""

from __future__ import annotations

import base64
import hashlib
import html
import json
import os
import secrets
import time
import webbrowser
from collections import deque
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import parse_qs, urlencode, urlparse

import httpx

from .state_db import default_app_dir
from .windows_integration import IS_WINDOWS, dpapi_decrypt, dpapi_encrypt

GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GDRIVE_FILES_URL = "https://www.googleapis.com/drive/v3/files"
GDRIVE_ABOUT_URL = "https://www.googleapis.com/drive/v3/about"
GDRIVE_SCOPE = "https://www.googleapis.com/auth/drive"
GDRIVE_FOLDER_MIME = "application/vnd.google-apps.folder"
GDRIVE_SHORTCUT_MIME = "application/vnd.google-apps.shortcut"


def is_drive_shortcut(item: dict[str, Any]) -> bool:
    """Возвращает True, если элемент Google Drive является ярлыком."""
    return str(item.get("mimeType") or "") == GDRIVE_SHORTCUT_MIME


def is_drive_folder(item: dict[str, Any]) -> bool:
    """Возвращает True для папки или ярлыка, указывающего на папку."""
    mime = str(item.get("mimeType") or "")
    if mime == GDRIVE_FOLDER_MIME:
        return True
    if mime == GDRIVE_SHORTCUT_MIME:
        details = item.get("shortcutDetails") or {}
        if not isinstance(details, dict):
            return False
        target_id = str(details.get("targetId") or "").strip()
        target_mime = str(details.get("targetMimeType") or "").strip()
        return bool(target_id and target_mime == GDRIVE_FOLDER_MIME)
    return False


def effective_drive_id(item: dict[str, Any]) -> str:
    """Возвращает целевой ID для ярлыка (если задан) или собственный ID элемента."""
    if is_drive_shortcut(item):
        details = item.get("shortcutDetails") or {}
        if isinstance(details, dict):
            target_id = str(details.get("targetId") or "").strip()
            if target_id:
                return target_id
    return str(item.get("id") or "").strip()


def effective_drive_mime(item: dict[str, Any]) -> str:
    """Возвращает целевой mimeType для ярлыка (если задан) или собственный mimeType."""
    if is_drive_shortcut(item):
        details = item.get("shortcutDetails") or {}
        if isinstance(details, dict):
            target_mime = str(details.get("targetMimeType") or "").strip()
            if target_mime:
                return target_mime
    return str(item.get("mimeType") or "").strip()


def gdrive_settings_path() -> Path:
    return default_app_dir() / "gdrive_settings.json"


def _protect_secret(value: str) -> str:
    if not value:
        return ""
    if IS_WINDOWS:
        try:
            return dpapi_encrypt(value)
        except Exception:
            pass
    return "b64:" + base64.b64encode(value.encode("utf-8")).decode("ascii")


def _unprotect_secret(token: str) -> str:
    if not token:
        return ""
    if token.startswith("b64:"):
        try:
            return base64.b64decode(token[4:]).decode("utf-8")
        except Exception:
            return ""
    if IS_WINDOWS:
        try:
            return dpapi_decrypt(token)
        except Exception:
            return ""
    return ""


def _read_raw_settings() -> dict[str, Any]:
    path = gdrive_settings_path()
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return data
    except Exception:
        pass
    return {}


def _write_raw_settings(payload: dict[str, Any]) -> None:
    path = gdrive_settings_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.tmp")
    tmp_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp_path, path)


def load_gdrive_settings() -> dict[str, Any]:
    """Загружает настройки Google OAuth и список сохранённых аккаунтов."""
    raw = _read_raw_settings()
    accounts_out: dict[str, dict[str, str]] = {}
    raw_accounts = raw.get("accounts")
    if isinstance(raw_accounts, dict):
        for email_key, info in raw_accounts.items():
            if not isinstance(info, dict):
                continue
            email = str(info.get("email") or email_key or "").strip().lower()
            if not email:
                continue
            enc_tok = str(info.get("refresh_token_dpapi") or "")
            accounts_out[email] = {
                "email": email,
                "display_name": str(info.get("display_name") or "").strip(),
                "refresh_token": _unprotect_secret(enc_tok),
            }

    active_email = str(raw.get("active_email") or "").strip().lower()
    if active_email and active_email not in accounts_out:
        active_email = next(iter(accounts_out), "")

    ui_state = raw.get("ui_state") if isinstance(raw.get("ui_state"), dict) else {}

    return {
        "client_id": str(raw.get("client_id") or "").strip(),
        "client_secret": str(raw.get("client_secret") or "").strip(),
        "active_email": active_email,
        "accounts": accounts_out,
        "ui_state": dict(ui_state),
    }


def save_gdrive_ui_state(**updates: Any) -> None:
    """Сохраняет пользовательские настройки интерфейса и последнего сеанса в gdrive_settings.json."""
    raw = _read_raw_settings()
    ui_state = raw.get("ui_state")
    if not isinstance(ui_state, dict):
        ui_state = {}
    for key, val in updates.items():
        if val is None:
            ui_state.pop(key, None)
        else:
            ui_state[key] = val
    raw["ui_state"] = ui_state
    _write_raw_settings(raw)


def save_gdrive_settings(
    client_id: str,
    client_secret: str = "",
    *,
    active_email: Optional[str] = None,
) -> None:
    """Сохраняет OAuth Client ID/Secret (и опционально active_email), сохраняя список аккаунтов."""
    raw = _read_raw_settings()
    raw["client_id"] = (client_id or "").strip()
    raw["client_secret"] = (client_secret or "").strip()
    if active_email is not None:
        raw["active_email"] = (active_email or "").strip().lower()
    if not isinstance(raw.get("accounts"), dict):
        raw["accounts"] = {}
    _write_raw_settings(raw)


def upsert_gdrive_account(
    email: str,
    *,
    display_name: str = "",
    refresh_token: str = "",
    set_active: bool = True,
) -> dict[str, Any]:
    """Добавляет или обновляет сохранённый аккаунт Google Drive."""
    norm_email = (email or "").strip().lower()
    if not norm_email:
        raise ValueError("Email аккаунта Google не может быть пустым.")

    raw = _read_raw_settings()
    accounts = raw.get("accounts")
    if not isinstance(accounts, dict):
        accounts = {}

    existing = accounts.get(norm_email) if isinstance(accounts.get(norm_email), dict) else {}
    new_enc = _protect_secret(refresh_token) if refresh_token else str(existing.get("refresh_token_dpapi") or "")

    accounts[norm_email] = {
        "email": norm_email,
        "display_name": (display_name or existing.get("display_name") or "").strip(),
        "refresh_token_dpapi": new_enc,
    }
    raw["accounts"] = accounts
    if set_active:
        raw["active_email"] = norm_email
    _write_raw_settings(raw)
    return load_gdrive_settings()


def remove_gdrive_account(email: str) -> dict[str, Any]:
    """Удаляет сохранённый аккаунт Google Drive по email."""
    norm_email = (email or "").strip().lower()
    raw = _read_raw_settings()
    accounts = raw.get("accounts")
    if isinstance(accounts, dict) and norm_email in accounts:
        accounts.pop(norm_email, None)
        raw["accounts"] = accounts
    if str(raw.get("active_email") or "").strip().lower() == norm_email:
        remaining = list(accounts.keys()) if isinstance(accounts, dict) else []
        raw["active_email"] = remaining[0] if remaining else ""
    _write_raw_settings(raw)
    return load_gdrive_settings()


def generate_pkce_pair() -> tuple[str, str]:
    """Генерирует пару PKCE (code_verifier, code_challenge S256) по RFC 7636."""
    verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode("ascii")
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def _escape_drive_query(value: str) -> str:
    return str(value or "").replace("\\", "\\\\").replace("'", "\\'")


def fetch_drive_account_info(
    access_token: str,
    *,
    client: Optional[httpx.Client] = None,
) -> dict[str, Any]:
    """Получает email, имя пользователя и квоту текущего Google Диска."""
    if not (access_token or "").strip():
        raise ValueError("Отсутствует access_token Google Drive.")

    owns_client = client is None
    http = client or httpx.Client(timeout=20.0)
    try:
        resp = http.get(
            GDRIVE_ABOUT_URL,
            params={"fields": "user(emailAddress,displayName),storageQuota"},
            headers={"Authorization": f"Bearer {access_token}"},
        )
    finally:
        if owns_client:
            http.close()

    if resp.status_code == 401:
        raise PermissionError("Токен Google Drive истёк. Войдите заново.")
    if resp.status_code != 200:
        raise RuntimeError(f"Не удалось получить профиль Google Drive (HTTP {resp.status_code}).")

    data = resp.json()
    user = data.get("user") or {}
    quota = data.get("storageQuota") or {}
    return {
        "email": str(user.get("emailAddress") or "").strip().lower(),
        "display_name": str(user.get("displayName") or "").strip(),
        "quota_usage": quota.get("usage"),
        "quota_limit": quota.get("limit"),
    }


def refresh_google_access_token(
    client_id: str,
    refresh_token: str,
    client_secret: str = "",
    *,
    token_client: Optional[httpx.Client] = None,
) -> dict[str, Any]:
    """Обновляет access_token по сохранённому refresh_token без открытия браузера."""
    clean_id = (client_id or "").strip()
    clean_refresh = (refresh_token or "").strip()
    clean_secret = (client_secret or "").strip()
    if not clean_id:
        raise ValueError("Не указан Google OAuth Client ID.")
    if not clean_refresh:
        raise ValueError("Для этого аккаунта нет сохранённого refresh_token — войдите через браузер.")

    form = {
        "client_id": clean_id,
        "refresh_token": clean_refresh,
        "grant_type": "refresh_token",
    }
    if clean_secret:
        form["client_secret"] = clean_secret

    owns_client = token_client is None
    http = token_client or httpx.Client(timeout=30.0)
    try:
        resp = http.post(GOOGLE_TOKEN_URL, data=form)
    finally:
        if owns_client:
            http.close()

    payload = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {}
    if resp.status_code != 200:
        err_desc = payload.get("error_description") or payload.get("error") or resp.text
        raise PermissionError(f"Не удалось обновить токен Google ({resp.status_code}): {err_desc}")

    access_token = payload.get("access_token")
    if not access_token:
        raise RuntimeError("Google OAuth не вернул access_token при обновлении.")

    expires_in = int(payload.get("expires_in") or 3600)
    return {
        "access_token": access_token,
        "expires_in": expires_in,
        "expires_at": int(time.time()) + expires_in,
    }


def authenticate_google_drive(
    client_id: str,
    client_secret: str = "",
    timeout_sec: float = 180.0,
    token_client: Optional[httpx.Client] = None,
) -> dict[str, Any]:
    """Выполняет OAuth 2.0 авторизацию Google Drive с принудительным выбором аккаунта."""
    clean_id = (client_id or "").strip()
    clean_secret = (client_secret or "").strip()
    if not clean_id:
        raise ValueError("Укажите Google OAuth Client ID.")

    code_verifier, code_challenge = generate_pkce_pair()
    expected_state = secrets.token_urlsafe(24)
    state_box: dict[str, Any] = {"done": False, "code": None, "error": None}

    class _CallbackHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            if parsed.path != "/callback":
                self.send_response(404)
                self.end_headers()
                return

            qs = parse_qs(parsed.query)
            recv_state = (qs.get("state") or [""])[0]
            err = (qs.get("error") or [None])[0]
            code = (qs.get("code") or [None])[0]

            if err:
                state_box["error"] = f"Google отклонил авторизацию: {err}"
                state_box["done"] = True
                body_msg = f"<h2>Ошибка авторизации Google</h2><p>{html.escape(str(err))}</p>"
                status_code = 400
            elif recv_state != expected_state:
                state_box["error"] = "Несовпадение параметра state при ответе Google OAuth."
                state_box["done"] = True
                body_msg = "<h2>Ошибка проверки безопасности (state)</h2>"
                status_code = 400
            elif not code:
                state_box["error"] = "Google не вернул код авторизации."
                state_box["done"] = True
                body_msg = "<h2>Код авторизации не получен</h2>"
                status_code = 400
            else:
                state_box["code"] = code
                state_box["done"] = True
                body_msg = (
                    "<h2>Вход в Google Drive выполнен</h2>"
                    "<p>Эту вкладку можно закрыть и вернуться в приложение ModalCloud Drive.</p>"
                )
                status_code = 200

            page = (
                "<!doctype html><html lang='ru'><head><meta charset='utf-8'>"
                "<title>ModalCloud Drive — Google OAuth</title>"
                "<style>body{font-family:Segoe UI,Arial,sans-serif;background:#111827;"
                "color:#f3f4f6;display:flex;justify-content:center;align-items:center;"
                "height:100vh;margin:0}div{background:#1f2937;padding:28px 32px;"
                "border-radius:12px;max-width:460px;text-align:center}</style></head>"
                f"<body><div>{body_msg}</div></body></html>"
            ).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(page)))
            self.end_headers()
            self.wfile.write(page)

        def log_message(self, format: str, *args: object) -> None:
            return None

    server = HTTPServer(("127.0.0.1", 0), _CallbackHandler)
    server.timeout = 0.5
    port = server.server_address[1]
    redirect_uri = f"http://127.0.0.1:{port}/callback"

    try:
        auth_params = urlencode(
            {
                "client_id": clean_id,
                "redirect_uri": redirect_uri,
                "response_type": "code",
                "scope": GDRIVE_SCOPE,
                "code_challenge": code_challenge,
                "code_challenge_method": "S256",
                "state": expected_state,
                "access_type": "offline",
                "prompt": "select_account consent",
            }
        )
        auth_url = f"{GOOGLE_AUTH_URL}?{auth_params}"
        opened = webbrowser.open(auth_url)
        if not opened:
            raise RuntimeError("Не удалось открыть системный браузер для авторизации Google.")

        deadline = time.monotonic() + timeout_sec
        while not state_box["done"]:
            if time.monotonic() >= deadline:
                raise TimeoutError("Время ожидания авторизации Google OAuth истекло.")
            server.handle_request()
    finally:
        server.server_close()

    if state_box["error"]:
        raise RuntimeError(str(state_box["error"]))

    token_data = {
        "client_id": clean_id,
        "code": state_box["code"],
        "code_verifier": code_verifier,
        "redirect_uri": redirect_uri,
        "grant_type": "authorization_code",
    }
    if clean_secret:
        token_data["client_secret"] = clean_secret

    owns_client = token_client is None
    http = token_client or httpx.Client(timeout=30.0)
    try:
        resp = http.post(GOOGLE_TOKEN_URL, data=token_data)
        payload = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {}
        if resp.status_code != 200:
            err_desc = payload.get("error_description") or payload.get("error") or resp.text
            raise RuntimeError(f"Ошибка обмена токена Google OAuth ({resp.status_code}): {err_desc}")

        access_token = payload.get("access_token")
        if not access_token:
            raise RuntimeError("Google OAuth не вернул access_token.")

        info = fetch_drive_account_info(access_token, client=http)
    finally:
        if owns_client:
            http.close()

    expires_in = int(payload.get("expires_in") or 3600)
    return {
        "access_token": access_token,
        "refresh_token": str(payload.get("refresh_token") or ""),
        "expires_in": expires_in,
        "expires_at": int(time.time()) + expires_in,
        "email": info.get("email") or "",
        "display_name": info.get("display_name") or "",
    }


def list_drive_files(
    access_token: str,
    *,
    folder_id: str = "root",
    query: str = "",
    page_token: str = "",
    client: Optional[httpx.Client] = None,
) -> dict[str, Any]:
    """Запрашивает список файлов/папок Google Drive (только JSON-метаданные)."""
    if not (access_token or "").strip():
        raise ValueError("Сначала выполните вход в Google Drive.")

    q_parts = ["trashed = false"]
    trimmed_q = (query or "").strip()
    if trimmed_q:
        q_parts.append(f"name contains '{_escape_drive_query(trimmed_q)}'")
    else:
        q_parts.append(f"'{_escape_drive_query(folder_id or 'root')}' in parents")

    params: dict[str, str] = {
        "q": " and ".join(q_parts),
        "fields": "nextPageToken,files(id,name,mimeType,size,modifiedTime,shortcutDetails)",
        "orderBy": "folder,name",
        "pageSize": "100",
        "includeItemsFromAllDrives": "true",
        "supportsAllDrives": "true",
    }
    if page_token:
        params["pageToken"] = page_token

    owns_client = client is None
    http = client or httpx.Client(timeout=30.0)
    try:
        resp = http.get(
            GDRIVE_FILES_URL,
            params=params,
            headers={"Authorization": f"Bearer {access_token}"},
        )
    finally:
        if owns_client:
            http.close()

    if resp.status_code == 401:
        raise PermissionError("Токен Google Drive истёк. Войдите в Google заново.")
    if resp.status_code != 200:
        try:
            detail = resp.json().get("error", {}).get("message") or resp.text
        except Exception:
            detail = resp.text
        raise RuntimeError(f"Ошибка Google Drive API ({resp.status_code}): {detail}")

    data = resp.json()
    return {
        "files": list(data.get("files") or []),
        "next_page_token": data.get("nextPageToken") or "",
    }


def _raise_drive_api_error(resp: httpx.Response) -> None:
    if resp.status_code == 401:
        raise PermissionError("Токен Google Drive истёк. Войдите в Google заново.")
    try:
        detail = resp.json().get("error", {}).get("message") or resp.text
    except Exception:
        detail = resp.text
    raise RuntimeError(f"Ошибка Google Drive API ({resp.status_code}): {detail}")


def list_drive_folders(
    access_token: str,
    *,
    folder_id: str = "root",
    client: Optional[httpx.Client] = None,
    max_pages: int = 10,
) -> list[dict[str, Any]]:
    """Возвращает отсортированный список подпапок (включая ярлыки на папки) внутри folder_id."""
    if not (access_token or "").strip():
        raise ValueError("Сначала выполните вход в Google Drive.")

    parent_escaped = _escape_drive_query(folder_id or "root")
    q = (
        f"trashed = false and '{parent_escaped}' in parents "
        f"and (mimeType = '{GDRIVE_FOLDER_MIME}' or mimeType = '{GDRIVE_SHORTCUT_MIME}')"
    )
    folders: list[dict[str, Any]] = []
    page_token = ""

    owns_client = client is None
    http = client or httpx.Client(timeout=30.0)
    try:
        for _ in range(max_pages):
            params: dict[str, str] = {
                "q": q,
                "fields": "nextPageToken,files(id,name,mimeType,shortcutDetails)",
                "orderBy": "name",
                "pageSize": "100",
                "includeItemsFromAllDrives": "true",
                "supportsAllDrives": "true",
            }
            if page_token:
                params["pageToken"] = page_token
            resp = http.get(
                GDRIVE_FILES_URL,
                params=params,
                headers={"Authorization": f"Bearer {access_token}"},
            )
            if resp.status_code != 200:
                _raise_drive_api_error(resp)
            data = resp.json()
            for item in data.get("files") or []:
                if is_drive_folder(item) and effective_drive_id(item):
                    folders.append(item)
            page_token = str(data.get("nextPageToken") or "")
            if not page_token:
                break
    finally:
        if owns_client:
            http.close()

    folders.sort(key=lambda it: str(it.get("name") or "").casefold())
    return folders


def create_drive_folder(
    access_token: str,
    name: str,
    *,
    parent_id: str = "root",
    client: Optional[httpx.Client] = None,
) -> dict[str, Any]:
    """Создаёт новую папку в Google Drive внутри parent_id и возвращает её метаданные."""
    if not (access_token or "").strip():
        raise ValueError("Сначала выполните вход в Google Drive.")
    clean_name = (name or "").strip()
    if not clean_name:
        raise ValueError("Введите название новой папки.")

    body: dict[str, Any] = {
        "name": clean_name,
        "mimeType": GDRIVE_FOLDER_MIME,
    }
    clean_parent = (parent_id or "").strip()
    if clean_parent and clean_parent != "root":
        body["parents"] = [clean_parent]

    owns_client = client is None
    http = client or httpx.Client(timeout=30.0)
    try:
        resp = http.post(
            GDRIVE_FILES_URL,
            params={"supportsAllDrives": "true", "fields": "id,name,mimeType"},
            json=body,
            headers={"Authorization": f"Bearer {access_token}"},
        )
        if resp.status_code not in (200, 201):
            _raise_drive_api_error(resp)
        return dict(resp.json() or {})
    finally:
        if owns_client:
            http.close()


def list_drive_folder_items(
    access_token: str,
    *,
    folder_id: str = "root",
    client: Optional[httpx.Client] = None,
    max_pages: int = 10,
) -> list[dict[str, Any]]:
    """Возвращает отсортированный список всех папок и файлов внутри folder_id."""
    if not (access_token or "").strip():
        raise ValueError("Сначала выполните вход в Google Drive.")

    items: list[dict[str, Any]] = []
    page_token = ""
    owns_client = client is None
    http = client or httpx.Client(timeout=30.0)
    try:
        for _ in range(max_pages):
            res = list_drive_files(
                access_token,
                folder_id=folder_id,
                page_token=page_token,
                client=http,
            )
            items.extend(res.get("files") or [])
            page_token = str(res.get("next_page_token") or "")
            if not page_token:
                break
    finally:
        if owns_client:
            http.close()

    items.sort(key=lambda it: (0 if is_drive_folder(it) else 1, str(it.get("name") or "").casefold()))
    return items


def compute_drive_folder_size(
    access_token: str,
    folder_id: str,
    *,
    client: Optional[httpx.Client] = None,
    should_cancel: Optional[Callable[[], bool]] = None,
) -> dict[str, int]:
    """Рекурсивно подсчитывает суммарный размер и число файлов в папке Google Drive."""
    if not (access_token or "").strip():
        raise ValueError("Сначала выполните вход в Google Drive.")
    root_id = (folder_id or "").strip()
    if not root_id:
        return {"total_bytes": 0, "file_count": 0, "folder_count": 0}

    total_bytes = 0
    file_count = 0
    folder_count = 0
    visited: set[str] = {root_id}
    queue: deque[str] = deque([root_id])
    batch_limit = 20
    shortcut_meta_cache: dict[str, Optional[dict[str, Any]]] = {}

    def get_with_retry(
        http_client: httpx.Client,
        url: str,
        params: dict[str, str],
    ) -> httpx.Response:
        resp: Optional[httpx.Response] = None
        for attempt in range(3):
            resp = http_client.get(
                url,
                params=params,
                headers={"Authorization": f"Bearer {access_token}"},
            )
            if resp.status_code not in (429, 500, 502, 503):
                break
            if should_cancel and should_cancel():
                return resp
            time.sleep(0.4 * (attempt + 1))
        assert resp is not None
        return resp

    def resolve_shortcut_target(http_client: httpx.Client, target_id: str) -> Optional[dict[str, Any]]:
        if target_id in shortcut_meta_cache:
            return shortcut_meta_cache[target_id]

        cur_id = target_id
        seen_hops: set[str] = set()
        resolved: Optional[dict[str, Any]] = None
        for _ in range(5):
            if not cur_id or cur_id in seen_hops or (should_cancel and should_cancel()):
                resolved = None
                break
            seen_hops.add(cur_id)
            resp = get_with_retry(
                http_client,
                f"{GDRIVE_FILES_URL}/{cur_id}",
                {
                    "fields": "id,mimeType,size,shortcutDetails",
                    "supportsAllDrives": "true",
                },
            )
            if should_cancel and should_cancel():
                return None
            if resp.status_code == 401:
                raise PermissionError("Токен Google Drive истёк. Войдите в Google заново.")
            if resp.status_code in (403, 404):
                resolved = None
                break
            if resp.status_code != 200:
                _raise_drive_api_error(resp)
            meta = resp.json() or {}
            if meta.get("mimeType") != GDRIVE_SHORTCUT_MIME:
                resolved = meta
                break
            next_details = meta.get("shortcutDetails") or {}
            if not isinstance(next_details, dict):
                resolved = None
                break
            cur_id = str(next_details.get("targetId") or "").strip()

        shortcut_meta_cache[target_id] = resolved
        return resolved

    def fetch_batch(http_client: httpx.Client, batch_ids: list[str]) -> None:
        nonlocal total_bytes, file_count, folder_count
        if len(batch_ids) == 1:
            parent_expr = f"'{_escape_drive_query(batch_ids[0])}' in parents"
        else:
            clauses = " or ".join(f"'{_escape_drive_query(pid)}' in parents" for pid in batch_ids)
            parent_expr = f"({clauses})"
        q = f"trashed = false and {parent_expr}"
        page_token = ""
        while True:
            if should_cancel and should_cancel():
                break
            params: dict[str, str] = {
                "q": q,
                "fields": "nextPageToken,files(id,mimeType,size,shortcutDetails)",
                "pageSize": "1000",
                "includeItemsFromAllDrives": "true",
                "supportsAllDrives": "true",
            }
            if page_token:
                params["pageToken"] = page_token

            resp = get_with_retry(http_client, GDRIVE_FILES_URL, params)
            if should_cancel and should_cancel():
                return

            if resp.status_code == 400 and len(batch_ids) > 1:
                mid = len(batch_ids) // 2
                fetch_batch(http_client, batch_ids[:mid])
                fetch_batch(http_client, batch_ids[mid:])
                return
            if resp.status_code == 401:
                raise PermissionError("Токен Google Drive истёк. Войдите в Google заново.")
            if resp.status_code != 200:
                _raise_drive_api_error(resp)

            data = resp.json()
            for item in data.get("files") or []:
                mime = str(item.get("mimeType") or "")
                if mime == GDRIVE_FOLDER_MIME:
                    sub_id = str(item.get("id") or "")
                    if sub_id and sub_id not in visited:
                        visited.add(sub_id)
                        queue.append(sub_id)
                        folder_count += 1
                elif mime == GDRIVE_SHORTCUT_MIME:
                    details = item.get("shortcutDetails") or {}
                    if not isinstance(details, dict):
                        continue
                    target_id = str(details.get("targetId") or "").strip()
                    target_mime = str(details.get("targetMimeType") or "").strip()
                    if not target_id:
                        continue
                    if target_mime == GDRIVE_FOLDER_MIME:
                        if target_id not in visited:
                            visited.add(target_id)
                            queue.append(target_id)
                            folder_count += 1
                        continue
                    resolved = resolve_shortcut_target(http_client, target_id)
                    if not resolved:
                        continue
                    resolved_mime = str(resolved.get("mimeType") or "")
                    if resolved_mime == GDRIVE_FOLDER_MIME:
                        resolved_id = str(resolved.get("id") or target_id)
                        if resolved_id and resolved_id not in visited:
                            visited.add(resolved_id)
                            queue.append(resolved_id)
                            folder_count += 1
                    else:
                        file_count += 1
                        size_val = resolved.get("size")
                        if str(size_val or "").isdigit():
                            total_bytes += int(size_val)
                else:
                    file_count += 1
                    size_val = item.get("size")
                    if str(size_val or "").isdigit():
                        total_bytes += int(size_val)

            page_token = str(data.get("nextPageToken") or "")
            if not page_token:
                break

    owns_client = client is None
    http = client or httpx.Client(timeout=30.0)
    try:
        while queue:
            if should_cancel and should_cancel():
                break
            batch_ids: list[str] = []
            while queue and len(batch_ids) < batch_limit:
                batch_ids.append(queue.popleft())
            fetch_batch(http, batch_ids)
    finally:
        if owns_client:
            http.close()

    return {
        "total_bytes": total_bytes,
        "file_count": file_count,
        "folder_count": folder_count,
    }
