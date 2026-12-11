"""ModalCloud — FastAPI-бэкенд и конфигурация развёртывания в Modal.

Клиент шифрует файлы в браузере (AES-256-GCM, ключ через PBKDF2-SHA-256).
Сервер принимает и хранит только зашифрованные контейнеры ModalCloud
в Volume: пароль и открытые данные сюда не попадают.

Реализовано полноценное управление каталогами в Modal Volume:
- Создание папок (включая вложенные)
- Навигация по каталогам
- Перемещение и переименование файлов и папок
- Удаление папок (пустых и непустых с подтверждением)
- Защита от Directory Traversal (безопасное разрешение путей)
"""

import asyncio
import base64
import contextlib
import errno
import hashlib
import hmac
import importlib.util
import io
import json
import mimetypes
import os
import re
import secrets
import shutil
import tempfile
import threading
import time
import traceback
import uuid
import weakref
import zipfile
from pathlib import Path
from typing import Any, Callable, List, Optional
from urllib.parse import quote, unquote, urlparse

import httpx
import modal
from fastapi import FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool

import gdrive_bridge

VAULT_DIR = "/data/vault"

# Каталог сборки фронтенда: локальный — источник для образа,
# /app/dist — то, что монтируется в контейнер.
LOCAL_DIST = Path(__file__).resolve().parent / "dist"
DIST_DIR = Path("/app/dist") if Path("/app/dist").is_dir() else LOCAL_DIST

CONTAINER_FORMAT = "MODALCLOUD"
MAX_UPLOAD_SIZE = 128 * 1024 * 1024 * 1024  # 128 GiB (вмещает 100 GiB файл + накладные расходы контейнера v3)
CHUNK_SIZE = 4 * 1024 * 1024  # 4 MB
CONTAINER_HEADER_RE = re.compile(rb'"format"\s*:\s*"MODALCLOUD"')
# Обязательные поля настоящего контейнера: без них файл — не контейнер.
CONTAINER_REQUIRED_KEYS = ("cipher", "kdf", "salt", "iv")

# --- Облачные настройки ---
# Служебные каталоги внутри хранилища: скрыты от листингов, поиска и статистики.
RESERVED_NAMES = {".meta", ".trash", ".legacy"}
# Квота хранилища (по умолчанию 1 ГБ), переопределяется переменной окружения.
QUOTA_BYTES = int(os.environ.get("MODALCLOUD_QUOTA_BYTES", 1024 * 1024 * 1024))
MAX_ACTIVITY_ITEMS = 200
MAX_PREVIEW_TEXT = 200_000
TEXT_EXTENSIONS = {
    ".txt", ".md", ".markdown", ".json", ".py", ".js", ".jsx", ".ts", ".tsx",
    ".css", ".html", ".htm", ".xml", ".csv", ".log", ".yaml", ".yml", ".ini",
    ".conf", ".cfg", ".toml", ".sh", ".bat", ".ps1", ".sql", ".rst",
}

# --- Авторизация по мастер-паролю ---
# Пароль никогда не покидает браузер: клиент получает из него ключ
# PBKDF2-SHA-256 (соль хранится в .meta/auth.json) и подписывает каждый
# запрос HMAC-SHA-256. Сервер проверяет подпись и не знает ни пароля,
# ни ключей шифрования файлов.
#
# Протокол подписи v2: сообщение = метка:время:nonce:МЕТОД:путь.
# - nonce — 16 случайных байт на запрос, одноразовый: сервер помнит
#   использованные nonce и отклоняет повтор (защита от replay);
# - МЕТОД и путь — подпись привязана к конкретному запросу, поэтому
#   перехваченный заголовок нельзя применить к другому маршруту;
# - окно времени уменьшено до 60 секунд.
AUTH_LABEL = "modalcloud-auth-v2"
AUTH_ITERATIONS = 600_000
AUTH_SALT_BYTES = 16
AUTH_SIGNATURE_WINDOW = 60  # допустимое расхождение часов клиента и сервера, сек
AUTH_NONCE_BYTES = 16  # длина одноразового nonce в подписи, байт
REPLAY_FLUSH_INTERVAL = 2.0  # как часто журнал nonce сохраняется на диск, сек
AUTH_REKEY_GRACE = 600  # сколько секунд после смены ключа принимается старый ключ
AUTH_MIGRATION_RETENTION = 7 * 24 * 3600  # сколько хранить старый ключ/соль для продолжения миграции
AUTH_CACHE_TTL = 5.0  # кэш состояния авторизации в памяти контейнера, сек
CONTAINER_HEADER_LIMIT = 64 * 1024  # сколько байт head проверяем на формат контейнера

# --- Пароль публичной ссылки ---
# В метаданных хранится только PBKDF2-хеш пароля, открытый пароль не пишется.
SHARE_PASSWORD_ITERATIONS = 200_000
SHARE_PASSWORD_SALT_BYTES = 16

# --- Карантин legacy-файлов ---
# Файлы, созданные до появления контейнеров, не являются контейнерами
# ModalCloud и не должны попадать в листинги и статистику хранилища.
LEGACY_DIR_NAME = ".legacy"
LEGACY_STATE_FILE = "legacy.json"
LEGACY_SCAN_INTERVAL = 300  # как часто перепроверять хранилище на legacy-файлы, сек
LEGACY_HASH_BYTES = 64 * 1024  # сколько байт хешируем для опознания legacy-файла

# Пути API, доступные без подписи.
PUBLIC_API_PATHS = {
    "/api/health",
    "/api/auth/status",
    "/api/auth/init",
}
PUBLIC_API_PREFIXES = ("/api/share/",)  # публичные ссылки на файлы

# Код первичной настройки хранилища: нужен один раз, чтобы посторонний
# не занял незаведённое хранилище, получив ссылку на приложение.
SETUP_FILE_NAME = "setup.json"


def vault_root() -> Path:
    """Корень хранилища. Читается в момент вызова, чтобы тесты могли его подменять."""
    return Path(VAULT_DIR).resolve()


def meta_dir() -> Path:
    """Каталог служебных метаданных внутри хранилища."""
    return vault_root() / ".meta"


def trash_dir() -> Path:
    """Каталог корзины внутри хранилища."""
    return vault_root() / ".trash"


def metadata_file() -> Path:
    """Файл с метаданными (избранное, активность, ссылки, корзина)."""
    return meta_dir() / "metadata.json"


def guess_mime(name: str) -> str:
    """Определяет MIME-тип по имени файла."""
    mime, _ = mimetypes.guess_type(name)
    return mime or "application/octet-stream"


def is_text_file(path: Path) -> bool:
    """Текстовый ли файл (по расширению или по отсутствию NUL-байтов в начале)."""
    if path.suffix.lower() in TEXT_EXTENSIONS:
        return True
    try:
        with open(path, "rb") as handle:
            return b"\x00" not in handle.read(4096)
    except OSError:
        return False


def dir_stats(
    path: Path,
    root: Path | None = None,
    hidden: set[str] | None = None,
) -> tuple[int, int]:
    """Возвращает (total_bytes, file_count) для каталога без скрытых элементов."""
    total = 0
    file_count = 0
    try:
        for base, dirs, files in os.walk(path):
            kept_dirs = []
            for d in dirs:
                if d.startswith("."):
                    continue
                if hidden and root is not None:
                    rel_d = str((Path(base) / d).relative_to(root)).replace("\\", "/")
                    if rel_d in hidden:
                        continue
                kept_dirs.append(d)
            dirs[:] = kept_dirs
            for name in files:
                if name.startswith("."):
                    continue
                full = Path(base) / name
                if hidden and root is not None:
                    rel_f = str(full.relative_to(root)).replace("\\", "/")
                    if rel_f in hidden:
                        continue
                try:
                    total += full.stat().st_size
                    file_count += 1
                except OSError:
                    continue
    except OSError:
        return 0, 0
    return total, file_count


def dir_size(path: Path) -> int:
    """Рекурсивный размер каталога в байтах (без скрытых элементов)."""
    total, _ = dir_stats(path)
    return total


def load_metadata() -> dict:
    """Читает метаданные хранилища; при повреждении возвращает пустую структуру."""
    empty = {"stars": {}, "activity": [], "shares": {}, "trash": {}}
    path = metadata_file()
    if not path.is_file():
        return empty
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return empty
    if not isinstance(data, dict):
        return empty
    for key, default in empty.items():
        data.setdefault(key, default)
    # Старые записи ссылок хранили пароль открытым текстом — переводим на хеш.
    if migrate_legacy_share_passwords(data):
        try:
            save_metadata(data)
        except Exception as exc:
            print(f"Share password migration error: {exc}")
    return data


_metadata_state: dict = {"dirty": False}


_metadata_lock = threading.Lock()


def save_metadata(data: dict) -> None:
    """Атомарно и потокобезопасно сохраняет метаданные в служебный каталог."""
    with _metadata_lock:
        path = metadata_file()
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = path.with_name(f".metadata.{threading.get_ident()}.tmp")
        tmp_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp_path, path)
        _metadata_state["dirty"] = True


def metadata_dirty() -> bool:
    """Были ли метаданные изменены и ещё не зафиксированы в Volume."""
    return bool(_metadata_state["dirty"])


# ================= Пароль публичной ссылки =================

def hash_share_password(password: str) -> dict:
    """Считает PBKDF2-хеш пароля ссылки.

    В метаданных сохраняются только соль, хеш и число итераций — открытый
    пароль в .meta/metadata.json больше не лежит.
    """
    salt = secrets.token_bytes(SHARE_PASSWORD_SALT_BYTES)
    digest = hashlib.pbkdf2_hmac(
        "sha256", (password or "").encode("utf-8"), salt, SHARE_PASSWORD_ITERATIONS
    )
    return {
        "password_hash": base64.b64encode(digest).decode("ascii"),
        "password_salt": base64.b64encode(salt).decode("ascii"),
        "password_iterations": SHARE_PASSWORD_ITERATIONS,
    }


def verify_share_password(share: dict, candidate: Optional[str]) -> bool:
    """Сверяет введённый пароль ссылки с сохранённым хешем."""
    stored_hash = share.get("password_hash")
    if stored_hash:
        try:
            salt = base64.b64decode(share.get("password_salt") or "")
            expected = base64.b64decode(stored_hash)
        except Exception:
            return False
        if not salt or not expected:
            return False
        try:
            iterations = int(share.get("password_iterations") or SHARE_PASSWORD_ITERATIONS)
        except (TypeError, ValueError):
            iterations = SHARE_PASSWORD_ITERATIONS
        if not candidate:
            return False
        digest = hashlib.pbkdf2_hmac("sha256", str(candidate).encode("utf-8"), salt, iterations)
        return secrets.compare_digest(digest, expected)

    # Запись без хеша (старая версия): сравниваем напрямую, миграция её уберёт.
    legacy = share.get("password")
    if not legacy:
        return True
    if not candidate:
        return False
    return secrets.compare_digest(str(legacy), str(candidate))


def migrate_legacy_share_passwords(data: dict) -> bool:
    """Переводит старые записи ссылок с открытым паролем на хеш."""
    changed = False
    shares = data.get("shares")
    if not isinstance(shares, dict):
        return False
    for share in shares.values():
        if not isinstance(share, dict):
            continue
        legacy = share.get("password")
        if not legacy:
            continue
        share.update(hash_share_password(str(legacy)))
        share.pop("password", None)
        changed = True
    return changed


def record_activity(kind: str, text: str, path: str = "") -> None:
    """Добавляет событие в ленту активности (новые — первыми)."""
    try:
        data = load_metadata()
        data["activity"].insert(0, {
            "ts": int(time.time()),
            "type": kind,
            "text": text,
            "path": path or "",
        })
        del data["activity"][MAX_ACTIVITY_ITEMS:]
        save_metadata(data)
    except Exception as exc:
        print(f"Activity log error: {exc}")


# ================= АВТОРИЗАЦИЯ (мастер-пароль) =================

_auth_cache: dict = {"data": None, "ts": 0.0}


def auth_file() -> Path:
    """Файл с параметрами авторизации хранилища."""
    return meta_dir() / "auth.json"


def setup_file() -> Path:
    """Файл с кодом первичной настройки."""
    return meta_dir() / SETUP_FILE_NAME


def load_auth() -> dict:
    """Читает состояние авторизации; при отсутствии — пустое."""
    path = auth_file()
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def new_key_id() -> str:
    """Новый идентификатор ключа (эпоха). Служит меткой epoch в контейнерах."""
    return secrets.token_hex(8)


def write_auth(data: dict) -> None:
    """Атомарно сохраняет состояние авторизации и обновляет кэш."""
    path = auth_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(".auth.tmp")
    tmp_path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp_path, path)
    _auth_cache["data"] = data
    _auth_cache["ts"] = time.monotonic()


def get_auth_state(force: bool = False) -> dict:
    """Возвращает состояние авторизации (с коротким кэшем в памяти)."""
    if not force and _auth_cache["data"] is not None:
        if time.monotonic() - _auth_cache["ts"] < AUTH_CACHE_TTL:
            return _auth_cache["data"]
    data = load_auth()
    _auth_cache["data"] = data
    _auth_cache["ts"] = time.monotonic()
    return data


def is_public_api_path(path: str) -> bool:
    """Маршруты, доступные без подписи запроса."""
    if path in PUBLIC_API_PATHS:
        return True
    return any(path.startswith(prefix) for prefix in PUBLIC_API_PREFIXES)


# ================= Одноразовая подпись (anti-replay) =================

_replay_lock = threading.Lock()
_replay_state: dict = {"nonces": {}, "loaded": False}


def replay_file() -> Path:
    """Файл с журналом использованных одноразовых nonce."""
    return meta_dir() / "replay.json"


def _load_replay_locked() -> None:
    """Загружает журнал nonce с диска (один раз за жизнь контейнера)."""
    if _replay_state["loaded"]:
        return
    _replay_state["loaded"] = True
    path = replay_file()
    if not path.is_file():
        return
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return
    now = int(time.time())
    for nonce, expiry in (data.get("nonces") or {}).items():
        try:
            expiry = int(expiry)
        except (TypeError, ValueError):
            continue
        if expiry > now:
            _replay_state["nonces"][nonce] = expiry


def consume_nonce(nonce: str) -> bool:
    """Регистрирует одноразовый nonce.

    Возвращает False, если nonce уже встречался: такой запрос — повтор
    ранее перехваченной подписи и должен быть отклонён.
    """
    with _replay_lock:
        _load_replay_locked()
        now = int(time.time())
        for used, expiry in list(_replay_state["nonces"].items()):
            if expiry <= now:
                _replay_state["nonces"].pop(used, None)
        if nonce in _replay_state["nonces"]:
            return False
        _replay_state["nonces"][nonce] = now + AUTH_SIGNATURE_WINDOW * 2
        return True


def flush_replay_state(force: bool = False) -> bool:
    """Сохраняет журнал nonce на диск, чтобы пережить перезапуск контейнера."""
    with _replay_lock:
        if not _replay_state["loaded"]:
            return False
        now = time.monotonic()
        if not force and now - float(_replay_state.get("flushed_at") or 0.0) < REPLAY_FLUSH_INTERVAL:
            return False
        path = replay_file()
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = path.with_name(".replay.tmp")
            tmp_path.write_text(
                json.dumps({"nonces": _replay_state["nonces"], "updated_at": int(time.time())}),
                encoding="utf-8",
            )
            os.replace(tmp_path, path)
            _replay_state["flushed_at"] = now
            return True
        except OSError:
            return False


def reset_replay_state() -> None:
    """Сбрасывает журнал nonce (используется в тестах)."""
    with _replay_lock:
        _replay_state["nonces"] = {}
        _replay_state["loaded"] = True


def request_signature(timestamp: int, nonce: str, method: str, path: str, key_bytes: bytes) -> str:
    """Считает подпись запроса: HMAC-SHA-256(key, метка:время:nonce:метод:путь)."""
    message = f"{AUTH_LABEL}:{timestamp}:{nonce}:{method.upper()}:{path}".encode("utf-8")
    return hmac.new(key_bytes, message, hashlib.sha256).hexdigest()


def parse_auth_header(value: str) -> Optional[dict]:
    """Разбирает заголовок Authorization вида ModalCloud v2:<время>:<nonce>:<подпись>."""
    parts = (value or "").strip().split(":")
    if len(parts) != 4:
        return None
    version, timestamp_text, nonce, signature = parts
    if version != "v2":
        return None
    if not re.fullmatch(r"[0-9a-f]{32}", nonce):
        return None
    if not re.fullmatch(r"[0-9a-f]{64}", signature):
        return None
    try:
        timestamp = int(timestamp_text)
    except (TypeError, ValueError):
        return None
    return {"timestamp": timestamp, "nonce": nonce, "signature": signature}


def auth_key_candidates(auth: dict) -> list[bytes]:
    """Ключи, которыми может быть подписан запрос: текущий и недавно заменённый."""
    keys: list[bytes] = []
    now = int(time.time())
    sources = [auth]
    previous = auth.get("prev") if isinstance(auth.get("prev"), dict) else None
    if previous:
        try:
            # Старый ключ подписывает запросы только в пределах короткого окна,
            # а соль старой эпохи хранится дольше — для продолжения миграции.
            until = int(previous.get("signature_until") or previous.get("expires_at") or 0)
            if until > now:
                sources.append(previous)
        except (TypeError, ValueError):
            pass
    for source in sources:
        key_b64 = source.get("key")
        if not key_b64:
            continue
        try:
            key_bytes = base64.b64decode(key_b64)
        except Exception:
            continue
        if len(key_bytes) >= 32:
            keys.append(key_bytes)
    return keys


def request_path_candidates(request: Request) -> list[str]:
    """Варианты пути, под которыми могла быть посчитана подпись.

    Клиент подписывает путь ровно так, как отправляет его в запросе (raw) или
    в декодированном виде; сервер проверяет оба варианта — на случай, если
    промежуточный сервер нормализует percent-encoding.
    """
    candidates: list[str] = []
    raw = request.scope.get("raw_path")
    if isinstance(raw, (bytes, bytearray)):
        raw_str = bytes(raw).decode("latin-1")
        candidates.append(raw_str)
        candidates.append(unquote(raw_str))
    elif isinstance(raw, str):
        candidates.append(raw)
        candidates.append(unquote(raw))
    url_path = request.url.path
    candidates.append(url_path)
    candidates.append(quote(url_path, safe="/"))
    unique: list[str] = []
    for item in candidates:
        if item and item not in unique:
            unique.append(item)
    return unique


def verify_request_signature(auth: dict, parsed: dict, method: str, path_candidates: list[str]) -> bool:
    """Проверяет подпись, время запроса и привязку к методу и пути."""
    timestamp = int(parsed.get("timestamp") or 0)
    if abs(int(time.time()) - timestamp) > AUTH_SIGNATURE_WINDOW:
        return False

    signature = str(parsed.get("signature") or "")
    nonce = str(parsed.get("nonce") or "")
    for key_bytes in auth_key_candidates(auth):
        for path in path_candidates:
            expected = request_signature(timestamp, nonce, method, path, key_bytes)
            if secrets.compare_digest(expected, signature):
                return True
    return False


# ================= Карантин legacy-файлов =================
# Файлы, созданные до появления контейнеров ModalCloud, не являются
# контейнерами: сервер их не создаёт, но они лежат в томе и попадают
# в листинги и статистику. Такие файлы помечаются в манифесте и скрываются
# из пользовательских списков; по явному запросу их можно переместить
# в карантин .legacy, восстановить или удалить безвозвратно.

_legacy_lock = threading.Lock()
_legacy_state: dict = {"loaded": False, "items": {}}
_legacy_scan: dict = {"ts": 0.0}


def legacy_dir() -> Path:
    """Каталог карантина для legacy-файлов."""
    return vault_root() / LEGACY_DIR_NAME


def legacy_state_file() -> Path:
    """Файл-манифест карантина."""
    return meta_dir() / LEGACY_STATE_FILE


def load_legacy_state() -> dict:
    """Читает манифест карантина (с кэшем в памяти контейнера)."""
    with _legacy_lock:
        if _legacy_state["loaded"]:
            return _legacy_state["items"]
        items: dict = {}
        path = legacy_state_file()
        if path.is_file():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(data, dict) and isinstance(data.get("items"), dict):
                    items = data["items"]
            except Exception:
                items = {}
        _legacy_state["items"] = items
        _legacy_state["loaded"] = True
        return items


def save_legacy_state() -> None:
    """Сохраняет манифест карантина в служебный каталог."""
    with _legacy_lock:
        path = legacy_state_file()
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = path.with_name(".legacy.tmp")
            tmp_path.write_text(
                json.dumps(
                    {"items": _legacy_state["items"], "updated_at": int(time.time())},
                    ensure_ascii=False,
                    indent=2,
                ),
                encoding="utf-8",
            )
            os.replace(tmp_path, path)
            _metadata_state["dirty"] = True
        except OSError as exc:
            print(f"Legacy manifest save error: {exc}")


def legacy_item_id(rel_path: str) -> str:
    """Устойчивый идентификатор legacy-файла по его пути."""
    return hashlib.sha256(rel_path.encode("utf-8")).hexdigest()[:16]


def legacy_paths() -> set[str]:
    """Пути файлов, признанных legacy: они скрыты из листингов и статистики."""
    items = load_legacy_state()
    return {
        str(item.get("path") or "")
        for item in items.values()
        if isinstance(item, dict) and item.get("state") != "purged"
    }


def scan_legacy_files() -> list[dict]:
    """Ищет в хранилище файлы, которые не являются контейнерами ModalCloud."""
    root = vault_root()
    items = load_legacy_state()
    found: list[dict] = []

    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in RESERVED_NAMES and not d.startswith(".")]
        for name in files:
            if name.startswith("."):
                continue
            full = Path(base) / name
            try:
                rel = str(full.relative_to(root)).replace("\\", "/")
            except ValueError:
                continue
            item_id = legacy_item_id(rel)
            known = items.get(item_id)
            if isinstance(known, dict) and known.get("state") == "quarantined":
                continue
            try:
                with open(full, "rb") as handle:
                    head = handle.read(CONTAINER_HEADER_LIMIT)
                size = full.stat().st_size
            except OSError:
                continue
            if is_modalcloud_container(head):
                continue
            digest = hashlib.sha256(head[:LEGACY_HASH_BYTES]).hexdigest()
            record = {
                "id": item_id,
                "path": rel,
                "size": size,
                "head_sha256": digest,
                "reason": "not_modalcloud_container",
                "detected_at": int(time.time()),
                "state": "detected",
            }
            items[item_id] = record
            found.append(record)

    if found:
        save_legacy_state()
    return found


def ensure_legacy_scan(force: bool = False) -> list[dict]:
    """Ленивая проверка хранилища на legacy-файлы (не чаще раза в 5 минут)."""
    now = time.monotonic()
    if not force and now - _legacy_scan["ts"] < LEGACY_SCAN_INTERVAL:
        return []
    _legacy_scan["ts"] = now
    return scan_legacy_files()


def legacy_manifest() -> list[dict]:
    """Список legacy-файлов, известных хранилищу."""
    items = load_legacy_state()
    return sorted(items.values(), key=lambda item: str(item.get("path") or ""))


def _legacy_target_paths(item: dict) -> tuple[Optional[Path], Optional[Path]]:
    """Пути файла: текущий (в карантине или в хранилище) и его исходный путь."""
    root = vault_root()
    rel = str(item.get("path") or "")
    if not rel:
        return None, None
    original = resolve_vault_path(rel, allow_root=True)
    quarantined = legacy_dir() / item.get("id", "") / rel
    if quarantined.exists():
        return quarantined, original
    if original.exists():
        return original, original
    return None, original


def ensure_setup_code() -> str:
    """Возвращает код первичной настройки, создавая его при первом обращении."""
    path = setup_file()
    if path.is_file():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("code"):
                return str(data["code"])
        except Exception:
            pass

    code = secrets.token_hex(4).upper()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(".setup.tmp")
    tmp_path.write_text(json.dumps({"code": code, "created_at": int(time.time())}), encoding="utf-8")
    os.replace(tmp_path, path)
    print(f"[ModalCloud] SETUP CODE: {code}", flush=True)
    return code


def check_setup_code(candidate: str) -> bool:
    """Сверяет введённый код настройки с сохранённым."""
    path = setup_file()
    if not path.is_file():
        return False
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return False
    expected = str(data.get("code") or "")
    if not expected:
        return False
    return secrets.compare_digest(expected, (candidate or "").strip())


def drop_setup_code() -> None:
    """Удаляет код настройки после успешной инициализации."""
    path = setup_file()
    if path.is_file():
        try:
            path.unlink()
        except OSError:
            pass



def apply_rel_path(parent_dir: Path, rel_path: Optional[str]) -> Path:
    """Добавляет к целевой папке вложенный путь (rel_path) для зеркальной структуры папок."""
    cleaned = (rel_path or "").strip().replace("\\", "/")
    parts: list[str] = []
    for part in cleaned.split("/"):
        part = part.strip()
        if not part or part in (".", "..") or part.startswith("."):
            continue
        safe = sanitize_filename(part)
        if safe:
            parts.append(safe)
    if not parts:
        return parent_dir
    return parent_dir / Path(*parts)


_storage_used_cache: dict = {"root": None, "ts": 0.0, "bytes": 0}
_storage_used_lock = threading.Lock()
STORAGE_USED_CACHE_TTL = 120.0


def adjust_storage_used_cache(delta_bytes: int) -> None:
    """Инкрементально обновляет кэш занятого места без повторного обхода FUSE."""
    if delta_bytes == 0:
        return
    root_key = str(vault_root())
    with _storage_used_lock:
        if _storage_used_cache["root"] == root_key:
            _storage_used_cache["bytes"] = max(0, int(_storage_used_cache["bytes"]) + int(delta_bytes))
            _storage_used_cache["ts"] = time.monotonic()


def storage_used_bytes() -> int:
    """Считает занятое место (с кэшем и блокировкой, чтобы не дублировать обход FUSE)."""
    root = vault_root()
    root_key = str(root)
    with _storage_used_lock:
        now = time.monotonic()
        if (
            _storage_used_cache["root"] == root_key
            and (now - _storage_used_cache["ts"]) < STORAGE_USED_CACHE_TTL
        ):
            return _storage_used_cache["bytes"]

        used = 0
        for base, dirs, files in os.walk(root):
            dirs[:] = [d for d in dirs if not d.startswith(".")]
            for name in files:
                if name.startswith("."):
                    continue
                try:
                    used += (Path(base) / name).stat().st_size
                except OSError:
                    continue
        _storage_used_cache["root"] = root_key
        _storage_used_cache["ts"] = time.monotonic()
        _storage_used_cache["bytes"] = used
        return used


def check_quota(incoming: int) -> None:
    """Проверяет, что после загрузки хранилище не превысит установленную квоту."""
    if QUOTA_BYTES <= 0 or incoming <= 0:
        return
    if incoming > QUOTA_BYTES or storage_used_bytes() + incoming > QUOTA_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"Превышена квота хранилища ({format_max_size(QUOTA_BYTES)})."
        )



def format_max_size(size_bytes: int) -> str:
    if size_bytes >= 1024 ** 4:
        return f"{size_bytes // (1024 ** 4)} ТБ"
    elif size_bytes >= 1024 * 1024 * 1024:
        return f"{size_bytes // (1024 * 1024 * 1024)} ГБ"
    elif size_bytes >= 1024 * 1024:
        return f"{size_bytes // (1024 * 1024)} МБ"
    return f"{size_bytes} байт"

app = modal.App("modalcloud")
volume = modal.Volume.from_name("modalcloud-vault-volume", create_if_missing=True)
gdrive_jobs_dict = modal.Dict.from_name("modalcloud-gdrive-jobs", create_if_missing=True)

image = (
    modal.Image.debian_slim(python_version="3.11")
    .pip_install("fastapi", "uvicorn", "python-multipart", "pillow", "cryptography", "httpx[http2]")
    .add_local_python_source("gdrive_bridge")
    .add_local_dir(
        str(LOCAL_DIST),
        remote_path="/app/dist",
        ignore=["*.map"]
    )
)

api = FastAPI(title="ModalCloud Vault API")

_REMOTE_AUTH_TTL_SEC = 120.0
_remote_auth_cache: dict[tuple[str, str, str], tuple[float, dict]] = {}


def _extract_remote_volume_headers(request: Request) -> Optional[tuple[str, str, str, Optional[str]]]:
    """Извлекает учётные данные удалённого Modal Volume из заголовков запроса, если они переданы."""
    tid = (request.headers.get("x-modal-target-token-id") or "").strip()
    tsec = (request.headers.get("x-modal-target-token-secret") or "").strip()
    if not tid or not tsec:
        return None
    vol_name = (request.headers.get("x-modal-target-volume") or "modalcloud-vault-volume").strip() or "modalcloud-vault-volume"
    env_name = (request.headers.get("x-modal-target-env") or "").strip() or None
    return tid, tsec, vol_name, env_name


async def _open_remote_volume(remote_creds: tuple[str, str, str, Optional[str]]):
    """Открывает объект удалённого Modal Volume по учётным данным токена."""
    token_id, token_secret, volume_name, environment_name = remote_creds
    client = await modal.Client.from_credentials.aio(token_id, token_secret)
    return modal.Volume.from_name(
        volume_name or "modalcloud-vault-volume",
        environment_name=environment_name or None,
        client=client,
    )


def _normalize_remote_rel(path: str) -> str:
    """Нормализует относительный путь внутри /vault и отклоняет обход каталогов."""
    raw = (path or "").replace("\\", "/").strip("/")
    if not raw or raw == ".":
        return ""
    parts: list[str] = []
    for part in raw.split("/"):
        if not part or part == ".":
            continue
        if part == "..":
            raise HTTPException(status_code=400, detail="Недопустимый путь.")
        parts.append(part)
    return "/".join(parts)


async def _load_remote_volume_auth(
    token_id: str,
    token_secret: str,
    volume_name: str = "modalcloud-vault-volume",
    environment_name: Optional[str] = None,
) -> dict:
    """Читает /vault/.meta/auth.json из удалённого Modal Volume с кратковременным кэшированием."""
    cache_key = (token_id, volume_name or "modalcloud-vault-volume", environment_name or "")
    now = time.monotonic()
    cached = _remote_auth_cache.get(cache_key)
    if cached and (now - cached[0]) < _REMOTE_AUTH_TTL_SEC:
        return cached[1]

    client = await modal.Client.from_credentials.aio(token_id, token_secret)
    vol = modal.Volume.from_name(
        volume_name or "modalcloud-vault-volume",
        environment_name=environment_name or None,
        client=client,
    )
    chunks: list[bytes] = []
    try:
        async for chunk in vol.read_file.aio("/vault/.meta/auth.json"):
            chunks.append(chunk)
    except Exception:
        return {}

    try:
        data = json.loads(b"".join(chunks).decode("utf-8"))
        if not isinstance(data, dict):
            data = {}
    except Exception:
        data = {}

    if data.get("key"):
        _remote_auth_cache[cache_key] = (now, data)
    return data


@api.middleware("http")
async def vault_auth_middleware(request: Request, call_next):
    """Проверяет подпись мастер-пароля на всех защищённых API-маршрутах.

    Подпись — HMAC-SHA-256 от ключа, выведенного из мастер-пароля в браузере.
    Пароль и ключи шифрования файлов серверу неизвестны.

    Протокол v2: в подписи участвуют время, одноразовый nonce, HTTP-метод
    и путь. Повторное использование уже применённой подписи отклоняется.
    """
    path = request.url.path
    if path.startswith("/api/") and not is_public_api_path(path):
        scheme, _, value = request.headers.get("authorization", "").partition(" ")
        if scheme.lower() != "modalcloud" or not value.strip():
            return JSONResponse(status_code=401, content={"detail": "Требуется вход в хранилище."})

        parsed = parse_auth_header(value.strip())
        if not parsed:
            return JSONResponse(
                status_code=401,
                content={"detail": "Формат подписи устарел. Обновите страницу и войдите заново."},
            )

        candidates = request_path_candidates(request)
        remote_creds = _extract_remote_volume_headers(request)
        verified = False
        if remote_creds is None:
            verified = verify_request_signature(get_auth_state(), parsed, request.method, candidates)
            if not verified:
                # Локальный кэш Volume мог устареть — перечитываем и проверяем ещё раз.
                await reload_volume()
                verified = verify_request_signature(get_auth_state(force=True), parsed, request.method, candidates)
        else:
            remote_auth = await _load_remote_volume_auth(*remote_creds)
            if remote_auth and verify_request_signature(remote_auth, parsed, request.method, candidates):
                verified = True
                request.state.remote_auth_state = remote_auth

        if not verified:
            return JSONResponse(status_code=401, content={"detail": "Сессия недействительна. Войдите заново."})

        # Одноразовый nonce: повтор перехваченной подписи отклоняется.
        if not consume_nonce(parsed["nonce"]):
            return JSONResponse(
                status_code=401,
                content={"detail": "Повтор запроса отклонён: подпись уже использована."},
            )
        # Журнал сразу уходит на диск: контейнер может перезапуститься,
        # и тогда перехваченная подпись не должна снова сработать.
        flush_replay_state()

    response = await call_next(request)

    # Метаданные могли измениться (например, миграция старых паролей ссылок).
    if metadata_dirty():
        await commit_volume()

    return response


api.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

_assets_dir = DIST_DIR / "assets"
if _assets_dir.is_dir():
    api.mount("/assets", StaticFiles(directory=str(_assets_dir)), name="assets")


# --- Models ---
class FolderCreateRequest(BaseModel):
    name: str
    path: Optional[str] = ""


class MoveRequest(BaseModel):
    source: str
    destination: str
    new_name: Optional[str] = None


# --- Path Helpers & Security ---
def _truncate_utf8_bytes(text: str, max_bytes: int) -> str:
    """Обрезает строку так, чтобы её UTF-8 представление не превышало max_bytes байт."""
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    return encoded[:max_bytes].decode("utf-8", errors="ignore")


def sanitize_filename(filename: Optional[str]) -> str:
    """Приводит имя файла/папки к безопасному виду (до 200 байт UTF-8), сохраняя .modalcloud."""
    base = os.path.basename(filename or "")
    clean = "".join(c for c in base if c.isalnum() or c in "._- ")
    clean = clean.strip(". ")
    if not clean:
        clean = f"vault_file_{int(time.time())}"
    suffix = ".modalcloud"
    if clean.lower().endswith(suffix) and len(clean) > len(suffix):
        stem = clean[: -len(suffix)].rstrip(". ")
        stem = _truncate_utf8_bytes(stem, 200 - len(suffix)).rstrip(". ") or f"vault_file_{int(time.time())}"
        return f"{stem}{clean[-len(suffix):]}"
    return _truncate_utf8_bytes(clean, 200).rstrip(". ") or f"vault_file_{int(time.time())}"


def resolve_vault_path(rel_path: Optional[str], allow_root: bool = False) -> Path:
    """Безопасно преобразует относительный путь в абсолютный путь внутри VAULT_DIR.

    Защищает от Directory Traversal (.., абсолютные пути, null-байты).
    """
    cleaned = (rel_path or "").strip().replace("\\", "/")
    while cleaned.startswith("/"):
        cleaned = cleaned[1:]

    parts = [p for p in cleaned.split("/") if p]
    if any(p == ".." or p.startswith("../") for p in parts):
        raise HTTPException(status_code=400, detail="Недопустимый путь (path traversal запрещён).")
    if any(p.startswith(".") for p in parts):
        raise HTTPException(status_code=400, detail="Доступ к служебным каталогам хранилища запрещён.")

    root = Path(VAULT_DIR).resolve()
    target = (root / Path(*parts)).resolve() if parts else root

    try:
        rel = target.relative_to(root)
        if not allow_root and str(rel) == ".":
            raise HTTPException(status_code=400, detail="Действие над корневым каталогом недопустимо.")
    except ValueError:
        raise HTTPException(status_code=400, detail="Выход за пределы хранилища запрещён.")

    return target


def vault_path(filename: Optional[str]) -> Path:
    """Путь к файлу внутри хранилища (в корне или подпапке)."""
    if not filename:
        raise HTTPException(status_code=400, detail="Некорректное имя файла.")
    return resolve_vault_path(filename, allow_root=False)


def static_path(full_path: str) -> Optional[Path]:
    """Путь внутри каталога сборки; None, если путь ведёт за его пределы."""
    root = DIST_DIR.resolve()
    target = (root / full_path).resolve()
    if target != root and root not in target.parents:
        return None
    return target


def _extract_header_slice(head: bytes) -> bytes:
    """Возвращает заголовочную часть контейнера.

    Для бинарного формата v2 (однострочный JSON + '\\n' + сырой шифротекст)
    отсекает бинарный шифротекст после первой строки, чтобы regex работал
    строго по JSON-заголовку.
    """
    nl = head.find(b"\n")
    if nl > 1 and head[nl - 1 : nl] == b"}":
        return head[:nl]
    return head


def is_modalcloud_container(head: bytes) -> bool:
    """Проверяет, что загружаемый блок — полноценный контейнер ModalCloud (v1 или v2).

    Заглушки вида {"format":"MODALCLOUD"} без параметров шифрования
    контейнером не считаются: такие файлы остались от старых версий.
    """
    header = _extract_header_slice(head)
    if header.lstrip()[:1] != b"{":
        return False
    if CONTAINER_HEADER_RE.search(header) is None:
        return False
    for key in CONTAINER_REQUIRED_KEYS:
        if re.search(rb'"%s"\s*:' % key.encode("ascii"), header) is None:
            return False
    return True


CONTAINER_META_KEYS = (
    "format", "version", "cipher", "kdf", "iterations",
    "originalName", "originalType", "originalSize", "isFolder", "folderName", "fileCount",
    "scope", "epoch",
)


def parse_container_meta(head: bytes) -> dict:
    """Извлекает метаданные контейнера из начала файла, не читая шифротекст."""
    header = _extract_header_slice(head)
    text = header.decode("utf-8", errors="replace")
    meta: dict = {}
    for key in CONTAINER_META_KEYS:
        match = re.search(r'"%s"\s*:\s*("([^"\\]|\\.)*"|true|false|-?\d+)' % re.escape(key), text)
        if not match:
            continue
        raw = match.group(1)
        if raw.startswith('"'):
            meta[key] = raw[1:-1]
        elif raw in ("true", "false"):
            meta[key] = raw == "true"
        else:
            try:
                meta[key] = int(raw)
            except ValueError:
                meta[key] = raw
    return meta


def read_container_meta(path: Path) -> Optional[dict]:
    """Метаданные контейнера по файлу; None, если это не контейнер ModalCloud."""
    try:
        with open(path, "rb") as handle:
            head = handle.read(CONTAINER_HEADER_LIMIT)
    except OSError:
        return None
    if not is_modalcloud_container(head):
        return None
    meta = parse_container_meta(head)
    return meta if meta.get("format") == "MODALCLOUD" else None


_volume_sync_locks: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()
_volume_io_state: dict = {"active": 0, "last_reload": 0.0}
VOLUME_RELOAD_MIN_INTERVAL = 1.0


def _get_volume_sync_lock() -> asyncio.Lock:
    """Возвращает asyncio.Lock, привязанный к текущему event loop."""
    loop = asyncio.get_running_loop()
    lock = _volume_sync_locks.get(loop)
    if lock is None:
        lock = asyncio.Lock()
        _volume_sync_locks[loop] = lock
    return lock


@contextlib.asynccontextmanager
async def volume_io_guard():
    """Координирует файловые операции в Volume с вызовами reload/commit.

    Не позволяет volume.reload() перемонтировать FUSE, пока идёт запись или
    создание каталогов в хранилище.
    """
    lock = _get_volume_sync_lock()
    async with lock:
        _volume_io_state["active"] += 1
    try:
        yield
    finally:
        _volume_io_state["active"] = max(0, _volume_io_state["active"] - 1)


def ensure_dir(path: Path) -> None:
    """Безопасно создаёт каталог в Modal Volume, избегая лишнего mkdir поверх существующего."""
    if path.is_dir():
        return
    for attempt in range(3):
        try:
            path.mkdir(parents=True, exist_ok=True)
            return
        except OSError as exc:
            if path.is_dir():
                return
            if exc.errno in (errno.EPERM, errno.EBUSY) and attempt < 2:
                time.sleep(0.15 * (attempt + 1))
                continue
            raise


async def commit_volume() -> None:
    """Фиксирует изменения Volume; ошибка не должна ломать сам запрос."""
    lock = _get_volume_sync_lock()
    async with lock:
        try:
            await run_in_threadpool(volume.commit)
            _metadata_state["dirty"] = False
        except Exception as exc:
            print(f"Volume commit error: {exc}")


async def reload_volume(force: bool = False) -> None:
    """Обновляет содержимое Volume из хранилища без гонки с активным I/O."""
    if _volume_io_state["active"] > 0:
        return
    lock = _get_volume_sync_lock()
    async with lock:
        if _volume_io_state["active"] > 0:
            return
        now = time.monotonic()
        if not force and (now - _volume_io_state["last_reload"] < VOLUME_RELOAD_MIN_INTERVAL):
            return
        try:
            await run_in_threadpool(volume.reload)
            _volume_io_state["last_reload"] = time.monotonic()
        except Exception as exc:
            print(f"Volume reload error: {exc}")


# --- API Endpoints ---
@api.get("/api/health")
async def health_check():
    return {
        "status": "ok",
        "app": "ModalCloud Vault",
        "maxUploadMb": MAX_UPLOAD_SIZE // (1024 * 1024),
        "maxUploadGb": MAX_UPLOAD_SIZE // (1024 * 1024 * 1024),
        "timestamp": int(time.time()),
    }


class AuthInitRequest(BaseModel):
    salt: str
    key: str
    setup_code: str = ""


@api.get("/api/auth/status")
async def auth_status(request: Request):
    """Состояние хранилища: настроено ли оно и какая соль используется."""
    remote_creds = _extract_remote_volume_headers(request)
    if remote_creds is not None:
        auth = await _load_remote_volume_auth(*remote_creds)
        initialized = bool(auth.get("key"))
        return {
            "initialized": initialized,
            "salt": auth.get("salt") if initialized else None,
            "iterations": AUTH_ITERATIONS,
            "label": AUTH_LABEL,
            "signature_window": AUTH_SIGNATURE_WINDOW,
            "key_id": auth.get("key_id") if initialized else None,
            "server_time": int(time.time()),
        }

    await reload_volume()
    auth = get_auth_state(force=True)
    initialized = bool(auth.get("key"))
    if not initialized:
        had_setup = setup_file().is_file()
        ensure_setup_code()
        if not had_setup:
            await commit_volume()
    return {
        "initialized": initialized,
        "salt": auth.get("salt") if initialized else None,
        "iterations": AUTH_ITERATIONS,
        "label": AUTH_LABEL,
        "signature_window": AUTH_SIGNATURE_WINDOW,
        "key_id": auth.get("key_id") if initialized else None,
        "server_time": int(time.time()),
    }


@api.post("/api/auth/init")
async def auth_init(req: AuthInitRequest):
    """Первичная настройка хранилища: сохраняет соль и ключ, полученные от клиента."""
    await reload_volume()
    auth = get_auth_state(force=True)
    if auth.get("key"):
        raise HTTPException(status_code=409, detail="Хранилище уже настроено.")

    salt = (req.salt or "").strip()
    key = (req.key or "").strip()
    if not salt or not key:
        raise HTTPException(status_code=400, detail="Некорректные параметры инициализации.")

    try:
        key_bytes = base64.b64decode(key, validate=True)
    except Exception:
        raise HTTPException(status_code=400, detail="Некорректный ключ инициализации.")
    if len(key_bytes) != 32:
        raise HTTPException(status_code=400, detail="Некорректная длина ключа инициализации.")

    if not check_setup_code(req.setup_code):
        raise HTTPException(status_code=403, detail="Неверный код настройки хранилища.")

    key_id = new_key_id()
    write_auth({
        "salt": salt,
        "key": key,
        "key_id": key_id,
        "created_at": int(time.time()),
        "version": 2,
    })
    drop_setup_code()
    await commit_volume()

    return {
        "ok": True,
        "initialized": True,
        "key_id": key_id,
        "iterations": AUTH_ITERATIONS,
        "server_time": int(time.time()),
    }


class AuthRekeyRequest(BaseModel):
    salt: str
    key: str


@api.get("/api/auth/state")
async def auth_state(request: Request):
    """Текущее состояние ключа хранилища (только для подписанных запросов).

    Отдаёт соль предыдущей эпохи, если она ещё доступна: клиенту она нужна,
    чтобы продолжить перешифровку файлов после смены мастер-пароля.
    """
    auth = getattr(request.state, "remote_auth_state", None) or get_auth_state()
    if not auth.get("key"):
        raise HTTPException(status_code=404, detail="Хранилище не настроено.")
    previous = auth.get("prev") if isinstance(auth.get("prev"), dict) else None
    now = int(time.time())
    prev_out = None
    if previous and int(previous.get("expires_at") or 0) > now:
        prev_out = {
            "salt": previous.get("salt"),
            "key_id": previous.get("key_id"),
            "expires_at": int(previous.get("expires_at") or 0),
        }
    return {
        "salt": auth.get("salt"),
        "key_id": auth.get("key_id"),
        "iterations": AUTH_ITERATIONS,
        "label": AUTH_LABEL,
        "prev": prev_out,
        "server_time": now,
    }


@api.post("/api/auth/rekey")
async def auth_rekey(req: AuthRekeyRequest):
    """Смена мастер-пароля: сервер принимает новый ключ.

    Запрос подписан текущим (старым) ключом — это проверяет middleware.
    Старый ключ ещё принимается в течение короткого окна (откат),
    а соль старой эпохи хранится дольше, чтобы клиент мог продолжить
    перешифровку файлов после обрыва связи.
    """
    await reload_volume()
    auth = get_auth_state(force=True)
    if not auth.get("key"):
        raise HTTPException(status_code=409, detail="Хранилище не настроено.")

    salt = (req.salt or "").strip()
    key = (req.key or "").strip()
    if not salt or not key:
        raise HTTPException(status_code=400, detail="Некорректные параметры смены пароля.")
    try:
        key_bytes = base64.b64decode(key, validate=True)
    except Exception:
        raise HTTPException(status_code=400, detail="Некорректный ключ.")
    if len(key_bytes) != 32:
        raise HTTPException(status_code=400, detail="Некорректная длина ключа.")
    if key == auth.get("key") and salt == auth.get("salt"):
        raise HTTPException(status_code=400, detail="Новый пароль совпадает с текущим.")

    now = int(time.time())
    key_id = new_key_id()
    write_auth({
        "salt": salt,
        "key": key,
        "key_id": key_id,
        "created_at": now,
        "version": 2,
        "prev": {
            "salt": auth.get("salt"),
            "key": auth.get("key"),
            "key_id": auth.get("key_id"),
            "expires_at": now + AUTH_MIGRATION_RETENTION,
            "signature_until": now + AUTH_REKEY_GRACE,
        },
    })
    await commit_volume()
    record_activity("auth", "Мастер-пароль изменён")

    return {
        "ok": True,
        "key_id": key_id,
        "salt": salt,
        "iterations": AUTH_ITERATIONS,
        "grace_seconds": AUTH_REKEY_GRACE,
        "server_time": now,
    }


def _build_breadcrumbs(current_rel: str) -> list[dict]:
    """Строит хлебные крошки для навигации по каталогам."""
    breadcrumbs = [{"name": "Корень", "path": ""}]
    if current_rel:
        cum_path = []
        for part in current_rel.split("/"):
            cum_path.append(part)
            breadcrumbs.append({"name": part, "path": "/".join(cum_path)})
    return breadcrumbs


def _strip_vault_prefix(entry_path: str) -> str:
    """Убирает ведущий префикс /vault/ из пути Modal Volume."""
    epath = str(entry_path or "").replace("\\", "/").lstrip("/")
    if epath == "vault":
        return ""
    if epath.startswith("vault/"):
        return epath[len("vault/"):]
    return epath


def _is_hidden_rel_path(rel_path: str) -> bool:
    """Проверяет, содержит ли путь скрытые или служебные сегменты, начинающиеся с '.'."""
    return any(part.startswith(".") for part in rel_path.split("/") if part)


@api.get("/api/files")
async def list_vault_files(
    request: Request,
    path: str = "",
    sort: str = "modified",
    order: str = "desc",
):
    """Отдаёт содержимое каталога хранилища с метаданными, сортировкой и отметками."""
    sort_key = (sort or "modified").lower()
    if sort_key not in {"name", "size", "modified"}:
        sort_key = "modified"
    reverse = (order or "desc").lower() != "asc"

    remote_creds = _extract_remote_volume_headers(request)
    if remote_creds is not None:
        current_rel = _normalize_remote_rel(path)
        remote_dir = f"/vault/{current_rel}" if current_rel else "/vault"
        vol = await _open_remote_volume(remote_creds)
        try:
            entries = await vol.listdir.aio(remote_dir, recursive=True)
        except FileNotFoundError:
            if not current_rel:
                entries = []
            else:
                raise HTTPException(status_code=404, detail="Каталог не найден.")
        except Exception as exc:
            if not current_rel and "not found" in str(exc).lower():
                entries = []
            else:
                raise HTTPException(status_code=404, detail=f"Каталог не найден: {exc}")

        folders = []
        files = []
        total_size = 0
        sub_sizes: dict[str, int] = {}
        sub_file_counts: dict[str, int] = {}
        sub_direct_counts: dict[str, int] = {}
        prefix_slash = f"{current_rel}/" if current_rel else ""

        for entry in entries:
            epath = _strip_vault_prefix(getattr(entry, "path", ""))
            if not epath or epath == current_rel or _is_hidden_rel_path(epath):
                continue
            if prefix_slash:
                if not epath.startswith(prefix_slash):
                    continue
                rel_from_cur = epath[len(prefix_slash):]
            else:
                rel_from_cur = epath

            etype = getattr(entry.type, "value", entry.type)
            if "/" in rel_from_cur:
                top_name, rest = rel_from_cur.split("/", 1)
                if etype == 1:
                    sub_sizes[top_name] = sub_sizes.get(top_name, 0) + int(getattr(entry, "size", 0) or 0)
                    sub_file_counts[top_name] = sub_file_counts.get(top_name, 0) + 1
                if "/" not in rest:
                    sub_direct_counts[top_name] = sub_direct_counts.get(top_name, 0) + 1
                continue

            name = rel_from_cur
            mtime = int(getattr(entry, "mtime", 0) or 0)
            if etype == 2:
                folders.append({
                    "name": name,
                    "path": epath,
                    "modified": mtime,
                    "count": 0,
                    "file_count": 0,
                    "size": 0,
                })
            elif etype == 1:
                size = int(getattr(entry, "size", 0) or 0)
                total_size += size
                files.append({
                    "name": name,
                    "path": epath,
                    "size": size,
                    "modified": mtime,
                    "created": mtime,
                    "ext": Path(name).suffix.lower(),
                    "mime": guess_mime(name),
                    "starred": False,
                    "scope": None,
                    "locked": False,
                    "original_size": None,
                })

        for folder_item in folders:
            fname = folder_item["name"]
            folder_item["size"] = sub_sizes.get(fname, 0)
            folder_item["file_count"] = sub_file_counts.get(fname, 0)
            folder_item["count"] = sub_direct_counts.get(fname, 0)

        folders.sort(key=lambda item: item["name"].lower())
        if sort_key == "name":
            files.sort(key=lambda item: item["name"].lower(), reverse=reverse)
        elif sort_key == "size":
            files.sort(key=lambda item: (item["size"], item["name"].lower()), reverse=reverse)
        else:
            files.sort(key=lambda item: (item["modified"], item["name"].lower()), reverse=reverse)

        return {
            "current_path": current_rel,
            "breadcrumbs": _build_breadcrumbs(current_rel),
            "folders": folders,
            "files": files,
            "total_size": total_size,
            "count": len(files) + len(folders),
        }

    await reload_volume()

    root = vault_root()
    root.mkdir(parents=True, exist_ok=True)
    target_dir = resolve_vault_path(path, allow_root=True)

    if not target_dir.exists() or not target_dir.is_dir():
        raise HTTPException(status_code=404, detail="Каталог не найден.")

    def collect() -> dict:
        folders = []
        files = []
        total_size = 0
        stars = load_metadata().get("stars", {})
        # Legacy-файлы (не контейнеры ModalCloud) в пользовательский список не попадают.
        ensure_legacy_scan()
        hidden = legacy_paths()

        for entry in target_dir.iterdir():
            if entry.name.startswith("."):
                continue
            stat = entry.stat()
            rel = str(entry.relative_to(root)).replace("\\", "/")
            if rel in hidden:
                continue
            if entry.is_dir():
                sub_count = len([
                    x for x in entry.iterdir()
                    if not x.name.startswith(".")
                    and str(x.relative_to(root)).replace("\\", "/") not in hidden
                ])
                folder_bytes, folder_files = dir_stats(entry, root=root, hidden=hidden)
                folders.append({
                    "name": entry.name,
                    "path": rel,
                    "modified": int(stat.st_mtime),
                    "count": sub_count,
                    "file_count": folder_files,
                    "size": folder_bytes,
                })
            elif entry.is_file():
                size = stat.st_size
                total_size += size
                meta = read_container_meta(entry)
                files.append({
                    "name": entry.name,
                    "path": rel,
                    "size": size,
                    "modified": int(stat.st_mtime),
                    "created": int(stat.st_ctime),
                    "ext": entry.suffix.lower(),
                    "mime": guess_mime(entry.name),
                    "starred": rel in stars,
                    "scope": (meta.get("scope") or "master") if meta else None,
                    "locked": bool(meta and meta.get("scope") == "file"),
                    "original_size": meta.get("originalSize") if (meta and isinstance(meta.get("originalSize"), int)) else None,
                })

        folders.sort(key=lambda item: item["name"].lower())
        if sort_key == "name":
            files.sort(key=lambda item: item["name"].lower(), reverse=reverse)
        elif sort_key == "size":
            files.sort(key=lambda item: (item["size"], item["name"].lower()), reverse=reverse)
        else:
            files.sort(key=lambda item: (item["modified"], item["name"].lower()), reverse=reverse)

        current_rel = str(target_dir.relative_to(root)).replace("\\", "/")
        if current_rel == ".":
            current_rel = ""

        # Хлебные крошки для удобной навигации
        return {
            "current_path": current_rel,
            "breadcrumbs": _build_breadcrumbs(current_rel),
            "folders": folders,
            "files": files,
            "total_size": total_size,
            "count": len(files) + len(folders)
        }

    result = await run_in_threadpool(collect)
    return result


@api.get("/api/folders")
async def list_all_folders(request: Request):
    """Возвращает список всех папок в Modal Volume для быстрых селекторов и перемещения."""
    remote_creds = _extract_remote_volume_headers(request)
    if remote_creds is not None:
        vol = await _open_remote_volume(remote_creds)
        try:
            entries = await vol.listdir.aio("/vault", recursive=True)
        except Exception:
            entries = []
        dirs = []
        for entry in entries:
            etype = getattr(entry.type, "value", entry.type)
            if etype != 2:
                continue
            epath = _strip_vault_prefix(getattr(entry, "path", ""))
            if not epath or _is_hidden_rel_path(epath):
                continue
            dirs.append(epath)
        dirs = sorted(set(dirs), key=str.lower)
        return {"folders": dirs}

    await reload_volume()
    root = vault_root()
    root.mkdir(parents=True, exist_ok=True)

    def get_all_dirs() -> list[str]:
        dirs = []
        for dirpath, dirnames, _ in os.walk(root):
            dirnames[:] = [d for d in dirnames if not d.startswith(".")]
            p = Path(dirpath)
            if p != root:
                rel = str(p.relative_to(root)).replace("\\", "/")
                dirs.append(rel)
        dirs.sort(key=lambda s: s.lower())
        return dirs

    all_dirs = await run_in_threadpool(get_all_dirs)
    return {"folders": all_dirs}


@api.get("/api/sync/tree")
async def list_sync_tree(request: Request, base: str = ""):
    """Возвращает плоский индекс всех папок и файлов внутри base за один запрос."""
    remote_creds = _extract_remote_volume_headers(request)
    if remote_creds is not None:
        current_rel = _normalize_remote_rel(base)
        remote_dir = f"/vault/{current_rel}" if current_rel else "/vault"
        vol = await _open_remote_volume(remote_creds)
        try:
            entries = await vol.listdir.aio(remote_dir, recursive=True)
        except FileNotFoundError:
            return {"folders": [], "files": []}
        except Exception as exc:
            if "not found" in str(exc).lower():
                return {"folders": [], "files": []}
            raise HTTPException(status_code=500, detail=f"Ошибка чтения дерева каталогов: {exc}")

        folders = []
        files = []
        for entry in entries:
            epath = _strip_vault_prefix(getattr(entry, "path", ""))
            if not epath or epath == current_rel or _is_hidden_rel_path(epath):
                continue
            name = epath.rsplit("/", 1)[-1]
            etype = getattr(entry.type, "value", entry.type)
            mtime = int(getattr(entry, "mtime", 0) or 0)
            if etype == 2:
                folders.append({
                    "name": name,
                    "path": epath,
                    "modified": mtime,
                })
            elif etype == 1:
                files.append({
                    "name": name,
                    "path": epath,
                    "size": int(getattr(entry, "size", 0) or 0),
                    "modified": mtime,
                    "scope": "master",
                    "locked": False,
                })
        return {"folders": folders, "files": files}

    await reload_volume()
    root = vault_root()
    root.mkdir(parents=True, exist_ok=True)
    target_dir = resolve_vault_path(base, allow_root=True)
    if not target_dir.exists() or not target_dir.is_dir():
        return {"folders": [], "files": []}

    def collect() -> dict:
        ensure_legacy_scan()
        hidden = legacy_paths()
        folders = []
        files = []
        for dirpath, dirnames, filenames in os.walk(target_dir):
            cur_p = Path(dirpath)
            valid_dirs = []
            for d in dirnames:
                if d.startswith("."):
                    continue
                dp = cur_p / d
                rel = str(dp.relative_to(root)).replace("\\", "/")
                if rel in hidden:
                    continue
                valid_dirs.append(d)
                try:
                    mtime = int(dp.stat().st_mtime)
                except OSError:
                    mtime = 0
                folders.append({
                    "name": d,
                    "path": rel,
                    "modified": mtime,
                })
            dirnames[:] = valid_dirs

            for fn in filenames:
                if fn.startswith("."):
                    continue
                fp = cur_p / fn
                rel = str(fp.relative_to(root)).replace("\\", "/")
                if rel in hidden:
                    continue
                try:
                    st = fp.stat()
                except OSError:
                    continue
                meta = read_container_meta(fp)
                scope = (meta.get("scope") or "master") if meta else "master"
                files.append({
                    "name": fn,
                    "path": rel,
                    "size": int(st.st_size),
                    "modified": int(st.st_mtime),
                    "scope": scope,
                    "locked": bool(meta and meta.get("scope") == "file"),
                })
        return {"folders": folders, "files": files}

    return await run_in_threadpool(collect)


@api.get("/api/folders/tree")
async def list_folder_tree(request: Request):
    """Возвращает дерево папок хранилища для боковой панели навигации."""
    remote_creds = _extract_remote_volume_headers(request)
    if remote_creds is not None:
        vol = await _open_remote_volume(remote_creds)
        try:
            entries = await vol.listdir.aio("/vault", recursive=True)
        except Exception:
            entries = []
        dir_paths: set[str] = set()
        for entry in entries:
            etype = getattr(entry.type, "value", entry.type)
            if etype != 2:
                continue
            epath = _strip_vault_prefix(getattr(entry, "path", ""))
            if epath and not _is_hidden_rel_path(epath):
                dir_paths.add(epath)

        children_map: dict[str, list[str]] = {}
        for dp in sorted(dir_paths, key=str.lower):
            parent = dp.rsplit("/", 1)[0] if "/" in dp else ""
            children_map.setdefault(parent, []).append(dp)

        def build_remote(parent: str) -> list[dict]:
            nodes = []
            for dp in sorted(children_map.get(parent, []), key=str.lower):
                nodes.append({
                    "name": dp.rsplit("/", 1)[-1],
                    "path": dp,
                    "children": build_remote(dp),
                })
            return nodes

        return {"tree": build_remote("")}

    await reload_volume()
    root = vault_root()
    root.mkdir(parents=True, exist_ok=True)

    def build() -> list[dict]:
        def walk(directory: Path, prefix: str) -> list[dict]:
            nodes = []
            try:
                entries = sorted(directory.iterdir(), key=lambda e: e.name.lower())
            except OSError:
                return nodes
            for entry in entries:
                if entry.name.startswith(".") or not entry.is_dir():
                    continue
                rel = f"{prefix}/{entry.name}" if prefix else entry.name
                nodes.append({
                    "name": entry.name,
                    "path": rel,
                    "children": walk(entry, rel),
                })
            return nodes

        return walk(root, "")

    tree = await run_in_threadpool(build)
    return {"tree": tree}


@api.post("/api/folders")
async def create_folder(request: Request, req: FolderCreateRequest):
    raw_name = (req.name or "").strip().replace("\\", "/")
    raw_parts = [p for p in raw_name.split("/") if p]
    if not raw_parts:
        raise HTTPException(status_code=400, detail="Недопустимое имя папки.")
    if any(p.startswith(".") for p in raw_parts):
        raise HTTPException(status_code=400, detail="Недопустимое имя папки (служебные имена запрещены).")
    parts = [sanitize_filename(p) for p in raw_parts]
    if not parts:
        raise HTTPException(status_code=400, detail="Недопустимое имя папки.")

    remote_creds = _extract_remote_volume_headers(request)
    if remote_creds is not None:
        parent_rel = _normalize_remote_rel(req.path or "")
        rel_path = "/".join([p for p in [parent_rel, *parts] if p])
        vol = await _open_remote_volume(remote_creds)
        async with vol.batch_upload.aio(force=True) as batch:
            batch.put_file(io.BytesIO(b""), f"/vault/{rel_path}/.modalcloud_dir")
        return {
            "ok": True,
            "name": parts[-1],
            "path": rel_path,
            "message": f"Папка '{parts[-1]}' успешно создана в Modal Volume.",
        }

    root = vault_root()

    parent = resolve_vault_path(req.path or "", allow_root=True)
    if not parent.exists():
        parent.mkdir(parents=True, exist_ok=True)
    elif not parent.is_dir():
        raise HTTPException(status_code=400, detail="Указанный родительский путь не является папкой.")

    target = parent / Path(*parts)
    if target.exists():
        raise HTTPException(status_code=409, detail=f"Объект с именем '{parts[-1]}' уже существует.")

    target.mkdir(parents=True, exist_ok=True)
    await commit_volume()

    rel_path = str(target.relative_to(root)).replace("\\", "/")
    return {
        "ok": True,
        "name": parts[-1],
        "path": rel_path,
        "message": f"Папка '{parts[-1]}' успешно создана в Modal Volume."
    }


@api.delete("/api/folders/{folderpath:path}")
async def delete_folder(folderpath: str, recursive: bool = False):
    target = resolve_vault_path(folderpath, allow_root=False)
    if not target.exists() or not target.is_dir():
        raise HTTPException(status_code=404, detail="Папка не найдена в хранилище.")

    entries = [x for x in target.iterdir() if not x.name.startswith(".")]
    if len(entries) > 0 and not recursive:
        raise HTTPException(
            status_code=400,
            detail=f"Папка '{target.name}' не пуста ({len(entries)} объектов). Подтвердите удаление содержимого (recursive=true)."
        )

    await run_in_threadpool(shutil.rmtree, target)
    await commit_volume()

    return {"ok": True, "message": f"Папка '{target.name}' успешно удалена из Modal Volume."}


@api.post("/api/move")
async def move_item(req: MoveRequest):
    root = Path(VAULT_DIR).resolve()
    src = resolve_vault_path(req.source, allow_root=False)
    if not src.exists():
        raise HTTPException(status_code=404, detail="Исходный файл или папка не найдены.")

    # Целевая папка (может быть корнем хранилища "")
    dest_dir = resolve_vault_path(req.destination, allow_root=True)
    if not dest_dir.exists() or not dest_dir.is_dir():
        raise HTTPException(status_code=404, detail="Целевая папка не найдена в хранилище.")

    target_name = sanitize_filename(req.new_name) if req.new_name else src.name
    dst = dest_dir / target_name

    # Проверка на перемещение на то же самое место
    if dst.resolve() == src.resolve():
        return {
            "ok": True,
            "source": req.source,
            "destination": str(dst.relative_to(root)).replace("\\", "/"),
            "message": "Исходный и целевой пути совпадают."
        }

    # Защита от перемещения папки внутрь самой себя или своего подкаталога
    if src.is_dir():
        try:
            dst.resolve().relative_to(src.resolve())
            raise HTTPException(status_code=400, detail="Нельзя переместить папку внутрь самой себя.")
        except ValueError:
            pass

    if dst.exists():
        raise HTTPException(status_code=409, detail=f"Объект '{dst.name}' уже существует в целевой папке.")

    dst.parent.mkdir(parents=True, exist_ok=True)
    await run_in_threadpool(shutil.move, str(src), str(dst))
    await commit_volume()

    rel_dst = str(dst.relative_to(root)).replace("\\", "/")
    record_activity("move", f"Объект «{src.name}» перемещён в «{rel_dst}»", rel_dst)
    return {
        "ok": True,
        "source": req.source,
        "destination": rel_dst,
        "message": f"Объект успешно перемещён в '{rel_dst}'."
    }


@api.post("/api/upload")
async def upload_encrypted_file(
    file: UploadFile = File(...),
    folder: Optional[str] = Form(None),
    folder_query: Optional[str] = Query(None, alias="folder"),
    rel_path: Optional[str] = Form(None),
):
    target_folder = folder if folder is not None else (folder_query or "")
    root = vault_root()
    parent_dir = resolve_vault_path(target_folder, allow_root=True)
    parent_dir = apply_rel_path(parent_dir, rel_path)
    parent_dir.mkdir(parents=True, exist_ok=True)

    clean_name = sanitize_filename(file.filename)
    dest_path = parent_dir / clean_name
    tmp_path = parent_dir / f".{clean_name}.part"

    if getattr(file, "size", None):
        await run_in_threadpool(check_quota, int(file.size))

    written = 0
    head = b""

    try:
        with open(tmp_path, "wb") as target:
            while True:
                chunk = await file.read(CHUNK_SIZE)
                if not chunk:
                    break
                if not head:
                    head = chunk[:CONTAINER_HEADER_LIMIT]
                written += len(chunk)
                if written > MAX_UPLOAD_SIZE:
                    raise HTTPException(
                        status_code=413,
                        detail=f"Файл превышает максимальный размер ({format_max_size(MAX_UPLOAD_SIZE)})."
                    )
                target.write(chunk)

        if written == 0:
            raise HTTPException(status_code=400, detail="Файл пуст.")

        if not is_modalcloud_container(head):
            raise HTTPException(
                status_code=400,
                detail="В хранилище принимаются только зашифрованные контейнеры ModalCloud (format: MODALCLOUD). "
                       "Зашифруйте файл в браузере перед загрузкой.",
            )

        os.replace(tmp_path, dest_path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise

    await commit_volume()

    rel_path = str(dest_path.relative_to(root)).replace("\\", "/")
    record_activity("upload", f"Файл «{clean_name}» загружен в хранилище", rel_path)
    return {
        "ok": True,
        "name": clean_name,
        "path": rel_path,
        "size": written,
        "message": f"Файл {clean_name} успешно сохранён в хранилище Modal Volume."
    }


def _upload_part_paths(parent_dir: Path, clean_name: str, clean_id: str) -> tuple[Path, Path]:
    part_path = parent_dir / f".{clean_name}.{clean_id}.part"
    meta_path = parent_dir / f".{clean_name}.{clean_id}.part.meta"
    return part_path, meta_path


def _read_upload_meta(meta_path: Path) -> Optional[dict]:
    if not meta_path.is_file():
        return None
    try:
        data = json.loads(meta_path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("uploaded_bytes"), int):
            return data
    except Exception:
        return None
    return None


def _write_upload_meta(meta_path: Path, data: dict) -> None:
    tmp_meta = meta_path.with_name(meta_path.name + ".tmp")
    tmp_meta.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp_meta, meta_path)


@api.get("/api/upload/status")
async def get_chunked_upload_status(
    file_id: str = Query(...),
    filename: str = Query(...),
    folder: Optional[str] = Query(None),
    rel_path: Optional[str] = Query(None),
):
    clean_id = "".join(c for c in file_id if c.isalnum() or c in "-_")[:64]
    if not clean_id:
        raise HTTPException(status_code=400, detail="Некорректный идентификатор сессии загрузки.")

    await reload_volume()
    clean_name = sanitize_filename(filename)
    parent_dir = resolve_vault_path(folder or "", allow_root=True)
    parent_dir = apply_rel_path(parent_dir, rel_path)
    part_path, meta_path = _upload_part_paths(parent_dir, clean_name, clean_id)

    meta = _read_upload_meta(meta_path)
    if part_path.is_file() and meta is not None:
        confirmed_bytes = int(meta.get("uploaded_bytes", 0))
        if confirmed_bytes >= 0 and part_path.stat().st_size >= confirmed_bytes:
            return {
                "ok": True,
                "exists": True,
                "file_id": clean_id,
                "uploaded_bytes": confirmed_bytes,
                "next_chunk_index": int(meta.get("next_chunk_index", 0)),
                "total_size": int(meta.get("total_size", 0)),
                "total_chunks": int(meta.get("total_chunks", 0)),
                "chunk_size": int(meta.get("chunk_size", 0)),
            }

    return {
        "ok": True,
        "exists": False,
        "file_id": clean_id,
        "uploaded_bytes": 0,
        "next_chunk_index": 0,
    }


@api.post("/api/upload/chunk")
async def upload_file_chunk(
    file: UploadFile = File(...),
    file_id: str = Form(...),
    chunk_index: int = Form(...),
    total_chunks: int = Form(...),
    total_size: int = Form(...),
    offset: Optional[int] = Form(None),
    chunk_size: Optional[int] = Form(None),
    folder: Optional[str] = Form(None),
    rel_path: Optional[str] = Form(None),
):
    if total_size > MAX_UPLOAD_SIZE:
        raise HTTPException(
            status_code=413,
            detail=f"Файл превышает максимальный размер ({format_max_size(MAX_UPLOAD_SIZE)})."
        )

    if chunk_index < 0 or total_chunks < 1 or chunk_index >= total_chunks:
        raise HTTPException(status_code=400, detail="Некорректные параметры части файла.")

    clean_id = "".join(c for c in file_id if c.isalnum() or c in "-_")[:64]
    if not clean_id:
        raise HTTPException(status_code=400, detail="Некорректный идентификатор сессии загрузки.")

    clean_name = sanitize_filename(file.filename)
    parent_dir = resolve_vault_path(folder or "", allow_root=True)
    parent_dir = apply_rel_path(parent_dir, rel_path)
    parent_dir.mkdir(parents=True, exist_ok=True)

    if chunk_index == 0:
        await run_in_threadpool(check_quota, int(total_size or 0))

    dest_path = parent_dir / clean_name
    part_path, meta_path = _upload_part_paths(parent_dir, clean_name, clean_id)

    if chunk_index > 0 and not part_path.exists():
        await reload_volume()

    meta = _read_upload_meta(meta_path)

    if offset is not None:
        write_offset = int(offset)
    elif chunk_index == 0:
        write_offset = 0
    elif meta is not None and chunk_index == int(meta.get("next_chunk_index", -1)):
        write_offset = int(meta.get("uploaded_bytes", 0))
    elif chunk_size is not None and chunk_size > 0:
        write_offset = chunk_index * int(chunk_size)
    elif meta is not None and int(meta.get("chunk_size", 0)) > 0:
        write_offset = chunk_index * int(meta["chunk_size"])
    else:
        write_offset = part_path.stat().st_size if part_path.exists() else 0

    if write_offset < 0:
        raise HTTPException(status_code=400, detail="Некорректное смещение части файла.")

    if chunk_index > 0:
        if not part_path.exists():
            raise HTTPException(
                status_code=409,
                detail="Временный файл загрузки не найден; требуется повторная синхронизация статуса.",
            )
        current_size = part_path.stat().st_size
        if write_offset > current_size:
            raise HTTPException(
                status_code=409,
                detail=f"Нарушен порядок частей (ожидалось смещение <= {current_size}, получено {write_offset}).",
            )

    head = b""
    written = 0
    mode = "wb" if (chunk_index == 0 or not part_path.exists()) else "r+b"
    try:
        with open(part_path, mode) as target:
            if mode == "r+b":
                target.seek(write_offset)
            while True:
                chunk_data = await file.read(CHUNK_SIZE)
                if not chunk_data:
                    break
                if not head:
                    head = chunk_data[:CONTAINER_HEADER_LIMIT]
                target.write(chunk_data)
                written += len(chunk_data)
            target.truncate(write_offset + written)
            target.flush()
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Ошибка записи части файла: {exc}")

    if chunk_index == 0 and not is_modalcloud_container(head):
        part_path.unlink(missing_ok=True)
        meta_path.unlink(missing_ok=True)
        raise HTTPException(
            status_code=400,
            detail="В хранилище принимаются только зашифрованные контейнеры ModalCloud (format: MODALCLOUD). "
                   "Зашифруйте файл в браузере перед загрузкой.",
        )

    uploaded_bytes = write_offset + written
    effective_chunk_size = int(
        chunk_size
        or (written if chunk_index == 0 else (meta.get("chunk_size", 0) if meta else 0))
    )
    _write_upload_meta(
        meta_path,
        {
            "file_id": clean_id,
            "filename": clean_name,
            "total_size": int(total_size),
            "total_chunks": int(total_chunks),
            "chunk_size": effective_chunk_size,
            "uploaded_bytes": uploaded_bytes,
            "next_chunk_index": chunk_index + 1,
            "updated_at": int(time.time()),
        },
    )

    if chunk_index == total_chunks - 1:
        if not part_path.exists() or part_path.stat().st_size == 0:
            part_path.unlink(missing_ok=True)
            meta_path.unlink(missing_ok=True)
            raise HTTPException(status_code=400, detail="Файл пуст или повреждён при передаче.")

        actual_size = part_path.stat().st_size
        if total_size > 0 and actual_size != total_size:
            part_path.unlink(missing_ok=True)
            meta_path.unlink(missing_ok=True)
            raise HTTPException(
                status_code=400,
                detail=f"Размер собранного файла ({actual_size}) не совпадает с ожидаемым ({total_size}).",
            )

        os.replace(part_path, dest_path)
        meta_path.unlink(missing_ok=True)
        await commit_volume()

        root = vault_root()
        rel_final = str(dest_path.relative_to(root)).replace("\\", "/")
        record_activity("upload", f"Файл «{clean_name}» загружен в хранилище", rel_final)
        return {
            "ok": True,
            "name": clean_name,
            "path": rel_final,
            "size": actual_size,
            "message": f"Файл {clean_name} успешно сохранён в хранилище Modal Volume."
        }

    await commit_volume()

    return {
        "ok": True,
        "chunk_index": chunk_index,
        "total_chunks": total_chunks,
        "uploaded_bytes": uploaded_bytes,
        "next_chunk_index": chunk_index + 1,
        "status": "chunk_received"
    }


@api.delete("/api/upload/abort")
async def abort_chunked_upload(
    file_id: str = Query(...),
    filename: str = Query(...),
    folder: Optional[str] = Query(None),
    rel_path: Optional[str] = Query(None),
):
    clean_id = "".join(c for c in file_id if c.isalnum() or c in "-_")[:64]
    clean_name = sanitize_filename(filename)
    parent_dir = resolve_vault_path(folder or "", allow_root=True)
    parent_dir = apply_rel_path(parent_dir, rel_path)
    part_path, meta_path = _upload_part_paths(parent_dir, clean_name, clean_id)
    changed = False
    if part_path.exists():
        part_path.unlink(missing_ok=True)
        changed = True
    if meta_path.exists():
        meta_path.unlink(missing_ok=True)
        changed = True
    if changed:
        await commit_volume()
    return {"ok": True, "message": "Временные части отменённой загрузки удалены."}


@api.get("/api/download/{filename:path}")
async def download_encrypted_file(filename: str, request: Request):
    remote_creds = _extract_remote_volume_headers(request)
    if remote_creds is not None:
        rel_path = _normalize_remote_rel(filename)
        if not rel_path or _is_hidden_rel_path(rel_path):
            raise HTTPException(status_code=400, detail="Некорректное имя файла.")
        vol = await _open_remote_volume(remote_creds)
        remote_file = f"/vault/{rel_path}"
        stream_iter = vol.read_file.aio(remote_file).__aiter__()
        try:
            first_chunk = await stream_iter.__anext__()
        except StopAsyncIteration:
            return Response(
                content=b"",
                media_type="application/octet-stream",
                headers={"Content-Disposition": f"attachment; filename*=UTF-8''{quote(Path(rel_path).name)}"},
            )
        except FileNotFoundError:
            raise HTTPException(status_code=404, detail="Файл не найден в хранилище.")
        except Exception as exc:
            if "not found" in str(exc).lower() or "notfound" in type(exc).__name__.lower():
                raise HTTPException(status_code=404, detail="Файл не найден в хранилище.")
            raise HTTPException(status_code=502, detail=f"Ошибка чтения удалённого хранилища: {exc}")

        async def _stream_remote():
            yield first_chunk
            async for chunk in stream_iter:
                yield chunk

        return StreamingResponse(
            _stream_remote(),
            media_type="application/octet-stream",
            headers={"Content-Disposition": f"attachment; filename*=UTF-8''{quote(Path(rel_path).name)}"},
        )

    await reload_volume()
    target = vault_path(filename)
    if not target.is_file():
        raise HTTPException(status_code=404, detail="Файл не найден в хранилище.")

    return FileResponse(
        path=str(target),
        filename=target.name,
        media_type="application/octet-stream"
    )


@api.delete("/api/files/{filename:path}")
async def delete_vault_file(filename: str, request: Request):
    remote_creds = _extract_remote_volume_headers(request)
    if remote_creds is not None:
        rel_path = _normalize_remote_rel(filename)
        if not rel_path or _is_hidden_rel_path(rel_path):
            raise HTTPException(status_code=400, detail="Некорректное имя файла.")
        vol = await _open_remote_volume(remote_creds)
        try:
            await vol.remove_file.aio(f"/vault/{rel_path}", recursive=False)
        except FileNotFoundError:
            raise HTTPException(status_code=404, detail="Файл не найден.")
        except Exception as exc:
            if "not found" in str(exc).lower() or "notfound" in type(exc).__name__.lower():
                raise HTTPException(status_code=404, detail="Файл не найден.")
            raise HTTPException(status_code=502, detail=f"Ошибка удаления из удалённого хранилища: {exc}")
        fname = Path(rel_path).name
        return {"ok": True, "message": f"Файл {fname} удалён из Modal Volume."}

    target = vault_path(filename)
    if not target.is_file():
        raise HTTPException(status_code=404, detail="Файл не найден.")

    await run_in_threadpool(target.unlink)
    await commit_volume()

    record_activity("delete", f"Файл «{target.name}» удалён", filename)
    return {"ok": True, "message": f"Файл {target.name} удалён из Modal Volume."}


# ================= ОБЛАЧНЫЕ ЭНДПОИНТЫ (Dropbox-подобный режим) =================

class RenameRequest(BaseModel):
    path: str
    new_name: str


class BulkRequest(BaseModel):
    action: str = "delete"
    paths: List[str] = []
    destination: Optional[str] = None


class TrashRequest(BaseModel):
    paths: List[str] = []


class TrashRestoreRequest(BaseModel):
    id: str


class StarRequest(BaseModel):
    path: str
    starred: bool = True


class ShareRequest(BaseModel):
    path: str
    password: Optional[str] = None
    expires_hours: Optional[int] = None


def move_to_trash(raw_paths: List[str]) -> tuple[list, list]:
    """Перемещает объекты в корзину. Возвращает (перемещённые, ошибки)."""
    root = vault_root()
    trash_root = trash_dir()
    trash_root.mkdir(parents=True, exist_ok=True)

    data = load_metadata()
    trash_meta = data.setdefault("trash", {})

    moved: list = []
    failed: list = []

    for raw_path in raw_paths:
        try:
            source = resolve_vault_path(raw_path, allow_root=False)
            if not source.exists():
                raise HTTPException(status_code=404, detail="Объект не найден в хранилище.")

            is_folder = source.is_dir()
            trash_id = uuid.uuid4().hex[:16]
            entry_dir = trash_root / trash_id
            entry_dir.mkdir(parents=True, exist_ok=True)
            target = entry_dir / source.name

            shutil.move(str(source), str(target))

            original_path = str(source.relative_to(root)).replace("\\", "/")
            trash_meta[trash_id] = {
                "original_path": original_path,
                "deleted_at": int(time.time()),
                "is_folder": is_folder,
                "name": source.name,
            }
            moved.append({
                "id": trash_id,
                "name": source.name,
                "original_path": original_path,
            })
        except HTTPException as exc:
            failed.append({"path": raw_path, "error": exc.detail})
        except Exception as exc:
            failed.append({"path": raw_path, "error": str(exc)})

    data["trash"] = trash_meta
    save_metadata(data)
    return moved, failed


@api.post("/api/rename")
async def rename_item(req: RenameRequest):
    """Переименовывает файл или папку в хранилище."""
    root = vault_root()
    source = resolve_vault_path(req.path, allow_root=False)
    if not source.exists():
        raise HTTPException(status_code=404, detail="Объект не найден в хранилище.")

    raw_name = (req.new_name or "").strip()
    if not raw_name or "/" in raw_name or "\\" in raw_name or raw_name in (".", ".."):
        raise HTTPException(status_code=400, detail="Недопустимое имя объекта.")
    if raw_name.startswith("."):
        raise HTTPException(status_code=400, detail="Недопустимое имя объекта (служебные имена запрещены).")
    if raw_name == source.name:
        raise HTTPException(status_code=400, detail="Имя объекта не изменилось.")

    target = source.parent / raw_name
    if target.exists():
        raise HTTPException(status_code=409, detail=f"Объект с именем '{raw_name}' уже существует.")

    await run_in_threadpool(shutil.move, str(source), str(target))
    await commit_volume()

    rel_path = str(target.relative_to(root)).replace("\\", "/")
    record_activity("rename", f"Объект «{source.name}» переименован в «{raw_name}»", rel_path)
    return {
        "ok": True,
        "path": rel_path,
        "message": f"Объект успешно переименован в «{raw_name}»."
    }


@api.post("/api/bulk")
async def bulk_action(req: BulkRequest):
    """Массовое действие над набором объектов: delete, move или trash."""
    action = (req.action or "").strip().lower()
    if action not in {"delete", "move", "trash"}:
        raise HTTPException(status_code=400, detail=f"Неизвестное действие «{req.action}».")

    processed = 0
    failed: list = []

    for raw_path in req.paths:
        try:
            source = resolve_vault_path(raw_path, allow_root=False)
            if not source.exists():
                raise HTTPException(status_code=404, detail="Объект не найден в хранилище.")

            if action == "delete":
                if source.is_dir():
                    shutil.rmtree(source)
                else:
                    source.unlink()
            elif action == "move":
                destination = resolve_vault_path(req.destination or "", allow_root=True)
                if not destination.exists() or not destination.is_dir():
                    raise HTTPException(status_code=404, detail="Целевая папка не найдена в хранилище.")
                target = destination / source.name
                if target.exists():
                    raise HTTPException(status_code=409, detail=f"Объект «{source.name}» уже существует в целевой папке.")
                shutil.move(str(source), str(target))
            else:
                move_to_trash([raw_path])

            processed += 1
        except HTTPException as exc:
            failed.append({"path": raw_path, "error": exc.detail})
        except Exception as exc:
            failed.append({"path": raw_path, "error": str(exc)})

    await commit_volume()
    return {
        "ok": True,
        "processed": processed,
        "failed": failed,
        "message": f"Обработано объектов: {processed}, с ошибками: {len(failed)}."
    }


@api.get("/api/search")
async def search_vault(q: str = Query(""), limit: int = Query(50)):
    """Ищет файлы и папки по имени без учёта регистра."""
    await reload_volume()
    root = vault_root()
    root.mkdir(parents=True, exist_ok=True)

    needle = (q or "").strip().lower()
    try:
        limit = max(1, min(int(limit), 500))
    except (TypeError, ValueError):
        limit = 50

    def collect() -> list[dict]:
        results: list[dict] = []
        ensure_legacy_scan()
        hidden = legacy_paths()
        for base, dirs, files in os.walk(root):
            dirs[:] = [d for d in dirs if d not in RESERVED_NAMES and not d.startswith(".")]
            for name in list(dirs) + list(files):
                if name.startswith("."):
                    continue
                item = Path(base) / name
                try:
                    rel = str(item.relative_to(root)).replace("\\", "/")
                except ValueError:
                    continue
                if rel in hidden:
                    continue
                if needle and needle not in name.lower():
                    continue
                try:
                    stat = item.stat()
                except OSError:
                    continue
                is_folder = item.is_dir()
                meta = None if is_folder else read_container_meta(item)
                results.append({
                    "name": name,
                    "path": rel,
                    "size": dir_size(item) if is_folder else stat.st_size,
                    "modified": int(stat.st_mtime),
                    "ext": item.suffix.lower(),
                    "mime": guess_mime(name),
                    "is_folder": is_folder,
                    "scope": ((meta.get("scope") or "master") if meta else None) if not is_folder else None,
                    "locked": bool(meta and meta.get("scope") == "file") if not is_folder else False,
                })
        results.sort(key=lambda item: item["name"].lower())
        return results[:limit]

    results = await run_in_threadpool(collect)
    return {"query": q or "", "count": len(results), "results": results}


@api.get("/api/stats")
async def vault_stats():
    """Отдаёт статистику использования хранилища: размер, квоту, количество объектов."""
    await reload_volume()
    root = vault_root()
    root.mkdir(parents=True, exist_ok=True)

    def collect() -> tuple[int, int, int, int]:
        total = 0
        files_count = 0
        folders_count = 0
        legacy_count = 0
        # Legacy-файлы не контейнеры ModalCloud: в статистику пользователя не входят.
        ensure_legacy_scan()
        hidden = legacy_paths()
        for base, dirs, files in os.walk(root):
            dirs[:] = [d for d in dirs if d not in RESERVED_NAMES and not d.startswith(".")]
            folders_count += len(dirs)
            for name in files:
                if name.startswith("."):
                    continue
                try:
                    rel = str((Path(base) / name).relative_to(root)).replace("\\", "/")
                except ValueError:
                    continue
                if rel in hidden:
                    legacy_count += 1
                    continue
                try:
                    total += (Path(base) / name).stat().st_size
                except OSError:
                    continue
                files_count += 1
        return total, files_count, folders_count, legacy_count

    total, files_count, folders_count, legacy_count = await run_in_threadpool(collect)
    percent = round(total / QUOTA_BYTES * 100, 2) if QUOTA_BYTES else 0.0
    return {
        "total_size": total,
        "used_bytes": total,
        "quota_bytes": QUOTA_BYTES,
        "file_count": files_count,
        "folder_count": folders_count,
        "legacy_count": legacy_count,
        "percent": percent,
    }


@api.get("/api/manifest")
async def legacy_manifest_endpoint():
    """Манифест legacy-файлов: что найдено, что в карантине, что удалено."""
    await reload_volume()
    found = await run_in_threadpool(ensure_legacy_scan, True)
    items = legacy_manifest()
    return {
        "items": items,
        "count": len(items),
        "newly_detected": len(found),
        "scanned_at": int(time.time()),
    }


class LegacyActionRequest(BaseModel):
    ids: List[str] = []


def _select_legacy_items(ids: List[str]) -> list[dict]:
    """Выбирает legacy-записи по идентификаторам (пустой список — все найденные)."""
    items = load_legacy_state()
    wanted = {str(i) for i in (ids or [])}
    if not wanted:
        return [item for item in items.values() if isinstance(item, dict)]
    return [
        item for key, item in items.items()
        if isinstance(item, dict) and (key in wanted or item.get("id") in wanted)
    ]


@api.post("/api/legacy/quarantine")
async def legacy_quarantine(req: LegacyActionRequest):
    """Переносит legacy-файлы в карантин .legacy (файлы не удаляются)."""
    await reload_volume()
    moved: list[dict] = []
    skipped: list[dict] = []

    def act() -> None:
        for item in _select_legacy_items(req.ids):
            if item.get("state") == "quarantined":
                skipped.append({"id": item.get("id"), "reason": "already_quarantined"})
                continue
            current, original = _legacy_target_paths(item)
            if not current or not original:
                skipped.append({"id": item.get("id"), "reason": "not_found"})
                continue
            target = legacy_dir() / str(item.get("id")) / str(item.get("path"))
            try:
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(current), str(target))
            except (OSError, shutil.Error) as exc:
                skipped.append({"id": item.get("id"), "reason": f"move_failed: {exc}"})
                continue
            item["state"] = "quarantined"
            item["quarantined_at"] = int(time.time())
            moved.append({"id": item.get("id"), "path": item.get("path")})
        if moved:
            save_legacy_state()

    await run_in_threadpool(act)
    await commit_volume()
    return {"ok": True, "moved": moved, "skipped": skipped, "count": len(moved)}


@api.post("/api/legacy/restore")
async def legacy_restore(req: LegacyActionRequest):
    """Возвращает файлы из карантина на прежние места."""
    await reload_volume()
    restored: list[dict] = []
    skipped: list[dict] = []

    def act() -> None:
        for item in _select_legacy_items(req.ids):
            if item.get("state") != "quarantined":
                skipped.append({"id": item.get("id"), "reason": "not_quarantined"})
                continue
            current, original = _legacy_target_paths(item)
            if not current or not original:
                skipped.append({"id": item.get("id"), "reason": "not_found"})
                continue
            try:
                original.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(current), str(original))
            except (OSError, shutil.Error) as exc:
                skipped.append({"id": item.get("id"), "reason": f"move_failed: {exc}"})
                continue
            item["state"] = "detected"
            item.pop("quarantined_at", None)
            restored.append({"id": item.get("id"), "path": item.get("path")})
        if restored:
            save_legacy_state()

    await run_in_threadpool(act)
    await commit_volume()
    return {"ok": True, "restored": restored, "skipped": skipped, "count": len(restored)}


@api.post("/api/legacy/purge")
async def legacy_purge(req: LegacyActionRequest):
    """Удаляет legacy-файлы безвозвратно (действие необратимо)."""
    await reload_volume()
    purged: list[dict] = []
    skipped: list[dict] = []

    def act() -> None:
        for item in _select_legacy_items(req.ids):
            current, _ = _legacy_target_paths(item)
            if not current:
                skipped.append({"id": item.get("id"), "reason": "not_found"})
                continue
            try:
                if current.is_file():
                    current.unlink()
                elif current.is_dir():
                    shutil.rmtree(current, ignore_errors=True)
            except OSError as exc:
                skipped.append({"id": item.get("id"), "reason": f"delete_failed: {exc}"})
                continue
            item["state"] = "purged"
            item["purged_at"] = int(time.time())
            purged.append({"id": item.get("id"), "path": item.get("path")})
        if purged:
            save_legacy_state()

    await run_in_threadpool(act)
    await commit_volume()
    record_activity("legacy", f"Удалено legacy-объектов: {len(purged)}")
    return {"ok": True, "purged": purged, "skipped": skipped, "count": len(purged)}


@api.get("/api/activity")
async def vault_activity(limit: int = Query(30)):
    """Отдаёт ленту последних действий в хранилище."""
    await reload_volume()
    try:
        limit = max(1, min(int(limit), MAX_ACTIVITY_ITEMS))
    except (TypeError, ValueError):
        limit = 30
    items = load_metadata().get("activity", [])
    return {"items": items[:limit]}


@api.post("/api/star")
async def set_star(req: StarRequest):
    """Ставит или снимает отметку «Избранное»."""
    resolve_vault_path(req.path, allow_root=False)
    rel_path = (req.path or "").strip().replace("\\", "/").strip("/")

    data = load_metadata()
    stars = data.setdefault("stars", {})
    if req.starred:
        stars[rel_path] = int(time.time())
    else:
        stars.pop(rel_path, None)
    save_metadata(data)

    return {"ok": True, "starred": bool(req.starred), "path": rel_path}


@api.get("/api/starred")
async def list_starred():
    """Возвращает список путей, отмеченных как избранные."""
    await reload_volume()
    return {"paths": list(load_metadata().get("stars", {}).keys())}


@api.post("/api/trash")
async def trash_items(req: TrashRequest):
    """Перемещает объекты в корзину."""
    moved, failed = move_to_trash(req.paths or [])
    await commit_volume()
    return {
        "ok": True,
        "moved": moved,
        "failed": failed,
        "message": f"В корзину перемещено объектов: {len(moved)}, с ошибками: {len(failed)}."
    }


@api.get("/api/trash")
async def list_trash():
    """Возвращает содержимое корзины."""
    await reload_volume()
    root = vault_root()
    trash_root = trash_dir()
    trash_meta = load_metadata().get("trash", {})

    items: list[dict] = []
    if trash_root.is_dir():
        for entry in trash_root.iterdir():
            if not entry.is_dir():
                continue
            info = trash_meta.get(entry.name, {})
            stored = entry / info.get("name", "")
            if not stored.exists():
                continue
            items.append({
                "id": entry.name,
                "name": info.get("name", stored.name),
                "path": str(stored.relative_to(root)).replace("\\", "/"),
                "size": dir_size(stored) if info.get("is_folder") else stored.stat().st_size,
                "deleted_at": info.get("deleted_at", int(stored.stat().st_mtime)),
                "original_path": info.get("original_path", ""),
                "is_folder": bool(info.get("is_folder")),
            })

    items.sort(key=lambda item: item["deleted_at"], reverse=True)
    return {"items": items}


@api.post("/api/trash/restore")
async def restore_trash(req: TrashRestoreRequest):
    """Восстанавливает объект из корзины на прежнее место."""
    root = vault_root()
    data = load_metadata()
    trash_meta = data.setdefault("trash", {})
    info = trash_meta.get(req.id or "")
    entry_dir = trash_dir() / (req.id or "")

    if not info or not entry_dir.is_dir():
        raise HTTPException(status_code=404, detail="Запись корзины не найдена.")

    original_path = info.get("original_path", "")
    destination = resolve_vault_path(original_path, allow_root=False)
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        raise HTTPException(status_code=409, detail="Объект с таким именем уже существует.")

    stored = entry_dir / info.get("name", "")
    shutil.move(str(stored), str(destination))
    shutil.rmtree(entry_dir, ignore_errors=True)

    trash_meta.pop(req.id, None)
    data["trash"] = trash_meta
    save_metadata(data)
    await commit_volume()

    record_activity("restore", f"Объект «{info.get('name')}» восстановлен из корзины", original_path)
    return {
        "ok": True,
        "path": original_path,
        "message": f"Объект «{info.get('name')}» восстановлен."
    }


@api.delete("/api/trash")
async def purge_trash(id: Optional[str] = Query(None)):
    """Окончательно удаляет запись корзины (без id — очищает корзину целиком)."""
    data = load_metadata()
    trash_meta = data.setdefault("trash", {})
    ids = [id] if id else list(trash_meta.keys())

    for trash_id in ids:
        entry_dir = trash_dir() / (trash_id or "")
        if entry_dir.is_dir():
            shutil.rmtree(entry_dir, ignore_errors=True)
        trash_meta.pop(trash_id, None)

    data["trash"] = trash_meta
    save_metadata(data)
    await commit_volume()
    return {"ok": True, "message": "Корзина очищена."}


@api.post("/api/share")
async def create_share(req: ShareRequest):
    """Создаёт публичную ссылку на файл (опционально с паролем и сроком действия)."""
    target = resolve_vault_path(req.path, allow_root=False)
    if not target.is_file():
        raise HTTPException(status_code=404, detail="Файл не найден в хранилище.")

    token = secrets.token_urlsafe(18)
    expires_at = None
    if req.expires_hours:
        try:
            expires_at = int(time.time()) + int(req.expires_hours) * 3600
        except (TypeError, ValueError):
            expires_at = None

    data = load_metadata()
    shares = data.setdefault("shares", {})
    record = {
        "path": req.path,
        "expires_at": expires_at,
        "created_at": int(time.time()),
    }
    if req.password:
        # В метаданных сохраняется только хеш пароля.
        record.update(hash_share_password(str(req.password)))
    shares[token] = record
    save_metadata(data)
    record_activity("share", f"Создана ссылка на «{target.name}»", req.path)

    return {
        "ok": True,
        "token": token,
        "url": f"/api/share/{token}",
        "expires_at": expires_at,
        "password_required": bool(req.password),
    }


@api.get("/api/share/{token}")
async def download_share(token: str, password: Optional[str] = Query(None)):
    """Отдаёт файл по публичной ссылке."""
    data = load_metadata()
    share = data.get("shares", {}).get(token)
    if not share:
        raise HTTPException(status_code=404, detail="Ссылка не найдена.")

    if share.get("expires_at") and int(time.time()) > int(share["expires_at"]):
        raise HTTPException(status_code=410, detail="Срок действия ссылки истёк.")

    if not verify_share_password(share, password):
        return JSONResponse(
            status_code=401,
            content={"detail": "Для доступа к файлу требуется пароль.", "password_required": True},
        )

    target = resolve_vault_path(share.get("path", ""), allow_root=False)
    if not target.is_file():
        raise HTTPException(status_code=404, detail="Файл не найден в хранилище.")

    return FileResponse(
        path=str(target),
        filename=target.name,
        media_type=guess_mime(target.name),
        content_disposition_type="attachment",
    )


@api.get("/api/preview/{filename:path}")
async def preview_file(filename: str, meta: Optional[int] = Query(None)):
    """Отдаёт содержимое файла для предпросмотра (или метаданные при meta=1)."""
    await reload_volume()
    root = vault_root()
    target = resolve_vault_path(filename, allow_root=False)
    if not target.is_file():
        raise HTTPException(status_code=404, detail="Файл не найден в хранилище.")

    stat = target.stat()
    rel_path = str(target.relative_to(root)).replace("\\", "/")
    text_flag = is_text_file(target)
    container = read_container_meta(target)

    info = {
        "name": target.name,
        "path": rel_path,
        "size": stat.st_size,
        "mime": guess_mime(target.name),
        "ext": target.suffix.lower(),
        "is_text": text_flag,
        "is_container": container is not None,
        "container": container,
        "text": "",
        "modified": int(stat.st_mtime),
        "created": int(stat.st_ctime),
        "starred": rel_path in load_metadata().get("stars", {}),
    }

    if container is not None:
        # Контейнер: содержимое — шифротекст, показываем только метаданные.
        return JSONResponse(content=info)

    if meta:
        if text_flag:
            try:
                info["text"] = target.read_text(encoding="utf-8", errors="replace")[:MAX_PREVIEW_TEXT]
            except OSError:
                info["text"] = ""
        return info

    return FileResponse(
        path=str(target),
        filename=target.name,
        media_type=info["mime"],
        content_disposition_type="inline",
    )


@api.get("/api/thumb/{filename:path}")
async def thumbnail(filename: str):
    """Возвращает JPEG-миниатюру изображения (до 320 px по большей стороне)."""
    await reload_volume()
    target = resolve_vault_path(filename, allow_root=False)
    if not target.is_file():
        raise HTTPException(status_code=404, detail="Файл не найден в хранилище.")

    try:
        from PIL import Image
    except ImportError:
        raise HTTPException(status_code=500, detail="Генерация миниатюр недоступна в текущем окружении.")

    try:
        with Image.open(target) as image:
            image = image.convert("RGB")
            image.thumbnail((320, 320))
            buffer = io.BytesIO()
            image.save(buffer, format="JPEG", quality=82)
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=404, detail="Файл не является поддерживаемым изображением.")

    return Response(
        content=buffer.getvalue(),
        media_type="image/jpeg",
        headers={"Cache-Control": "public, max-age=3600"},
    )


@api.get("/api/bundle")
async def bundle_files(paths: str = Query(...), name: Optional[str] = Query(None)):
    """Собирает выбранные файлы и папки в ZIP-архив."""
    raw_paths = [p.strip() for p in (paths or "").split(",") if p.strip()]
    if not raw_paths:
        raise HTTPException(status_code=400, detail="Не выбрано ни одного объекта.")

    root = vault_root()

    def build() -> bytes:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
            for raw_path in raw_paths:
                source = resolve_vault_path(raw_path, allow_root=False)
                if not source.exists():
                    continue
                if source.is_dir():
                    for base, dirs, files in os.walk(source):
                        dirs[:] = [d for d in dirs if not d.startswith(".")]
                        for filename in files:
                            if filename.startswith("."):
                                continue
                            item = Path(base) / filename
                            archive.write(item, item.relative_to(root).as_posix())
                else:
                    archive.write(source, source.relative_to(root).as_posix())
        return buffer.getvalue()

    payload = await run_in_threadpool(build)
    filename = (name or "modalcloud.zip").strip() or "modalcloud.zip"
    if not filename.lower().endswith(".zip"):
        filename += ".zip"

    return Response(
        content=payload,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# ================= Прямой перенос Google Drive <-> Modal =================

GDRIVE_JOBS_MAX = 100
REMOTE_FLUSH_FILES = 300
REMOTE_FLUSH_BYTES = 512 * 1024 * 1024
REMOTE_FLUSH_INTERVAL_SEC = 45.0
REMOTE_STAGE_BACKPRESSURE_BYTES = 2 * 1024 * 1024 * 1024

MODAL_XFER_CONCURRENCY = 48
MODAL_XFER_LARGE_FILE_CONCURRENCY = 8
MODAL_XFER_LARGE_FILE_THRESHOLD = 64 * 1024 * 1024  # 64 МБ
MODAL_XFER_UPLOAD_CONCURRENCY = 2
MODAL_XFER_DELETE_CONCURRENCY = 16
MODAL_XFER_BATCH_FILES = 1000
MODAL_XFER_BATCH_BYTES = 1024 * 1024 * 1024  # 1 ГБ
MODAL_XFER_STAGE_BACKPRESSURE_BYTES = 3 * 1024 * 1024 * 1024
MODAL_XFER_LOCAL_COMMIT_FILES = 1000
MODAL_XFER_LOCAL_COMMIT_BYTES = 4 * 1024 * 1024 * 1024  # 4 ГБ
MODAL_XFER_LOCAL_COMMIT_INTERVAL_SEC = 120.0
_gdrive_jobs: dict[str, dict] = {}
_gdrive_tasks: dict[str, asyncio.Task] = {}


def _gdrive_http_client_factory() -> httpx.AsyncClient:
    """Создаёт HTTP-клиент для прямого обмена с Google Drive (переопределяется в тестах).

    Используем HTTP/1.1 (http2=False): Google Drive alt=media при HTTP/2 мультиплексирует
    все параллельные потоки и Range-чанки в один TCP-сокет (подверженный per-connection pacing
    и узкому flow-control окну pure-Python h2). На HTTP/1.1 пул открывает независимые
    TCP-соединения под каждый параллельный поток.
    """
    return httpx.AsyncClient(
        timeout=httpx.Timeout(connect=20.0, read=60.0, write=120.0, pool=60.0),
        limits=httpx.Limits(max_connections=128, max_keepalive_connections=64),
        http2=False,
        follow_redirects=True,
    )


class GDriveImportRequest(BaseModel):
    mode: str  # "oauth" | "public"
    file_id: Optional[str] = None
    url: Optional[str] = None
    access_token: Optional[str] = None
    refresh_token: Optional[str] = None
    client_id: Optional[str] = None
    client_secret: Optional[str] = None
    target_folder: Optional[str] = ""
    custom_name: Optional[str] = None
    expected_total_bytes: Optional[int] = None
    key_b64: str
    salt_b64: str
    iterations: int = 600_000
    target_modal_token_id: Optional[str] = None
    target_modal_token_secret: Optional[str] = None
    target_modal_volume_name: Optional[str] = None
    target_modal_environment: Optional[str] = None


class GDriveExportRequest(BaseModel):
    path: str
    access_token: str
    refresh_token: Optional[str] = None
    client_id: Optional[str] = None
    client_secret: Optional[str] = None
    drive_folder_id: Optional[str] = None
    custom_name: Optional[str] = None
    key_b64: str


class GDriveExportBatchRequest(BaseModel):
    folders: List[str] = []
    files: List[str] = []
    password: Optional[str] = None
    file_password: Optional[str] = None
    access_token: str
    refresh_token: Optional[str] = None
    client_id: Optional[str] = None
    client_secret: Optional[str] = None
    drive_folder_id: Optional[str] = None


class GDriveTransferItem(BaseModel):
    file_id: str
    name: Optional[str] = None
    is_folder: bool = False
    mime_type: Optional[str] = None
    size: Optional[int] = None


class GDriveToGDriveRequest(BaseModel):
    items: List[GDriveTransferItem] = []
    src_access_token: str
    src_refresh_token: Optional[str] = None
    src_client_id: Optional[str] = None
    src_client_secret: Optional[str] = None
    src_email: Optional[str] = None
    dst_access_token: str
    dst_refresh_token: Optional[str] = None
    dst_client_id: Optional[str] = None
    dst_client_secret: Optional[str] = None
    dst_email: Optional[str] = None
    dst_folder_id: Optional[str] = None


class ModalTransferItem(BaseModel):
    source_path: str
    rel_path: Optional[str] = None
    size: Optional[int] = None


class ModalTransferRequest(BaseModel):
    source_url: str
    source_auth_key_b64: str
    source_auth_label: str = "modalcloud-auth-v2"
    items: List[ModalTransferItem]
    source_folders: Optional[List[str]] = None
    target_folder: Optional[str] = ""
    delete_source: bool = False
    skip_existing: bool = False
    source_remote_headers: Optional[dict[str, str]] = None
    source_password: Optional[str] = None
    target_key_b64: Optional[str] = None
    target_salt_b64: Optional[str] = None
    target_iterations: int = 600_000
    target_modal_token_id: Optional[str] = None
    target_modal_token_secret: Optional[str] = None
    target_modal_volume_name: Optional[str] = None
    target_modal_environment: Optional[str] = None


_FINISHED_GDRIVE_JOB_STATUSES = frozenset({"done", "error", "cancelled"})


def _mark_job_started(job: dict) -> int:
    """Фиксирует переход задачи в статус running и время начала."""
    now = int(time.time())
    job["status"] = "running"
    if not job.get("started_at"):
        job["started_at"] = now
    job["updated_at"] = now
    return now


def _mark_job_finished(job: dict, status: str) -> int:
    """Фиксирует завершение задачи и время окончания."""
    now = int(time.time())
    job["status"] = status
    if not job.get("finished_at"):
        job["finished_at"] = now
    job["updated_at"] = now
    return now


class GDriveJobsClearRequest(BaseModel):
    statuses: Optional[List[str]] = None


def _decode_b64_exact(value: str, expected_len: int, field_name: str) -> bytes:
    try:
        raw = base64.b64decode(value or "", validate=True)
    except Exception:
        raise HTTPException(status_code=400, detail=f"Поле '{field_name}' содержит некорректные base64-данные.")
    if len(raw) != expected_len:
        raise HTTPException(
            status_code=400,
            detail=f"Поле '{field_name}' должно иметь длину {expected_len} байт.",
        )
    return raw


def _make_gdrive_speed_tracker() -> Callable[[int], int]:
    """Возвращает callback, вычисляющий сглаженную скорость передачи (байт/сек)."""
    now0 = time.monotonic()
    state = {"ts": now0, "active_ts": now0, "bytes": 0, "bps": 0.0}

    def _update(transferred: int) -> int:
        now = time.monotonic()
        if transferred < state["bytes"]:
            state["bytes"] = transferred
            state["ts"] = now
            state["active_ts"] = now
            return int(state["bps"])
        dt = now - state["ts"]
        delta = transferred - state["bytes"]
        if dt >= 0.8:
            if delta > 0:
                inst = delta / dt
                prev = state["bps"]
                state["bps"] = inst if prev <= 0 else (0.4 * inst + 0.6 * prev)
                state["active_ts"] = now
                state["bytes"] = transferred
            elif (now - state["active_ts"]) >= 2.0:
                idle_sec = now - state["active_ts"]
                if idle_sec >= 8.0:
                    state["bps"] = 0.0
                else:
                    state["bps"] *= 0.4 ** max(1.0, dt / 1.5)
                    if state["bps"] < 512.0:
                        state["bps"] = 0.0
            state["ts"] = now
        return int(state["bps"])

    return _update


def _is_modal_container() -> bool:
    """Возвращает True, если код выполняется внутри реального контейнера Modal."""
    return bool(os.environ.get("MODAL_TASK_ID") or os.environ.get("MODAL_IS_REMOTE") == "1")


def _register_gdrive_job(job: dict) -> None:
    _gdrive_jobs[job["id"]] = job
    if len(_gdrive_jobs) > GDRIVE_JOBS_MAX:
        # Сначала удаляем самые старые завершённые задачи
        ordered = sorted(_gdrive_jobs.values(), key=lambda item: item["created_at"])
        for candidate in ordered:
            if len(_gdrive_jobs) <= GDRIVE_JOBS_MAX:
                break
            if candidate["status"] in ("done", "error", "cancelled"):
                _gdrive_jobs.pop(candidate["id"], None)
                _gdrive_tasks.pop(candidate["id"], None)


async def _save_gdrive_job(job: dict) -> None:
    """Сохраняет состояние задачи в память и (в облаке Modal) в общий modal.Dict."""
    _register_gdrive_job(job)
    if not _is_modal_container():
        return
    try:
        await gdrive_jobs_dict.put.aio(job["id"], dict(job))
    except Exception as exc:
        print(f"GDrive job dict put error ({job.get('id')}): {exc!r}")


async def _prune_remote_gdrive_jobs() -> None:
    """Удаляет старые завершённые задачи из modal.Dict, если их больше GDRIVE_JOBS_MAX."""
    if not _is_modal_container():
        return
    try:
        items: list[tuple[str, dict]] = []
        async for key, val in gdrive_jobs_dict.items.aio():
            if isinstance(key, str) and not key.startswith("cancel:") and isinstance(val, dict):
                items.append((key, val))
        if len(items) <= GDRIVE_JOBS_MAX:
            return
        items.sort(key=lambda pair: int(pair[1].get("created_at") or 0))
        excess = len(items) - GDRIVE_JOBS_MAX
        for key, val in items:
            if excess <= 0:
                break
            if val.get("status") in ("done", "error", "cancelled"):
                await gdrive_jobs_dict.pop.aio(key, None)
                await gdrive_jobs_dict.pop.aio(f"cancel:{key}", None)
                excess -= 1
    except Exception as exc:
        print(f"GDrive job dict prune error: {exc!r}")


async def _load_gdrive_job(job_id: str) -> Optional[dict]:
    """Читает задачу из modal.Dict (в облаке) или из локального словаря."""
    if _is_modal_container():
        try:
            remote_job = await gdrive_jobs_dict.get.aio(job_id)
            if isinstance(remote_job, dict):
                _gdrive_jobs[job_id] = remote_job
                return remote_job
        except Exception as exc:
            print(f"GDrive job dict get error ({job_id}): {exc!r}")
    return _gdrive_jobs.get(job_id)


async def _list_gdrive_jobs() -> list[dict]:
    """Возвращает список последних задач прямого переноса."""
    if _is_modal_container():
        try:
            jobs: list[dict] = []
            async for key, val in gdrive_jobs_dict.items.aio():
                if isinstance(key, str) and not key.startswith("cancel:") and isinstance(val, dict):
                    jobs.append(val)
            jobs.sort(key=lambda item: (int(item.get("created_at") or 0), str(item.get("id") or "")), reverse=True)
            return jobs[:GDRIVE_JOBS_MAX]
        except Exception as exc:
            print(f"GDrive job dict list error: {exc!r}")
    jobs = sorted(
        _gdrive_jobs.values(),
        key=lambda item: (int(item.get("created_at") or 0), str(item.get("id") or "")),
        reverse=True,
    )
    return jobs[:GDRIVE_JOBS_MAX]


async def _delete_gdrive_job(job_id: str) -> None:
    """Удаляет завершённую/ошибочную/остановленную задачу из памяти и modal.Dict."""
    _gdrive_jobs.pop(job_id, None)
    _gdrive_tasks.pop(job_id, None)
    if _is_modal_container():
        try:
            await gdrive_jobs_dict.pop.aio(job_id, None)
            await gdrive_jobs_dict.pop.aio(f"cancel:{job_id}", None)
        except Exception as exc:
            print(f"GDrive job dict delete error ({job_id}): {exc!r}")


async def _clear_gdrive_jobs(statuses: set[str]) -> int:
    """Удаляет из истории все задачи с указанными статусами."""
    local_ids = [
        jid
        for jid, item in list(_gdrive_jobs.items())
        if isinstance(item, dict) and item.get("status") in statuses
    ]
    for jid in local_ids:
        _gdrive_jobs.pop(jid, None)
        _gdrive_tasks.pop(jid, None)

    deleted_ids = set(local_ids)
    if _is_modal_container():
        try:
            remote_ids: list[str] = []
            async for key, val in gdrive_jobs_dict.items.aio():
                if (
                    isinstance(key, str)
                    and not key.startswith("cancel:")
                    and isinstance(val, dict)
                    and val.get("status") in statuses
                ):
                    remote_ids.append(key)
            for key in remote_ids:
                await gdrive_jobs_dict.pop.aio(key, None)
                await gdrive_jobs_dict.pop.aio(f"cancel:{key}", None)
                deleted_ids.add(key)
        except Exception as exc:
            print(f"GDrive job dict clear error: {exc!r}")
    return len(deleted_ids)


async def _is_gdrive_job_cancelled(job_id: str) -> bool:
    """Проверяет флаг отмены задачи в modal.Dict или локальном состоянии."""
    if _is_modal_container():
        try:
            if await gdrive_jobs_dict.get.aio(f"cancel:{job_id}"):
                return True
        except Exception:
            pass
    local_job = _gdrive_jobs.get(job_id)
    return bool(local_job and local_job.get("status") == "cancelled")


async def _run_with_job_sync(job: dict, work_coro) -> None:
    """Выполняет корутину задачи, периодически синхронизируя прогресс и проверяя отмену."""
    job_id = job["id"]
    if _is_modal_container():
        existing = await _load_gdrive_job(job_id)
        if isinstance(existing, dict) and existing.get("call_id") and not job.get("call_id"):
            job["call_id"] = existing["call_id"]
        if await _is_gdrive_job_cancelled(job_id):
            job["speed_bps"] = 0
            job["error"] = "Операция остановлена пользователем."
            _mark_job_finished(job, "cancelled")
            await _save_gdrive_job(job)
            return

    work_task = asyncio.create_task(work_coro)
    if not _is_modal_container():
        _gdrive_tasks[job_id] = work_task

    async def _sync_loop() -> None:
        last_snapshot = (job.get("status"), job.get("transferred_bytes"), job.get("speed_bps"), job.get("updated_at"))
        last_bytes = job.get("transferred_bytes")
        last_bytes_ts = time.monotonic()
        while not work_task.done():
            await asyncio.sleep(1.5)
            if work_task.done():
                break
            if await _is_gdrive_job_cancelled(job_id):
                work_task.cancel()
                break
            now_m = time.monotonic()
            cur_bytes = job.get("transferred_bytes")
            if cur_bytes != last_bytes:
                last_bytes = cur_bytes
                last_bytes_ts = now_m
            elif (now_m - last_bytes_ts) >= 4.0 and int(job.get("speed_bps") or 0) > 0:
                cur_bps = int(job.get("speed_bps") or 0)
                job["speed_bps"] = 0 if cur_bps < 512 else int(cur_bps * 0.4)
            snap = (job.get("status"), job.get("transferred_bytes"), job.get("speed_bps"), job.get("updated_at"))
            if snap != last_snapshot:
                await _save_gdrive_job(job)
                last_snapshot = snap

    sync_task = asyncio.create_task(_sync_loop()) if _is_modal_container() else None
    try:
        await work_task
    finally:
        if sync_task is not None and not sync_task.done():
            sync_task.cancel()
            await asyncio.gather(sync_task, return_exceptions=True)
        await _save_gdrive_job(job)
        if _is_modal_container():
            await _prune_remote_gdrive_jobs()


@api.get("/api/gdrive/config")
async def gdrive_config():
    """Возвращает публичный Google OAuth Client ID, если он настроен в окружении."""
    client_id = os.environ.get("GOOGLE_CLIENT_ID", "").strip()
    return {"client_id": client_id, "configured": bool(client_id)}


async def _read_remote_container_header(
    remote_creds: tuple[str, str, str, Optional[str]],
    rel_path: str,
) -> dict:
    """Читает JSON-заголовок контейнера из удалённого Modal Volume без скачивания всего файла."""
    clean_rel = _normalize_remote_rel(rel_path)
    if not clean_rel:
        raise HTTPException(status_code=400, detail="Укажите путь к файлу контейнера.")
    vol = await _open_remote_volume(remote_creds)
    remote_file = f"/vault/{clean_rel}"
    buf = bytearray()
    max_v1_bytes = 64 * 1024 * 1024
    stream = vol.read_file.aio(remote_file)
    try:
        async for chunk in stream:
            buf.extend(chunk)
            nl_idx = buf.find(b"\n")
            if nl_idx != -1 and nl_idx < 256 * 1024:
                try:
                    parsed = gdrive_bridge.parse_container_header_first_line(bytes(buf[: nl_idx + 1]))
                except ValueError as exc:
                    raise HTTPException(status_code=400, detail=str(exc))
                if parsed is not None:
                    return parsed
            if len(buf) > max_v1_bytes:
                raise HTTPException(status_code=400, detail="Файл не является корректным контейнером ModalCloud.")
    except HTTPException:
        raise
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Файл контейнера не найден.")
    except Exception as exc:
        if "not found" in str(exc).lower() or "no such file" in str(exc).lower():
            raise HTTPException(status_code=404, detail="Файл контейнера не найден.")
        raise HTTPException(status_code=500, detail=f"Ошибка чтения контейнера: {exc}")
    finally:
        aclose = getattr(stream, "aclose", None)
        if callable(aclose):
            try:
                await aclose()
            except Exception:
                pass

    if not buf:
        raise HTTPException(status_code=404, detail="Файл контейнера не найден.")
    try:
        envelope = json.loads(buf.decode("utf-8"))
        return gdrive_bridge.validate_container_header_dict(envelope)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception:
        raise HTTPException(status_code=400, detail="Файл не является корректным контейнером ModalCloud.")


@api.get("/api/gdrive/container-header")
async def gdrive_container_header(request: Request, path: str = Query(...)):
    """Возвращает JSON-заголовок контейнера (salt, iterations, scope, originalName) без шифротекста."""
    remote_creds = _extract_remote_volume_headers(request)
    if remote_creds is not None:
        return await _read_remote_container_header(remote_creds, path)

    await reload_volume()
    target = resolve_vault_path(path, allow_root=False)
    if not target.is_file():
        raise HTTPException(status_code=404, detail="Файл контейнера не найден.")
    try:
        header = await run_in_threadpool(gdrive_bridge.read_container_header, target)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return header


@api.post("/api/gdrive/import")
async def gdrive_start_import(req: GDriveImportRequest, request: Request):
    """Запускает прямой сервер-серверный перенос Google Drive -> Modal Volume."""
    mode = (req.mode or "").strip().lower()
    if mode not in ("oauth", "public"):
        raise HTTPException(status_code=400, detail="Режим импорта должен быть 'oauth' или 'public'.")

    key_bytes = _decode_b64_exact(req.key_b64, 32, "key_b64")
    _decode_b64_exact(req.salt_b64, 16, "salt_b64")
    if not (100_000 <= req.iterations <= 2_000_000):
        raise HTTPException(status_code=400, detail="Недопустимое число итераций PBKDF2.")

    if mode == "oauth":
        if not (req.file_id or "").strip():
            raise HTTPException(status_code=400, detail="Не указан file_id для импорта из Google Drive.")
        if not (req.access_token or "").strip():
            raise HTTPException(status_code=400, detail="Не указан OAuth-токен Google Drive.")
    else:
        if not (req.url or "").strip():
            raise HTTPException(status_code=400, detail="Укажите публичную ссылку или ID файла Google Drive.")
        try:
            gdrive_bridge.extract_gdrive_file_id(req.url)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    target_folder_rel = req.target_folder or ""
    resolve_vault_path(target_folder_rel, allow_root=True)

    req_tid = (req.target_modal_token_id or "").strip()
    req_tsec = (req.target_modal_token_secret or "").strip()
    if bool(req_tid) != bool(req_tsec):
        raise HTTPException(
            status_code=400,
            detail="Для записи в удалённый Volume передайте оба параметра: target_modal_token_id и target_modal_token_secret.",
        )

    remote_creds: Optional[tuple[str, str, str, Optional[str]]] = None
    if req_tid and req_tsec:
        remote_creds = (
            req_tid,
            req_tsec,
            (req.target_modal_volume_name or "modalcloud-vault-volume").strip() or "modalcloud-vault-volume",
            (req.target_modal_environment or "").strip() or None,
        )
    else:
        remote_creds = _extract_remote_volume_headers(request)

    if remote_creds is not None:
        remote_auth = getattr(request.state, "remote_auth_state", None)
        if remote_auth is None:
            remote_auth = await _load_remote_volume_auth(*remote_creds)
        epoch = remote_auth.get("key_id") if isinstance(remote_auth, dict) else None
    else:
        epoch = get_auth_state().get("key_id")

    job_id = secrets.token_hex(8)
    now = int(time.time())
    display_name = (req.custom_name or req.file_id or req.url or "Google Drive").strip()[:120]
    job = {
        "id": job_id,
        "direction": "import",
        "mode": mode,
        "status": "queued",
        "name": display_name,
        "vault_path": "",
        "transferred_bytes": 0,
        "skipped_bytes": 0,
        "downloaded_bytes": 0,
        "remaining_bytes": req.expected_total_bytes if (req.expected_total_bytes and req.expected_total_bytes > 0) else None,
        "total_bytes": req.expected_total_bytes if (req.expected_total_bytes and req.expected_total_bytes > 0) else None,
        "speed_bps": 0,
        "error": None,
        "warning": None,
        "files_failed": 0,
        "failed_files": [],
        "drive_file_id": req.file_id,
        "web_view_link": None,
        "created_at": now,
        "started_at": None,
        "finished_at": None,
        "updated_at": now,
    }
    await _save_gdrive_job(job)

    payload = {
        "job": dict(job),
        "mode": mode,
        "file_id": (req.file_id or "").strip(),
        "url_str": (req.url or "").strip(),
        "access_token": (req.access_token or "").strip(),
        "refresh_token": req.refresh_token,
        "client_id": req.client_id,
        "client_secret": req.client_secret,
        "target_folder_rel": target_folder_rel,
        "custom_name": req.custom_name,
        "key_bytes": key_bytes,
        "salt_b64": req.salt_b64,
        "iterations": req.iterations,
        "epoch": epoch,
        "remote_creds": remote_creds,
    }
    key_bytes = b""

    if _is_modal_container():
        call = await gdrive_import_worker.spawn.aio(payload)
        job["call_id"] = call.object_id
        await _save_gdrive_job(job)
    else:
        asyncio.create_task(_execute_gdrive_import(payload))
    return {"ok": True, "job_id": job_id}


async def _execute_gdrive_import(payload: dict) -> None:
    """Выполняет перенос Google Drive -> Modal Volume (в воркере Modal или локально)."""
    job: dict = payload["job"]
    job_id: str = job["id"]
    mode: str = payload["mode"]
    file_id: str = payload["file_id"]
    url_str: str = payload["url_str"]
    access_token: str = payload["access_token"]
    target_folder_rel: str = payload["target_folder_rel"]
    custom_name: Optional[str] = payload["custom_name"]
    key_bytes: bytes = payload["key_bytes"]
    salt_b64: str = payload["salt_b64"]
    iterations: int = payload["iterations"]
    epoch = payload["epoch"]
    remote_creds = payload["remote_creds"]

    token_manager = gdrive_bridge.GDriveTokenManager(
        access_token=access_token,
        refresh_token=payload.get("refresh_token"),
        client_id=payload.get("client_id"),
        client_secret=payload.get("client_secret"),
    )

    async def _run_import() -> None:
        nonlocal key_bytes, access_token, remote_creds
        _mark_job_started(job)
        await _save_gdrive_job(job)

        speed_tracker = _make_gdrive_speed_tracker()

        def _on_progress_detail(transferred: int, total: Optional[int], skipped: int) -> None:
            downloaded = max(0, transferred - skipped)
            job["transferred_bytes"] = transferred
            job["skipped_bytes"] = skipped
            job["downloaded_bytes"] = downloaded
            if total is not None and (job.get("total_bytes") is None or total >= int(job["total_bytes"])):
                job["total_bytes"] = total
            eff_total = job.get("total_bytes")
            if eff_total is not None and int(eff_total) > 0:
                job["remaining_bytes"] = max(0, int(eff_total) - transferred)
            else:
                job["remaining_bytes"] = None
            job["speed_bps"] = speed_tracker(downloaded)
            job["updated_at"] = int(time.time())

        def _on_progress(transferred: int, total: Optional[int]) -> None:
            _on_progress_detail(transferred, total, int(job.get("skipped_bytes") or 0))

        last_commit_ts = time.monotonic()
        uncommitted_files = 0
        uncommitted_bytes = 0
        bg_commit_task: Optional[asyncio.Task] = None
        bg_remote_flush_task: Optional[asyncio.Task] = None

        is_remote = remote_creds is not None
        staging_root: Optional[Path] = None
        staging_vault: Optional[Path] = None
        target_vol = None
        pending_remote_files: list[Path] = []
        remote_upload_lock = asyncio.Lock()

        if is_remote:
            r_tid, r_tsec, r_vol, r_env = remote_creds  # type: ignore[misc]
            staging_root = Path(tempfile.mkdtemp(prefix=f"gdrive_remote_{job_id}_"))
            staging_vault = staging_root / "vault"
            staging_vault.mkdir(parents=True, exist_ok=True)
            target_client = await modal.Client.from_credentials.aio(r_tid, r_tsec)
            target_vol = modal.Volume.from_name(
                r_vol,
                environment_name=r_env,
                client=target_client,
                create_if_missing=True,
            )

        async def _flush_remote_staging(*, include_all: bool = False) -> None:
            if not is_remote or target_vol is None or staging_vault is None:
                return
            async with remote_upload_lock:
                if include_all:
                    seen = set(pending_remote_files)
                    for p in staging_vault.rglob("*"):
                        if p.is_file() and not p.name.endswith(".tmp") and p not in seen:
                            pending_remote_files.append(p)
                            seen.add(p)
                files_to_upload = [p for p in pending_remote_files if p.is_file()]
                pending_remote_files.clear()
                if not files_to_upload:
                    return
                try:
                    async with target_vol.batch_upload.aio(force=True) as batch:
                        for fpath in files_to_upload:
                            rel = fpath.relative_to(staging_vault).as_posix()
                            batch.put_file(fpath, f"/vault/{rel}")
                except Exception:
                    still_existing = [p for p in files_to_upload if p.is_file()]
                    if still_existing:
                        pending_remote_files[:0] = still_existing
                    raise
                for fpath in files_to_upload:
                    try:
                        fpath.unlink(missing_ok=True)
                    except OSError:
                        pass

        async def _drain_remote_staging_on_exit() -> None:
            nonlocal bg_remote_flush_task
            try:
                if bg_remote_flush_task is not None:
                    await bg_remote_flush_task
                    bg_remote_flush_task = None
                await _flush_remote_staging(include_all=False)
            except Exception as flush_exc:
                print(f"GDrive remote staging flush error on exit ({job_id}): {flush_exc!r}")

        async def _on_file_done(file_res: dict) -> None:
            nonlocal last_commit_ts, uncommitted_files, uncommitted_bytes, bg_commit_task, bg_remote_flush_task
            if file_res.get("skipped"):
                return
            if is_remote:
                if bg_remote_flush_task is not None and bg_remote_flush_task.done():
                    bg_remote_flush_task.result()
                    bg_remote_flush_task = None
                dest_p = file_res.get("dest_path")
                if dest_p:
                    pending_remote_files.append(Path(dest_p))
                uncommitted_files += 1
                uncommitted_bytes += int(file_res.get("container_size") or file_res.get("original_size") or 0)
                now_mono = time.monotonic()
                if (
                    uncommitted_files >= REMOTE_FLUSH_FILES
                    or uncommitted_bytes >= REMOTE_FLUSH_BYTES
                    or (uncommitted_files > 0 and (now_mono - last_commit_ts) >= REMOTE_FLUSH_INTERVAL_SEC)
                ):
                    if (
                        bg_remote_flush_task is not None
                        and not bg_remote_flush_task.done()
                        and uncommitted_bytes >= REMOTE_STAGE_BACKPRESSURE_BYTES
                    ):
                        await bg_remote_flush_task
                        bg_remote_flush_task = None
                    if bg_remote_flush_task is None or bg_remote_flush_task.done():
                        if bg_remote_flush_task is not None:
                            bg_remote_flush_task.result()
                        bg_remote_flush_task = asyncio.create_task(_flush_remote_staging(include_all=False))
                        last_commit_ts = now_mono
                        uncommitted_files = 0
                        uncommitted_bytes = 0
                return

            adjust_storage_used_cache(int(file_res.get("container_size") or 0))
            uncommitted_files += 1
            uncommitted_bytes += int(file_res.get("original_size") or 0)
            now_mono = time.monotonic()
            if (
                uncommitted_files >= 200
                or uncommitted_bytes >= 2 * 1024 * 1024 * 1024
                or (now_mono - last_commit_ts) >= 120.0
            ):
                if bg_commit_task is None or bg_commit_task.done():
                    bg_commit_task = asyncio.create_task(commit_volume())
                    last_commit_ts = now_mono
                    uncommitted_files = 0
                    uncommitted_bytes = 0

        try:
            if is_remote:
                assert staging_vault is not None
                clean_rel = target_folder_rel.replace("\\", "/").strip("/")
                target_dir = (staging_vault / clean_rel) if clean_rel else staging_vault
                root = staging_vault
                await run_in_threadpool(ensure_dir, target_dir)

                remote_existing_sizes: dict[str, int] = {}
                if target_vol is not None and mode == "oauth":
                    remote_list_root = f"/vault/{clean_rel}" if clean_rel else "/vault"
                    try:
                        entries = await target_vol.listdir.aio(remote_list_root, recursive=True)
                        for entry in entries:
                            etype = getattr(entry.type, "value", entry.type)
                            if etype != 1:
                                continue
                            epath = str(entry.path or "").lstrip("/")
                            if epath.startswith("vault/"):
                                epath = epath[len("vault/"):]
                            if epath:
                                remote_existing_sizes[epath] = int(entry.size or 0)
                    except Exception as exc:
                        print(f"Remote volume pre-index skipped ({job_id}): {exc}")

                def _remote_existing_check(dest_path: Path, total_expected: int) -> Optional[int]:
                    try:
                        rel_key = dest_path.relative_to(staging_vault).as_posix()
                    except ValueError:
                        return None
                    existing_sz = remote_existing_sizes.get(rel_key)
                    if existing_sz is not None and existing_sz > total_expected:
                        return existing_sz
                    return None

                async with _gdrive_http_client_factory() as client:
                    if mode == "oauth":
                        res = await gdrive_bridge.import_from_gdrive_oauth(
                            client=client,
                            file_id=file_id,
                            access_token=access_token,
                            dest_dir=target_dir,
                            sanitize_fn=sanitize_filename,
                            key=key_bytes,
                            salt_b64=salt_b64,
                            iterations=iterations,
                            epoch=epoch,
                            max_size=MAX_UPLOAD_SIZE,
                            quota_check_fn=lambda _: None,
                            custom_name=custom_name,
                            progress_cb=_on_progress,
                            token_manager=token_manager,
                            file_done_cb=_on_file_done,
                            existing_check_fn=_remote_existing_check,
                            progress_detail_cb=_on_progress_detail,
                        )
                    else:
                        res = await gdrive_bridge.import_from_gdrive_public(
                            client=client,
                            url_or_id=url_str,
                            dest_dir=target_dir,
                            sanitize_fn=sanitize_filename,
                            key=key_bytes,
                            salt_b64=salt_b64,
                            iterations=iterations,
                            epoch=epoch,
                            max_size=MAX_UPLOAD_SIZE,
                            quota_check_fn=lambda _: None,
                            custom_name=custom_name,
                            progress_cb=_on_progress,
                        )
                rel_path = str(res["dest_path"].relative_to(root)).replace("\\", "/")
                if bg_remote_flush_task is not None:
                    await bg_remote_flush_task
                    bg_remote_flush_task = None
                await _flush_remote_staging(include_all=True)
            else:
                await reload_volume()
                async with volume_io_guard():
                    target_dir = resolve_vault_path(target_folder_rel, allow_root=True)
                    root = vault_root()
                    await run_in_threadpool(ensure_dir, target_dir)
                    async with _gdrive_http_client_factory() as client:
                        if mode == "oauth":
                            res = await gdrive_bridge.import_from_gdrive_oauth(
                                client=client,
                                file_id=file_id,
                                access_token=access_token,
                                dest_dir=target_dir,
                                sanitize_fn=sanitize_filename,
                                key=key_bytes,
                                salt_b64=salt_b64,
                                iterations=iterations,
                                epoch=epoch,
                                max_size=MAX_UPLOAD_SIZE,
                                quota_check_fn=check_quota,
                                custom_name=custom_name,
                                progress_cb=_on_progress,
                                token_manager=token_manager,
                                file_done_cb=_on_file_done,
                                progress_detail_cb=_on_progress_detail,
                            )
                        else:
                            res = await gdrive_bridge.import_from_gdrive_public(
                                client=client,
                                url_or_id=url_str,
                                dest_dir=target_dir,
                                sanitize_fn=sanitize_filename,
                                key=key_bytes,
                                salt_b64=salt_b64,
                                iterations=iterations,
                                epoch=epoch,
                                max_size=MAX_UPLOAD_SIZE,
                                quota_check_fn=check_quota,
                                custom_name=custom_name,
                                progress_cb=_on_progress,
                            )

                    rel_path = str(res["dest_path"].relative_to(root)).replace("\\", "/")
                    files_failed_count = int(res.get("files_failed") or 0)
                    warning_msg = res.get("warning")
                    activity_text = f"Импортирован из Google Drive «{res['original_name']}»"
                    if files_failed_count > 0:
                        print(f"GDrive import partial warning ({job_id}): {warning_msg}")
                        activity_text += f" (пропущено файлов: {files_failed_count})"
                    await run_in_threadpool(
                        record_activity,
                        "gdrive_import",
                        activity_text,
                        rel_path,
                    )
                if bg_commit_task is not None:
                    await bg_commit_task
                await commit_volume()

            files_failed_count = int(res.get("files_failed") or 0)
            warning_msg = res.get("warning")
            skipped_final = int(res.get("skipped_bytes") or job.get("skipped_bytes") or 0)
            job["name"] = res["original_name"]
            job["vault_path"] = rel_path
            job["transferred_bytes"] = res["original_size"]
            job["skipped_bytes"] = skipped_final
            job["downloaded_bytes"] = max(0, res["original_size"] - skipped_final)
            job["remaining_bytes"] = 0
            job["total_bytes"] = res["original_size"]
            job["speed_bps"] = 0
            job["warning"] = warning_msg
            job["files_failed"] = files_failed_count
            job["failed_files"] = res.get("failed_files") or []
            _mark_job_finished(job, "done")
        except asyncio.CancelledError:
            if is_remote:
                await _drain_remote_staging_on_exit()
            elif uncommitted_files > 0:
                await commit_volume()
            job["speed_bps"] = 0
            job["error"] = "Операция остановлена пользователем."
            _mark_job_finished(job, "cancelled")
        except HTTPException as exc:
            if is_remote:
                await _drain_remote_staging_on_exit()
            elif uncommitted_files > 0:
                await commit_volume()
            print(f"GDrive import HTTP error ({job_id}): {exc.detail!r}")
            job["error"] = exc.detail
            _mark_job_finished(job, "error")
        except Exception as exc:
            if is_remote:
                await _drain_remote_staging_on_exit()
            elif uncommitted_files > 0:
                await commit_volume()
            print(f"GDrive import error ({job_id}): {exc!r}")
            traceback.print_exc()
            job["error"] = str(exc) or "Не удалось импортировать файл из Google Drive."
            _mark_job_finished(job, "error")
        finally:
            if bg_remote_flush_task is not None and not bg_remote_flush_task.done():
                await asyncio.gather(bg_remote_flush_task, return_exceptions=True)
            if bg_commit_task is not None and not bg_commit_task.done():
                await asyncio.gather(bg_commit_task, return_exceptions=True)
            if staging_root is not None:
                shutil.rmtree(staging_root, ignore_errors=True)
            _gdrive_tasks.pop(job_id, None)
            key_bytes = b""
            access_token = ""
            remote_creds = None
            token_manager.clear()

    await _run_with_job_sync(job, _run_import())


@api.post("/api/gdrive/export")
async def gdrive_start_export(req: GDriveExportRequest, request: Request):
    """Запускает прямой сервер-серверный экспорт Modal Volume -> Google Drive."""
    key_bytes = _decode_b64_exact(req.key_b64, 32, "key_b64")
    access_token = (req.access_token or "").strip()
    if not access_token:
        raise HTTPException(status_code=400, detail="Не указан OAuth-токен Google Drive.")

    remote_creds = _extract_remote_volume_headers(request)
    if remote_creds is not None:
        rel_vault_path = _normalize_remote_rel(req.path)
        header = await _read_remote_container_header(remote_creds, rel_vault_path)
        raw_name = rel_vault_path.rsplit("/", 1)[-1]
    else:
        await reload_volume()
        target = resolve_vault_path(req.path, allow_root=False)
        if not target.is_file():
            raise HTTPException(status_code=404, detail="Файл контейнера не найден.")
        try:
            header = await run_in_threadpool(gdrive_bridge.read_container_header, target)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        raw_name = target.name
        rel_vault_path = req.path.strip("/")

    fallback_name = raw_name[:-11] if raw_name.lower().endswith(".modalcloud") else raw_name
    export_name = (req.custom_name or header.get("originalName") or fallback_name).strip()
    export_mime = header.get("originalType") or "application/octet-stream"
    drive_folder_id = (req.drive_folder_id or "").strip() or None

    job_id = secrets.token_hex(8)
    now = int(time.time())
    job = {
        "id": job_id,
        "direction": "export",
        "mode": "oauth",
        "status": "queued",
        "name": export_name,
        "vault_path": rel_vault_path,
        "transferred_bytes": 0,
        "total_bytes": header.get("originalSize"),
        "speed_bps": 0,
        "error": None,
        "drive_file_id": None,
        "web_view_link": None,
        "created_at": now,
        "started_at": None,
        "finished_at": None,
        "updated_at": now,
    }
    await _save_gdrive_job(job)

    payload = {
        "job": dict(job),
        "key_bytes": key_bytes,
        "access_token": access_token,
        "refresh_token": req.refresh_token,
        "client_id": req.client_id,
        "client_secret": req.client_secret,
        "rel_vault_path": rel_vault_path,
        "export_name": export_name,
        "export_mime": export_mime,
        "drive_folder_id": drive_folder_id,
        "remote_creds": list(remote_creds) if remote_creds is not None else None,
    }
    key_bytes = b""

    if _is_modal_container():
        call = await gdrive_export_worker.spawn.aio(payload)
        job["call_id"] = call.object_id
        await _save_gdrive_job(job)
    else:
        asyncio.create_task(_execute_gdrive_export(payload))
    return {"ok": True, "job_id": job_id}


async def _execute_gdrive_export(payload: dict) -> None:
    """Выполняет перенос Modal Volume -> Google Drive (в воркере Modal или локально)."""
    job: dict = payload["job"]
    job_id: str = job["id"]
    key_bytes: bytes = payload["key_bytes"]
    access_token: str = payload["access_token"]
    rel_vault_path: str = payload["rel_vault_path"]
    export_name: str = payload["export_name"]
    export_mime: str = payload["export_mime"]
    drive_folder_id: Optional[str] = payload["drive_folder_id"]

    token_manager = gdrive_bridge.GDriveTokenManager(
        access_token=access_token,
        refresh_token=payload.get("refresh_token"),
        client_id=payload.get("client_id"),
        client_secret=payload.get("client_secret"),
    )

    async def _run_export() -> None:
        nonlocal key_bytes, access_token
        temp_path: Optional[Path] = None
        enc_temp_path: Optional[Path] = None
        temp_dir = Path(tempfile.gettempdir()) / "modalcloud_gdrive_tmp"
        _mark_job_started(job)
        await _save_gdrive_job(job)

        speed_tracker = _make_gdrive_speed_tracker()

        def _on_upload_progress(transferred: int, total: int) -> None:
            job["transferred_bytes"] = transferred
            job["total_bytes"] = total
            job["speed_bps"] = speed_tracker(transferred)
            job["updated_at"] = int(time.time())

        try:
            remote_creds_raw = payload.get("remote_creds")
            if remote_creds_raw:
                remote_vol = await _open_remote_volume(tuple(remote_creds_raw))
                temp_dir.mkdir(parents=True, exist_ok=True)
                enc_temp_path = temp_dir / f"remote_{job_id}_{secrets.token_hex(4)}.enc"
                clean_rel = _normalize_remote_rel(rel_vault_path)
                with open(enc_temp_path, "wb") as enc_handle:
                    async for chunk in remote_vol.read_file.aio(f"/vault/{clean_rel}"):
                        enc_handle.write(chunk)
                temp_path, _ = await run_in_threadpool(
                    gdrive_bridge.stream_decrypt_container_to_temp,
                    enc_temp_path,
                    key_bytes,
                    temp_dir,
                )
                enc_temp_path.unlink(missing_ok=True)
                enc_temp_path = None
            else:
                await reload_volume()
                target = resolve_vault_path(rel_vault_path, allow_root=False)
                async with volume_io_guard():
                    temp_path, _ = await run_in_threadpool(
                        gdrive_bridge.stream_decrypt_container_to_temp,
                        target,
                        key_bytes,
                        temp_dir,
                    )
            async with _gdrive_http_client_factory() as client:
                uploaded = await gdrive_bridge.upload_to_gdrive_resumable(
                    client=client,
                    plain_path=temp_path,
                    file_name=export_name,
                    mime_type=export_mime,
                    access_token=access_token,
                    drive_folder_id=drive_folder_id,
                    progress_cb=_on_upload_progress,
                    token_manager=token_manager,
                )

            async with volume_io_guard():
                record_activity(
                    "gdrive_export",
                    f"Экспортирован в Google Drive «{export_name}»",
                    rel_vault_path,
                )
            await commit_volume()

            job["name"] = uploaded.get("name") or export_name
            job["drive_file_id"] = uploaded.get("drive_file_id")
            job["web_view_link"] = uploaded.get("web_view_link")
            job["transferred_bytes"] = uploaded.get("size") or job["transferred_bytes"]
            job["total_bytes"] = uploaded.get("size") or job["total_bytes"]
            _mark_job_finished(job, "done")
        except asyncio.CancelledError:
            job["speed_bps"] = 0
            job["error"] = "Операция остановлена пользователем."
            _mark_job_finished(job, "cancelled")
        except Exception as exc:
            print(f"GDrive export error ({job_id}): {exc!r}")
            traceback.print_exc()
            job["error"] = str(exc) or "Не удалось экспортировать файл в Google Drive."
            _mark_job_finished(job, "error")
        finally:
            _gdrive_tasks.pop(job_id, None)
            if enc_temp_path is not None:
                enc_temp_path.unlink(missing_ok=True)
            if temp_path is not None:
                temp_path.unlink(missing_ok=True)
            key_bytes = b""
            access_token = ""
            token_manager.clear()

    await _run_with_job_sync(job, _run_export())


def _collect_local_export_items(folders: list[str], files: list[str]) -> list[dict]:
    """Собирает список контейнеров из локального Modal Volume с сохранением относительных подпапок."""
    root = vault_root()
    items: list[dict] = []
    seen: set[str] = set()

    for raw_folder in folders:
        clean_folder = _normalize_remote_rel(raw_folder)
        if not clean_folder:
            continue
        folder_abs = resolve_vault_path(clean_folder, allow_root=False)
        if not folder_abs.is_dir():
            continue
        top_name = clean_folder.rsplit("/", 1)[-1]
        for dirpath, dirnames, filenames in os.walk(folder_abs):
            dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
            dp = Path(dirpath)
            rel_sub_dir = "" if dp == folder_abs else str(dp.relative_to(folder_abs)).replace("\\", "/")
            drive_rel_dir = f"{top_name}/{rel_sub_dir}" if rel_sub_dir else top_name
            for fname in sorted(filenames):
                if fname.startswith(".") or fname.endswith(".part"):
                    continue
                fpath = dp / fname
                rel_vault = str(fpath.relative_to(root)).replace("\\", "/")
                if rel_vault in seen or _is_hidden_rel_path(rel_vault):
                    continue
                seen.add(rel_vault)
                try:
                    sz = fpath.stat().st_size
                except OSError:
                    sz = 0
                items.append({"vault_path": rel_vault, "rel_dir": drive_rel_dir, "size": sz})

    for raw_file in files:
        clean_file = _normalize_remote_rel(raw_file)
        if not clean_file or clean_file in seen or _is_hidden_rel_path(clean_file):
            continue
        fpath = resolve_vault_path(clean_file, allow_root=False)
        if not fpath.is_file():
            continue
        seen.add(clean_file)
        try:
            sz = fpath.stat().st_size
        except OSError:
            sz = 0
        items.append({"vault_path": clean_file, "rel_dir": "", "size": sz})

    return items


async def _collect_remote_export_items(remote_vol: Any, folders: list[str], files: list[str]) -> list[dict]:
    """Собирает список контейнеров из удалённого Modal Volume за минимальное число RPC-вызовов."""
    items: list[dict] = []
    seen: set[str] = set()

    for raw_folder in folders:
        clean_folder = _normalize_remote_rel(raw_folder)
        if not clean_folder:
            continue
        top_name = clean_folder.rsplit("/", 1)[-1]
        try:
            entries = await remote_vol.listdir.aio(f"/vault/{clean_folder}", recursive=True)
        except Exception as exc:
            if "not found" in str(exc).lower():
                continue
            raise
        for entry in entries:
            etype = getattr(entry.type, "value", entry.type)
            if etype != 1:
                continue
            epath = _strip_vault_prefix(getattr(entry, "path", ""))
            if not epath or _is_hidden_rel_path(epath) or epath in seen:
                continue
            if epath.rsplit("/", 1)[-1].endswith(".part"):
                continue
            if epath.startswith(f"{clean_folder}/"):
                sub_rel = epath[len(clean_folder) + 1 :]
            else:
                sub_rel = epath.rsplit("/", 1)[-1]
            sub_dir = sub_rel.rsplit("/", 1)[0] if "/" in sub_rel else ""
            drive_rel_dir = f"{top_name}/{sub_dir}" if sub_dir else top_name
            seen.add(epath)
            items.append({
                "vault_path": epath,
                "rel_dir": drive_rel_dir,
                "size": int(getattr(entry, "size", 0) or 0),
            })

    for raw_file in files:
        clean_file = _normalize_remote_rel(raw_file)
        if not clean_file or clean_file in seen or _is_hidden_rel_path(clean_file):
            continue
        parent_rel = clean_file.rsplit("/", 1)[0] if "/" in clean_file else ""
        remote_parent = f"/vault/{parent_rel}" if parent_rel else "/vault"
        try:
            entries = await remote_vol.listdir.aio(remote_parent, recursive=False)
        except Exception:
            entries = []
        matched_size = 0
        found = False
        for entry in entries:
            etype = getattr(entry.type, "value", entry.type)
            if etype != 1:
                continue
            epath = _strip_vault_prefix(getattr(entry, "path", ""))
            if epath == clean_file:
                matched_size = int(getattr(entry, "size", 0) or 0)
                found = True
                break
        if found:
            seen.add(clean_file)
            items.append({"vault_path": clean_file, "rel_dir": "", "size": matched_size})

    return items


@api.post("/api/gdrive/export-batch")
async def gdrive_start_export_batch(req: GDriveExportBatchRequest, request: Request):
    """Запускает быстрый пакетный сервер-серверный экспорт папок/файлов Modal -> Google Drive."""
    access_token = (req.access_token or "").strip()
    if not access_token:
        raise HTTPException(status_code=400, detail="Не указан OAuth-токен Google Drive.")
    if not (req.password or "").strip() and not (req.file_password or "").strip():
        raise HTTPException(status_code=400, detail="Введите мастер-пароль или пароль файла для расшифровки.")

    clean_folders = [_normalize_remote_rel(f) for f in (req.folders or []) if _normalize_remote_rel(f)]
    clean_files = [_normalize_remote_rel(f) for f in (req.files or []) if _normalize_remote_rel(f)]
    if not clean_folders and not clean_files:
        raise HTTPException(status_code=400, detail="Выберите папки или файлы для экспорта в Google Drive.")

    remote_creds = _extract_remote_volume_headers(request)
    drive_folder_id = (req.drive_folder_id or "").strip() or None

    if len(clean_folders) == 1 and not clean_files:
        display_name = f"Папка: {clean_folders[0].rsplit('/', 1)[-1]}"
    elif clean_folders:
        display_name = f"Папки ({len(clean_folders)}) и файлы ({len(clean_files)})"
    elif len(clean_files) == 1:
        raw_fn = clean_files[0].rsplit("/", 1)[-1]
        display_name = raw_fn[:-11] if raw_fn.lower().endswith(".modalcloud") else raw_fn
    else:
        display_name = f"Файлы ({len(clean_files)} шт.)"

    job_id = secrets.token_hex(8)
    now = int(time.time())
    job = {
        "id": job_id,
        "direction": "export",
        "mode": "oauth",
        "status": "queued",
        "name": display_name[:120],
        "vault_path": clean_folders[0] if clean_folders else clean_files[0],
        "transferred_bytes": 0,
        "total_bytes": None,
        "files_done": 0,
        "files_total": None,
        "files_failed": 0,
        "failed_files": [],
        "speed_bps": 0,
        "error": None,
        "warning": None,
        "drive_file_id": None,
        "web_view_link": None,
        "created_at": now,
        "started_at": None,
        "finished_at": None,
        "updated_at": now,
    }
    await _save_gdrive_job(job)

    payload = {
        "kind": "batch",
        "job": dict(job),
        "folders": clean_folders,
        "files": clean_files,
        "password": req.password or "",
        "file_password": req.file_password or "",
        "access_token": access_token,
        "refresh_token": req.refresh_token,
        "client_id": req.client_id,
        "client_secret": req.client_secret,
        "drive_folder_id": drive_folder_id,
        "remote_creds": list(remote_creds) if remote_creds is not None else None,
    }

    if _is_modal_container():
        call = await gdrive_export_worker.spawn.aio(payload)
        job["call_id"] = call.object_id
        await _save_gdrive_job(job)
    else:
        asyncio.create_task(_execute_gdrive_export_batch(payload))
    return {"ok": True, "job_id": job_id}


async def _execute_gdrive_export_batch(payload: dict) -> None:
    """Выполняет параллельный пакетный экспорт папок/файлов Modal Volume -> Google Drive."""
    job: dict = payload["job"]
    job_id: str = job["id"]
    folders: list[str] = list(payload.get("folders") or [])
    files: list[str] = list(payload.get("files") or [])
    password: str = str(payload.get("password") or "")
    file_password: str = str(payload.get("file_password") or "")
    access_token: str = str(payload.get("access_token") or "")
    drive_folder_id: Optional[str] = payload.get("drive_folder_id")
    remote_creds_raw = payload.get("remote_creds")

    token_manager = gdrive_bridge.GDriveTokenManager(
        access_token=access_token,
        refresh_token=payload.get("refresh_token"),
        client_id=payload.get("client_id"),
        client_secret=payload.get("client_secret"),
    )

    async def _run_batch() -> None:
        nonlocal password, file_password, access_token
        temp_dir = Path(tempfile.gettempdir()) / "modalcloud_gdrive_tmp"
        _mark_job_started(job)
        await _save_gdrive_job(job)

        speed_tracker = _make_gdrive_speed_tracker()

        def _on_progress_detail(
            transferred: int,
            total: int,
            files_done: int,
            files_total: int,
            files_failed: int,
        ) -> None:
            job["transferred_bytes"] = transferred
            if total > 0:
                job["total_bytes"] = total
            job["files_done"] = files_done
            job["files_total"] = files_total
            job["files_failed"] = files_failed
            job["speed_bps"] = speed_tracker(transferred)
            job["updated_at"] = int(time.time())

        try:
            remote_vol = None
            if remote_creds_raw:
                remote_vol = await _open_remote_volume(tuple(remote_creds_raw))
                items = await _collect_remote_export_items(remote_vol, folders, files)
                local_resolver = None
            else:
                await reload_volume()
                items = await run_in_threadpool(_collect_local_export_items, folders, files)
                local_resolver = lambda vp: resolve_vault_path(vp, allow_root=False)  # noqa: E731

            if not items:
                raise ValueError("В выбранных папках нет файлов для экспорта.")

            job["files_total"] = len(items)
            job["total_bytes"] = sum(max(0, int(it.get("size") or 0)) for it in items)
            job["updated_at"] = int(time.time())
            await _save_gdrive_job(job)

            async with _gdrive_http_client_factory() as client:
                summary = await gdrive_bridge.export_batch_to_gdrive(
                    client=client,
                    items=items,
                    access_token=access_token,
                    drive_folder_id=drive_folder_id,
                    password=password or None,
                    file_password=file_password or None,
                    local_resolver=local_resolver,
                    remote_vol=remote_vol,
                    temp_dir=temp_dir,
                    token_manager=token_manager,
                    progress_detail_cb=_on_progress_detail,
                )

            files_done = int(summary["files_done"])
            files_total = int(summary["total_files"])
            files_failed = int(summary["files_failed"])
            job["files_done"] = files_done
            job["files_total"] = files_total
            job["files_failed"] = files_failed
            job["failed_files"] = summary.get("failed_files") or []
            job["transferred_bytes"] = summary.get("transferred_bytes") or job["transferred_bytes"]
            if summary.get("total_bytes"):
                job["total_bytes"] = summary["total_bytes"]
            root_drv_id = summary.get("root_drive_folder_id")
            if root_drv_id:
                job["drive_file_id"] = root_drv_id
                job["web_view_link"] = f"https://drive.google.com/drive/folders/{root_drv_id}"

            if files_done == 0 and files_failed > 0:
                first_err = (job["failed_files"][0] if job["failed_files"] else "Ошибка экспорта.")
                raise ValueError(f"Не удалось экспортировать файлы ({files_failed} шт.): {first_err}")

            async with volume_io_guard():
                record_activity(
                    "gdrive_export",
                    f"Экспортировано в Google Drive: {files_done}/{files_total} файлов ({job['name']})",
                    job.get("vault_path") or "",
                )
            await commit_volume()

            if files_failed > 0:
                job["warning"] = f"Передано {files_done} из {files_total} ф., не удалось: {files_failed}."
            job["speed_bps"] = 0
            _mark_job_finished(job, "done")
        except asyncio.CancelledError:
            job["speed_bps"] = 0
            job["error"] = "Операция остановлена пользователем."
            _mark_job_finished(job, "cancelled")
        except Exception as exc:
            print(f"GDrive batch export error ({job_id}): {exc!r}")
            traceback.print_exc()
            job["speed_bps"] = 0
            job["error"] = str(exc) or "Не удалось экспортировать файлы в Google Drive."
            _mark_job_finished(job, "error")
        finally:
            _gdrive_tasks.pop(job_id, None)
            password = ""
            file_password = ""
            access_token = ""
            payload.clear()
            token_manager.clear()

    await _run_with_job_sync(job, _run_batch())


@api.post("/api/gdrive/transfer")
async def gdrive_start_transfer(req: GDriveToGDriveRequest):
    """Запускает гибридный прямой перенос папок и файлов Google Drive -> Google Drive."""
    src_access_token = (req.src_access_token or "").strip()
    dst_access_token = (req.dst_access_token or "").strip()
    if not src_access_token or not dst_access_token:
        raise HTTPException(status_code=400, detail="Не указаны OAuth-токены источника или получателя Google Drive.")

    clean_items: list[dict] = []
    for it in (req.items or []):
        fid = (it.file_id or "").strip()
        if not fid:
            continue
        clean_items.append(
            {
                "file_id": fid,
                "name": (it.name or "").strip() or None,
                "is_folder": bool(it.is_folder),
                "mime_type": (it.mime_type or "").strip() or None,
                "size": int(it.size) if it.size is not None and int(it.size) >= 0 else None,
            }
        )
    if not clean_items:
        raise HTTPException(status_code=400, detail="Выберите файлы или папки Google Drive для переноса.")

    folder_items = [it for it in clean_items if it["is_folder"]]
    file_items = [it for it in clean_items if not it["is_folder"]]
    if len(folder_items) == 1 and not file_items:
        display_name = f"Папка: {folder_items[0].get('name') or folder_items[0]['file_id']}"
    elif folder_items and file_items:
        display_name = f"Папки ({len(folder_items)}) и файлы ({len(file_items)})"
    elif folder_items:
        display_name = f"Папки ({len(folder_items)} шт.)"
    elif len(file_items) == 1:
        display_name = str(file_items[0].get("name") or file_items[0]["file_id"])
    else:
        display_name = f"Файлы ({len(file_items)} шт.)"

    dst_folder_id = (req.dst_folder_id or "").strip() or None
    src_email = (req.src_email or "").strip() or None
    dst_email = (req.dst_email or "").strip() or None
    total_known = sum(int(it["size"]) for it in clean_items if it.get("size") is not None)

    job_id = secrets.token_hex(8)
    now = int(time.time())
    job = {
        "id": job_id,
        "direction": "drive_to_drive",
        "mode": "hybrid",
        "status": "queued",
        "name": display_name[:120],
        "vault_path": f"{src_email or 'drive'} -> {dst_email or 'drive'}",
        "transferred_bytes": 0,
        "skipped_bytes": 0,
        "total_bytes": total_known if total_known > 0 else None,
        "files_done": 0,
        "files_total": len(clean_items) if not folder_items else None,
        "files_failed": 0,
        "failed_files": [],
        "server_copied_files": 0,
        "streamed_files": 0,
        "speed_bps": 0,
        "error": None,
        "warning": None,
        "drive_file_id": None,
        "web_view_link": None,
        "created_at": now,
        "started_at": None,
        "finished_at": None,
        "updated_at": now,
    }
    await _save_gdrive_job(job)

    payload = {
        "kind": "drive_to_drive",
        "job": dict(job),
        "items": clean_items,
        "src_access_token": src_access_token,
        "src_refresh_token": req.src_refresh_token,
        "src_client_id": req.src_client_id,
        "src_client_secret": req.src_client_secret,
        "src_email": src_email,
        "dst_access_token": dst_access_token,
        "dst_refresh_token": req.dst_refresh_token,
        "dst_client_id": req.dst_client_id,
        "dst_client_secret": req.dst_client_secret,
        "dst_email": dst_email,
        "dst_folder_id": dst_folder_id,
    }

    if _is_modal_container():
        call = await gdrive_export_worker.spawn.aio(payload)
        job["call_id"] = call.object_id
        await _save_gdrive_job(job)
    else:
        asyncio.create_task(_execute_gdrive_to_gdrive(payload))
    return {"ok": True, "job_id": job_id}


async def _execute_gdrive_to_gdrive(payload: dict) -> None:
    """Выполняет гибридный перенос Google Drive -> Google Drive в фоне."""
    job: dict = payload["job"]
    job_id: str = job["id"]
    items: list[dict] = list(payload.get("items") or [])
    src_access_token: str = str(payload.get("src_access_token") or "")
    dst_access_token: str = str(payload.get("dst_access_token") or "")
    src_email: Optional[str] = payload.get("src_email")
    dst_email: Optional[str] = payload.get("dst_email")
    dst_folder_id: Optional[str] = payload.get("dst_folder_id")

    src_tm = gdrive_bridge.GDriveTokenManager(
        access_token=src_access_token,
        refresh_token=payload.get("src_refresh_token"),
        client_id=payload.get("src_client_id"),
        client_secret=payload.get("src_client_secret"),
    )
    dst_tm = gdrive_bridge.GDriveTokenManager(
        access_token=dst_access_token,
        refresh_token=payload.get("dst_refresh_token"),
        client_id=payload.get("dst_client_id"),
        client_secret=payload.get("dst_client_secret"),
    )

    async def _run_transfer() -> None:
        nonlocal src_access_token, dst_access_token
        _mark_job_started(job)
        await _save_gdrive_job(job)

        speed_tracker = _make_gdrive_speed_tracker()

        def _on_skipped(skipped: int) -> None:
            job["skipped_bytes"] = max(0, int(skipped))

        def _on_progress_detail(
            transferred: int,
            total: int,
            files_done: int,
            files_total: int,
            files_failed: int,
        ) -> None:
            job["transferred_bytes"] = transferred
            if total > 0:
                job["total_bytes"] = total
            job["files_done"] = files_done
            job["files_total"] = files_total
            job["files_failed"] = files_failed
            active_transferred = max(0, transferred - int(job.get("skipped_bytes") or 0))
            job["speed_bps"] = speed_tracker(active_transferred)
            job["updated_at"] = int(time.time())

        try:
            async with _gdrive_http_client_factory() as client:
                summary = await gdrive_bridge.transfer_gdrive_to_gdrive(
                    client=client,
                    items=items,
                    src_access_token=src_access_token,
                    dst_access_token=dst_access_token,
                    src_token_manager=src_tm,
                    dst_token_manager=dst_tm,
                    src_email=src_email,
                    dst_email=dst_email,
                    dst_folder_id=dst_folder_id,
                    progress_detail_cb=_on_progress_detail,
                    skipped_cb=_on_skipped,
                )

            files_done = int(summary["files_done"])
            files_total = int(summary["total_files"])
            files_failed = int(summary["files_failed"])
            server_copied = int(summary.get("server_copied_files") or 0)
            streamed = int(summary.get("streamed_files") or 0)

            job["files_done"] = files_done
            job["files_total"] = files_total
            job["files_failed"] = files_failed
            job["failed_files"] = summary.get("failed_files") or []
            job["server_copied_files"] = server_copied
            job["streamed_files"] = streamed
            job["transferred_bytes"] = summary.get("transferred_bytes") or job["transferred_bytes"]
            job["skipped_bytes"] = int(summary.get("skipped_bytes") or job.get("skipped_bytes") or 0)
            if summary.get("total_bytes"):
                job["total_bytes"] = summary["total_bytes"]
            root_drv_id = summary.get("root_drive_folder_id")
            if root_drv_id:
                job["drive_file_id"] = root_drv_id
                job["web_view_link"] = f"https://drive.google.com/drive/folders/{root_drv_id}"

            if files_done == 0 and files_failed > 0:
                first_err = job["failed_files"][0] if job["failed_files"] else "Ошибка переноса."
                raise ValueError(f"Не удалось перенести файлы ({files_failed} шт.): {first_err}")

            async with volume_io_guard():
                record_activity(
                    "gdrive_transfer",
                    (
                        f"Перенесено Google Drive -> Google Drive: {files_done}/{files_total} файлов "
                        f"(внутри Google: {server_copied}, через Modal RAM: {streamed}) ({job['name']})"
                    ),
                    job.get("vault_path") or "",
                )
            await commit_volume()

            if files_failed > 0:
                job["warning"] = f"Передано {files_done} из {files_total} ф., не удалось: {files_failed}."
            job["speed_bps"] = 0
            _mark_job_finished(job, "done")
        except asyncio.CancelledError:
            job["speed_bps"] = 0
            job["error"] = "Операция остановлена пользователем."
            _mark_job_finished(job, "cancelled")
        except Exception as exc:
            print(f"GDrive->GDrive transfer error ({job_id}): {exc!r}")
            traceback.print_exc()
            job["speed_bps"] = 0
            job["error"] = str(exc) or "Не удалось выполнить перенос между Google Drive."
            _mark_job_finished(job, "error")
        finally:
            _gdrive_tasks.pop(job_id, None)
            src_access_token = ""
            dst_access_token = ""
            payload.clear()
            src_tm.clear()
            dst_tm.clear()

    await _run_with_job_sync(job, _run_transfer())


@api.get("/api/gdrive/jobs")
async def gdrive_list_jobs():
    """Возвращает список последних задач прямого переноса Google Drive <-> Modal."""
    jobs = await _list_gdrive_jobs()
    return {"jobs": jobs[:50]}


@api.get("/api/gdrive/jobs/{job_id}")
async def gdrive_get_job(job_id: str):
    """Возвращает статус конкретной задачи переноса."""
    job = await _load_gdrive_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Задача переноса не найдена.")
    return job


@api.post("/api/gdrive/jobs/{job_id}/cancel")
async def gdrive_cancel_job(job_id: str):
    """Принудительно останавливает активную или ожидающую задачу переноса Google Drive <-> Modal."""
    job = await _load_gdrive_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Задача переноса не найдена.")
    if job.get("status") in ("queued", "running"):
        job["speed_bps"] = 0
        job["error"] = "Операция остановлена пользователем."
        _mark_job_finished(job, "cancelled")
        if _is_modal_container():
            try:
                await gdrive_jobs_dict.put.aio(f"cancel:{job_id}", True)
            except Exception:
                pass
            call_id = job.get("call_id")
            if call_id:
                try:
                    await modal.FunctionCall.from_id(call_id).cancel.aio()
                except Exception:
                    pass
        await _save_gdrive_job(job)
        task = _gdrive_tasks.get(job_id)
        if task and not task.done():
            task.cancel()
    return {"ok": True, "job": job}


@api.delete("/api/gdrive/jobs/{job_id}")
async def gdrive_delete_job(job_id: str):
    """Удаляет завершённую, ошибочную или остановленную задачу из истории."""
    job = await _load_gdrive_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Задача переноса не найдена.")
    if job.get("status") not in _FINISHED_GDRIVE_JOB_STATUSES:
        raise HTTPException(
            status_code=409,
            detail="Нельзя удалить активную задачу. Сначала остановите её.",
        )
    await _delete_gdrive_job(job_id)
    return {"ok": True, "deleted": job_id}


@api.post("/api/gdrive/jobs/clear")
async def gdrive_clear_jobs(body: Optional[GDriveJobsClearRequest] = None):
    """Очищает историю задач переноса с указанными завершёнными статусами."""
    requested = body.statuses if body and body.statuses else None
    if requested:
        statuses = {str(s).strip() for s in requested if str(s).strip() in _FINISHED_GDRIVE_JOB_STATUSES}
        if not statuses:
            raise HTTPException(
                status_code=400,
                detail="Укажите корректные статусы для очистки: done, error, cancelled.",
            )
    else:
        statuses = set(_FINISHED_GDRIVE_JOB_STATUSES)
    deleted_count = await _clear_gdrive_jobs(statuses)
    return {"ok": True, "deleted_count": deleted_count}


def _clean_rel_subpath(raw_path: str) -> str:
    parts = [p for p in str(raw_path or "").replace("\\", "/").split("/") if p and p not in (".", "..")]
    return "/".join(parts)


@api.post("/api/modal/import")
async def modal_start_import(req: ModalTransferRequest, request: Request):
    """Запускает прямой сервер-серверный перенос Modal -> Modal."""
    src_url = (req.source_url or "").strip().rstrip("/")
    if not (src_url.startswith("http://") or src_url.startswith("https://")):
        raise HTTPException(status_code=400, detail="Укажите корректный URL исходного сервера Modal.")
    src_auth_key = _decode_b64_exact(req.source_auth_key_b64, 32, "source_auth_key_b64")
    src_auth_label = (req.source_auth_label or "modalcloud-auth-v2").strip() or "modalcloud-auth-v2"
    if not req.items:
        raise HTTPException(status_code=400, detail="Не выбраны файлы для переноса.")

    target_folder_rel = (req.target_folder or "").replace("\\", "/").strip("/")
    resolve_vault_path(target_folder_rel, allow_root=True)

    target_key_bytes: Optional[bytes] = None
    if req.source_password is not None and req.source_password != "":
        if not req.target_key_b64 or not req.target_salt_b64:
            raise HTTPException(status_code=400, detail="Для перешифровки требуются target_key_b64 и target_salt_b64.")
        target_key_bytes = _decode_b64_exact(req.target_key_b64, 32, "target_key_b64")
        _decode_b64_exact(req.target_salt_b64, 16, "target_salt_b64")
        if not (100_000 <= req.target_iterations <= 2_000_000):
            raise HTTPException(status_code=400, detail="Недопустимое число итераций PBKDF2.")

    req_tid = (req.target_modal_token_id or "").strip()
    req_tsec = (req.target_modal_token_secret or "").strip()
    if bool(req_tid) != bool(req_tsec):
        raise HTTPException(
            status_code=400,
            detail="Для записи в удалённый Volume передайте оба параметра: target_modal_token_id и target_modal_token_secret.",
        )

    remote_creds: Optional[tuple[str, str, str, Optional[str]]] = None
    if req_tid and req_tsec:
        remote_creds = (
            req_tid,
            req_tsec,
            (req.target_modal_volume_name or "modalcloud-vault-volume").strip() or "modalcloud-vault-volume",
            (req.target_modal_environment or "").strip() or None,
        )
    else:
        remote_creds = _extract_remote_volume_headers(request)

    if remote_creds is not None:
        remote_auth = getattr(request.state, "remote_auth_state", None)
        if remote_auth is None:
            remote_auth = await _load_remote_volume_auth(*remote_creds)
        epoch = remote_auth.get("key_id") if isinstance(remote_auth, dict) else None
    else:
        epoch = get_auth_state().get("key_id")

    normalized_items: list[dict] = []
    expected_total = 0
    for it in req.items:
        src_p = _clean_rel_subpath(it.source_path)
        if not src_p:
            continue
        rel_p = _clean_rel_subpath(it.rel_path or src_p.split("/")[-1])
        if not rel_p:
            rel_p = src_p.split("/")[-1]
        sz = int(it.size) if (it.size is not None and int(it.size) > 0) else 0
        expected_total += sz
        normalized_items.append({"source_path": src_p, "rel_path": rel_p, "size": sz})

    if not normalized_items:
        raise HTTPException(status_code=400, detail="Список файлов для переноса пуст.")

    job_id = secrets.token_hex(8)
    now = int(time.time())
    op_label = "Перемещение" if req.delete_source else "Копирование"
    if len(normalized_items) == 1:
        display_name = f"Modal: {normalized_items[0]['rel_path']}"[:120]
    else:
        display_name = f"Modal ({op_label}): {len(normalized_items)} файл(ов)"

    job = {
        "id": job_id,
        "direction": "import",
        "mode": "modal",
        "status": "queued",
        "name": display_name,
        "vault_path": target_folder_rel,
        "transferred_bytes": 0,
        "skipped_bytes": 0,
        "downloaded_bytes": 0,
        "remaining_bytes": expected_total if expected_total > 0 else None,
        "total_bytes": expected_total if expected_total > 0 else None,
        "speed_bps": 0,
        "error": None,
        "warning": None,
        "files_failed": 0,
        "failed_files": [],
        "drive_file_id": None,
        "web_view_link": None,
        "created_at": now,
        "started_at": None,
        "finished_at": None,
        "updated_at": now,
    }
    await _save_gdrive_job(job)

    allowed_remote_hdrs = {
        k: v
        for k, v in (req.source_remote_headers or {}).items()
        if k
        in (
            "X-Modal-Target-Token-Id",
            "X-Modal-Target-Token-Secret",
            "X-Modal-Target-Volume",
            "X-Modal-Target-Env",
        )
        and v
    }

    source_is_local = False
    if not allowed_remote_hdrs:
        req_host = (
            (
                request.headers.get("x-forwarded-host")
                or request.headers.get("host")
                or request.url.netloc
                or ""
            )
            .split(",")[0]
            .strip()
            .lower()
        )
        src_host = (urlparse(src_url).netloc or "").strip().lower()
        local_auth = get_auth_state()
        if src_host and req_host and src_host == req_host and isinstance(local_auth, dict) and local_auth.get("key"):
            try:
                local_key_bytes = base64.b64decode(local_auth["key"])
                if len(local_key_bytes) == 32 and hmac.compare_digest(src_auth_key, local_key_bytes):
                    source_is_local = True
            except Exception:
                pass

    normalized_source_folders: list[str] = []
    seen_folders: set[str] = set()
    for raw_f in req.source_folders or []:
        clean_f = _clean_rel_subpath(raw_f)
        if clean_f and clean_f not in seen_folders:
            seen_folders.add(clean_f)
            normalized_source_folders.append(clean_f)

    payload = {
        "job": dict(job),
        "source_url": src_url,
        "source_auth_key": src_auth_key,
        "source_auth_label": src_auth_label,
        "source_remote_headers": allowed_remote_hdrs,
        "source_is_local": source_is_local,
        "items": normalized_items,
        "source_folders": normalized_source_folders,
        "target_folder_rel": target_folder_rel,
        "delete_source": bool(req.delete_source),
        "skip_existing": bool(req.skip_existing),
        "source_password": req.source_password,
        "target_key_bytes": target_key_bytes,
        "target_salt_b64": req.target_salt_b64,
        "target_iterations": req.target_iterations,
        "epoch": epoch,
        "remote_creds": remote_creds,
    }
    target_key_bytes = None

    if _is_modal_container():
        call = await modal_transfer_worker.spawn.aio(payload)
        job["call_id"] = call.object_id
        await _save_gdrive_job(job)
    else:
        asyncio.create_task(_execute_modal_transfer(payload))
    return {"ok": True, "job_id": job_id}


async def _execute_modal_transfer(payload: dict) -> None:
    """Выполняет прямой перенос Modal -> Modal в фоне."""
    job: dict = payload["job"]
    job_id: str = job["id"]
    src_url: str = payload["source_url"]
    src_auth_key: bytes = payload["source_auth_key"]
    src_auth_label: str = payload.get("source_auth_label") or "modalcloud-auth-v2"
    src_remote_headers: dict[str, str] = payload.get("source_remote_headers") or {}
    source_is_local: bool = bool(payload.get("source_is_local")) and not bool(src_remote_headers)
    items: list[dict] = payload["items"]
    raw_source_folders: list[str] = [
        _clean_rel_subpath(f) for f in (payload.get("source_folders") or []) if _clean_rel_subpath(f)
    ]
    # Убираем дочерние папки, если их родительская папка уже выбрана целиком
    source_folders: list[str] = []
    for cand_f in sorted(set(raw_source_folders), key=lambda s: (s.count("/"), len(s))):
        if not any(cand_f == parent or cand_f.startswith(parent + "/") for parent in source_folders):
            source_folders.append(cand_f)
    target_folder_rel: str = payload["target_folder_rel"]
    delete_source: bool = bool(payload.get("delete_source"))
    skip_existing: bool = bool(payload.get("skip_existing"))
    source_password: Optional[str] = payload.get("source_password")
    target_key_bytes: Optional[bytes] = payload.get("target_key_bytes")
    target_salt_b64: Optional[str] = payload.get("target_salt_b64")
    target_iterations: int = int(payload.get("target_iterations") or 600_000)
    epoch = payload.get("epoch")
    remote_creds = payload.get("remote_creds")

    async def _run_transfer() -> None:
        _mark_job_started(job)
        await _save_gdrive_job(job)

        speed_tracker = _make_gdrive_speed_tracker()
        is_remote = remote_creds is not None
        needs_reencrypt = bool(source_password and target_key_bytes and target_salt_b64)
        reencrypt_key_cache: dict[tuple[bytes, int], bytes] = {}
        reencrypt_sem = asyncio.Semaphore(max(2, os.cpu_count() or 4))

        staging_root: Optional[Path] = None
        staging_vault: Optional[Path] = None
        target_vol = None
        local_vault_root = Path(VAULT_DIR).resolve()

        if source_is_local or not is_remote:
            await reload_volume()

        need_staging = is_remote and not (source_is_local and not needs_reencrypt)
        if is_remote:
            r_tid, r_tsec, r_vol, r_env = remote_creds  # type: ignore[misc]
            target_client = await modal.Client.from_credentials.aio(r_tid, r_tsec)
            target_vol = modal.Volume.from_name(
                r_vol,
                environment_name=r_env,
                client=target_client,
                create_if_missing=True,
            )
            if need_staging:
                staging_root = Path(tempfile.mkdtemp(prefix=f"modal_xfer_{job_id}_"))
                staging_vault = staging_root / "vault"
                staging_vault.mkdir(parents=True, exist_ok=True)
                root = staging_vault
            else:
                root = local_vault_root
        else:
            root = local_vault_root

        clean_base = target_folder_rel.replace("\\", "/").strip("/")
        dest_base = (root / clean_base) if clean_base else root
        if not (source_is_local and is_remote and not needs_reencrypt):
            await run_in_threadpool(ensure_dir, dest_base)

        remote_existing: set[str] = set()
        if is_remote and target_vol is not None and skip_existing:
            remote_list_root = f"/vault/{clean_base}" if clean_base else "/vault"
            try:
                entries = await target_vol.listdir.aio(remote_list_root, recursive=True)
                for entry in entries:
                    etype = getattr(entry.type, "value", entry.type)
                    if etype == 1:
                        epath = str(entry.path or "").lstrip("/")
                        if epath.startswith("vault/"):
                            epath = epath[len("vault/"):]
                        if epath:
                            remote_existing.add(epath)
            except Exception:
                pass

        def _sign_source_headers(method: str, req_path: str) -> dict[str, str]:
            stamp = int(time.time())
            nonce = secrets.token_hex(16)
            clean_p = unquote(req_path)
            msg = f"{src_auth_label}:{stamp}:{nonce}:{method.upper()}:{clean_p}".encode("utf-8")
            sig = hmac.new(src_auth_key, msg, hashlib.sha256).hexdigest()
            return {"Authorization": f"ModalCloud v2:{stamp}:{nonce}:{sig}", **src_remote_headers}

        src_tid = (src_remote_headers.get("X-Modal-Target-Token-Id") or "").strip()
        src_tsec = (src_remote_headers.get("X-Modal-Target-Token-Secret") or "").strip()
        src_vol_name = (src_remote_headers.get("X-Modal-Target-Volume") or "modalcloud-vault-volume").strip() or "modalcloud-vault-volume"
        src_env_name = (src_remote_headers.get("X-Modal-Target-Env") or "").strip() or None
        source_vol = (
            await _open_remote_volume((src_tid, src_tsec, src_vol_name, src_env_name))
            if (src_tid and src_tsec)
            else None
        )

        transferred_total = 0
        skipped_total = 0
        failed_files: list[str] = []
        pending_remote_upload: list[tuple[Path, str, str, int]] = []
        pending_remote_bytes = 0
        staged_bytes = 0
        batch_lock = asyncio.Lock()
        upload_sem = asyncio.Semaphore(MODAL_XFER_UPLOAD_CONCURRENCY)
        delete_sem = asyncio.Semaphore(MODAL_XFER_DELETE_CONCURRENCY)
        large_file_sem = asyncio.Semaphore(MODAL_XFER_LARGE_FILE_CONCURRENCY)
        commit_lock = asyncio.Lock()
        local_batch_lock = asyncio.Lock()
        uncommitted_local_files = 0
        uncommitted_local_bytes = 0
        last_local_commit_ts = time.monotonic()
        pending_delete_after_commit: list[str] = []
        bg_upload_tasks: set[asyncio.Task] = set()
        bg_delete_tasks: set[asyncio.Task] = set()
        deferred_folder_files: dict[str, list[str]] = {f: [] for f in source_folders}
        folder_has_errors: set[str] = set()
        folder_transferred_count: dict[str, int] = {f: 0 for f in source_folders}

        _TRANSIENT_VOLUME_ERROR_MARKERS = (
            "too many layers",
            "429",
            "rate limit",
            "temporarily unavailable",
            "deadline exceeded",
            "resource exhausted",
        )

        async def _retry_volume_op(coro_factory, *, max_attempts: int = 6):
            for attempt in range(max_attempts):
                try:
                    return await coro_factory()
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    msg = str(exc).lower()
                    is_transient = any(marker in msg for marker in _TRANSIENT_VOLUME_ERROR_MARKERS)
                    if not is_transient or attempt >= max_attempts - 1:
                        raise
                    delay = min(60.0, 5.0 * (2 ** attempt))
                    await asyncio.sleep(delay)

        def _in_source_folder(sp: str) -> Optional[str]:
            clean_sp = _clean_rel_subpath(sp)
            for fld in source_folders:
                if clean_sp.startswith(fld + "/"):
                    return fld
            return None

        def _mark_file_failed(sp: str, err: object) -> None:
            failed_files.append(f"{sp}: {err}")
            fld = _in_source_folder(sp)
            if fld is not None:
                folder_has_errors.add(fld)

        def _record_progress(delta: int, *, skipped: bool = False) -> None:
            nonlocal transferred_total, skipped_total
            if skipped:
                skipped_total += delta
                job["skipped_bytes"] = skipped_total
            transferred_total += delta
            downloaded = max(0, transferred_total - skipped_total)
            job["transferred_bytes"] = transferred_total
            job["downloaded_bytes"] = downloaded
            if job.get("total_bytes"):
                job["remaining_bytes"] = max(0, int(job["total_bytes"]) - transferred_total)
            if not skipped:
                job["speed_bps"] = speed_tracker(downloaded)
            job["updated_at"] = int(time.time())

        def _resolve_local_source(src_p: str) -> Optional[Path]:
            try:
                clean_src = _normalize_remote_rel(src_p)
            except HTTPException:
                return None
            if not clean_src:
                return None
            cand = (local_vault_root / clean_src).resolve()
            if not cand.is_relative_to(local_vault_root) or cand == local_vault_root:
                return None
            return cand

        async def _delete_source_batch(http_client: Optional[httpx.AsyncClient], src_paths: list[str]) -> None:
            if not delete_source or not src_paths:
                return
            if source_is_local:
                for sp in src_paths:
                    cand = _resolve_local_source(sp)
                    if cand is not None:
                        try:
                            cand.unlink(missing_ok=True)
                        except OSError as exc:
                            failed_files.append(f"{sp}: {exc}")
                return

            if source_vol is not None:
                async def _del_one_vol(sp: str) -> None:
                    clean_src = _normalize_remote_rel(sp)
                    async with delete_sem:
                        try:
                            await _retry_volume_op(
                                lambda p=clean_src: source_vol.remove_file.aio(f"/vault/{p}", recursive=False)
                            )
                        except FileNotFoundError:
                            pass
                        except Exception as exc:
                            failed_files.append(f"{sp}: {exc}")

                await asyncio.gather(*(_del_one_vol(sp) for sp in src_paths))
                return

            if http_client is None:
                return

            async def _del_one_http(sp: str) -> None:
                del_req_path = f"/api/files/{quote(sp, safe='/')}"
                del_url = f"{src_url}{del_req_path}"
                async with delete_sem:
                    try:
                        del_resp = await http_client.delete(
                            del_url, headers=_sign_source_headers("DELETE", del_req_path)
                        )
                        if del_resp.status_code not in (200, 204, 404):
                            failed_files.append(f"{sp}: HTTP {del_resp.status_code}")
                    except Exception as exc:
                        failed_files.append(f"{sp}: {exc}")

            bulk_req_path = "/api/bulk"
            bulk_url = f"{src_url}{bulk_req_path}"
            for i in range(0, len(src_paths), 300):
                chunk_paths = src_paths[i : i + 300]
                try:
                    resp = await http_client.post(
                        bulk_url,
                        json={"action": "delete", "paths": chunk_paths},
                        headers=_sign_source_headers("POST", bulk_req_path),
                    )
                except Exception:
                    await asyncio.gather(*(_del_one_http(sp) for sp in chunk_paths))
                    continue

                if resp.status_code == 200:
                    try:
                        data = resp.json()
                    except Exception:
                        data = {}
                    for f_item in data.get("failed") or []:
                        if isinstance(f_item, dict):
                            err_msg = str(f_item.get("error") or "")
                            if "не найден" in err_msg.lower():
                                continue
                            failed_files.append(f"{f_item.get('path')}: {err_msg}")
                elif resp.status_code in (404, 405):
                    await asyncio.gather(*(_del_one_http(sp) for sp in chunk_paths))
                else:
                    failed_files.append(f"bulk delete HTTP {resp.status_code}")

        def _track_bg_task(task: asyncio.Task, task_set: set[asyncio.Task]) -> None:
            task_set.add(task)
            task.add_done_callback(task_set.discard)

        def _record_success_for_folder(src_p: str, *, add_to_deferred: bool = True) -> Optional[str]:
            fld = _in_source_folder(src_p)
            if fld is not None:
                folder_transferred_count[fld] = folder_transferred_count.get(fld, 0) + 1
                if add_to_deferred:
                    deferred_folder_files.setdefault(fld, []).append(src_p)
            return fld

        async def _finalize_source_folders_deletion(http_client: Optional[httpx.AsyncClient]) -> bool:
            """Удаляет целиком перенесённые папки за 1 вызов, если в них не было ошибок."""
            if not delete_source or not source_folders:
                return False
            local_dirty = False
            for fld in source_folders:
                if fld in folder_has_errors:
                    files_to_del = deferred_folder_files.get(fld) or []
                    if files_to_del:
                        await _delete_source_batch(http_client, files_to_del)
                        if source_is_local:
                            local_dirty = True
                    continue
                if folder_transferred_count.get(fld, 0) <= 0:
                    continue

                if source_is_local:
                    cand = _resolve_local_source(fld)
                    if cand is not None and cand.exists():
                        try:
                            await run_in_threadpool(shutil.rmtree, cand, True)
                            local_dirty = True
                        except Exception as exc:
                            failed_files.append(f"{fld}: {exc}")
                    continue

                if source_vol is not None:
                    try:
                        await _retry_volume_op(
                            lambda f=fld: source_vol.remove_file.aio(f"/vault/{f}", recursive=True)
                        )
                    except FileNotFoundError:
                        pass
                    except Exception as exc:
                        failed_files.append(f"{fld}: {exc}")
                    continue

                if http_client is not None:
                    bulk_req_path = "/api/bulk"
                    bulk_url = f"{src_url}{bulk_req_path}"
                    bulk_ok = False
                    try:
                        resp = await http_client.post(
                            bulk_url,
                            json={"action": "delete", "paths": [fld]},
                            headers=_sign_source_headers("POST", bulk_req_path),
                        )
                        if resp.status_code == 200:
                            data = resp.json() if resp.content else {}
                            if not (data.get("failed") or []):
                                bulk_ok = True
                    except Exception:
                        pass
                    if not bulk_ok:
                        files_to_del = deferred_folder_files.get(fld) or []
                        if files_to_del:
                            await _delete_source_batch(http_client, files_to_del)
            return local_dirty

        async def _upload_remote_batch(
            http_client: httpx.AsyncClient, batch_items: list[tuple[Path, str, str, int]]
        ) -> None:
            nonlocal staged_bytes
            if not is_remote or target_vol is None or not batch_items:
                return
            upload_ok = False
            try:
                async def _do_batch_upload() -> None:
                    async with target_vol.batch_upload.aio(force=True) as batch:
                        for local_p, rel_v, _, _ in batch_items:
                            batch.put_file(local_p, f"/vault/{rel_v}")

                async with upload_sem:
                    await _retry_volume_op(_do_batch_upload)
                upload_ok = True
            except Exception as batch_exc:
                for _, _, src_p, _ in batch_items:
                    _mark_file_failed(src_p, batch_exc)
            finally:
                freed = 0
                for local_p, _, _, sz in batch_items:
                    freed += sz
                    try:
                        local_p.unlink(missing_ok=True)
                    except OSError:
                        pass
                async with batch_lock:
                    staged_bytes = max(0, staged_bytes - freed)

            if upload_ok and delete_source:
                direct_delete_paths: list[str] = []
                for _, _, src_p, _ in batch_items:
                    if _record_success_for_folder(src_p) is None:
                        direct_delete_paths.append(src_p)
                if direct_delete_paths:
                    del_task = asyncio.create_task(_delete_source_batch(http_client, direct_delete_paths))
                    _track_bg_task(del_task, bg_delete_tasks)

        async def _flush_remote_batch(http_client: httpx.AsyncClient) -> None:
            nonlocal pending_remote_bytes
            if not is_remote or target_vol is None:
                return
            async with batch_lock:
                if not pending_remote_upload:
                    return
                batch_items = list(pending_remote_upload)
                pending_remote_upload.clear()
                pending_remote_bytes = 0
            await _upload_remote_batch(http_client, batch_items)

        async def _run_local_to_remote_direct() -> None:
            assert target_vol is not None
            batches: list[list[tuple[Path, str, str, int]]] = []
            cur_batch: list[tuple[Path, str, str, int]] = []
            cur_bytes = 0

            for item in items:
                src_path = item["source_path"]
                rel_path = item["rel_path"]
                item_size = int(item.get("size") or 0)
                src_local_path = _resolve_local_source(src_path)
                if src_local_path is None:
                    _mark_file_failed(src_path, "недопустимый путь")
                    continue
                virtual_dest = (local_vault_root / clean_base / rel_path).resolve() if clean_base else (local_vault_root / rel_path).resolve()
                if not virtual_dest.is_relative_to(local_vault_root):
                    _mark_file_failed(src_path, "недопустимый путь")
                    continue
                rel_vault = virtual_dest.relative_to(local_vault_root).as_posix()

                if skip_existing and rel_vault in remote_existing:
                    _record_progress(item_size, skipped=True)
                    _record_success_for_folder(src_path)
                    continue
                if not src_local_path.is_file():
                    _mark_file_failed(src_path, "файл не найден в хранилище.")
                    continue

                file_sz = src_local_path.stat().st_size
                cur_batch.append((src_local_path, rel_vault, src_path, file_sz))
                cur_bytes += file_sz
                if len(cur_batch) >= MODAL_XFER_BATCH_FILES or cur_bytes >= MODAL_XFER_BATCH_BYTES:
                    batches.append(cur_batch)
                    cur_batch = []
                    cur_bytes = 0

            if cur_batch:
                batches.append(cur_batch)

            local_deleted_dirty = False

            async def _push_direct_batch(b_items: list[tuple[Path, str, str, int]]) -> None:
                nonlocal local_deleted_dirty
                try:
                    async def _do_push() -> None:
                        async with target_vol.batch_upload.aio(force=True) as batch:
                            for local_p, rel_v, _, _ in b_items:
                                batch.put_file(local_p, f"/vault/{rel_v}")

                    async with upload_sem:
                        await _retry_volume_op(_do_push)
                    batch_sz = sum(sz for _, _, _, sz in b_items)
                    _record_progress(batch_sz)
                    if delete_source:
                        for local_p, _, src_p, _ in b_items:
                            if _record_success_for_folder(src_p) is not None:
                                continue
                            try:
                                local_p.unlink(missing_ok=True)
                            except OSError as exc:
                                failed_files.append(f"{src_p}: {exc}")
                        local_deleted_dirty = True
                except Exception as exc:
                    for _, _, src_p, _ in b_items:
                        _mark_file_failed(src_p, exc)

            if batches:
                await asyncio.gather(*(_push_direct_batch(b) for b in batches))
            if await _finalize_source_folders_deletion(None):
                local_deleted_dirty = True
            if local_deleted_dirty:
                async with commit_lock:
                    await _retry_volume_op(commit_volume)

        transfer_sem = asyncio.Semaphore(MODAL_XFER_CONCURRENCY)

        async def _run_local_to_local() -> None:
            nonlocal uncommitted_local_files, uncommitted_local_bytes, last_local_commit_ts

            async def _copy_or_move_one(item: dict) -> None:
                nonlocal uncommitted_local_files, uncommitted_local_bytes, last_local_commit_ts
                async with transfer_sem:
                    src_path = item["source_path"]
                    rel_path = item["rel_path"]
                    item_size = int(item.get("size") or 0)
                    src_local_path = _resolve_local_source(src_path)
                    dest_path = (dest_base / rel_path).resolve()
                    if src_local_path is None or not dest_path.is_relative_to(local_vault_root):
                        _mark_file_failed(src_path, "недопустимый путь")
                        return
                    if skip_existing and dest_path.is_file():
                        _record_progress(item_size, skipped=True)
                        return
                    if src_local_path == dest_path and not needs_reencrypt:
                        _record_progress(item_size, skipped=True)
                        return
                    if not src_local_path.is_file():
                        _mark_file_failed(src_path, "файл не найден в хранилище.")
                        return

                    await run_in_threadpool(ensure_dir, dest_path.parent)
                    try:
                        if needs_reencrypt:
                            async with reencrypt_sem:
                                await run_in_threadpool(
                                    gdrive_bridge.reencrypt_container_file,
                                    src_local_path,
                                    source_password,
                                    dest_path,
                                    target_key_bytes,
                                    target_salt_b64,
                                    target_iterations,
                                    epoch,
                                    key_cache=reencrypt_key_cache,
                                    preserve_src=not delete_source,
                                )
                        elif delete_source:
                            await run_in_threadpool(os.replace, src_local_path, dest_path)
                        else:
                            await run_in_threadpool(shutil.copyfile, src_local_path, dest_path)

                        file_sz = dest_path.stat().st_size if dest_path.exists() else item_size
                        _record_progress(file_sz)
                        if not delete_source:
                            adjust_storage_used_cache(file_sz)

                        do_commit = False
                        async with local_batch_lock:
                            uncommitted_local_files += 1
                            uncommitted_local_bytes += file_sz
                            now_mono = time.monotonic()
                            if (
                                uncommitted_local_files >= MODAL_XFER_LOCAL_COMMIT_FILES
                                or uncommitted_local_bytes >= MODAL_XFER_LOCAL_COMMIT_BYTES
                                or (now_mono - last_local_commit_ts) >= MODAL_XFER_LOCAL_COMMIT_INTERVAL_SEC
                            ):
                                uncommitted_local_files = 0
                                uncommitted_local_bytes = 0
                                last_local_commit_ts = now_mono
                                do_commit = True
                        if do_commit:
                            async with commit_lock:
                                await _retry_volume_op(commit_volume)
                    except asyncio.CancelledError:
                        raise
                    except Exception as file_exc:
                        _mark_file_failed(src_path, file_exc)

            await asyncio.gather(*(_copy_or_move_one(item) for item in items))
            async with commit_lock:
                await _retry_volume_op(commit_volume)

        async def _transfer_one(http_client: httpx.AsyncClient, item: dict) -> None:
            nonlocal pending_remote_bytes, staged_bytes
            nonlocal uncommitted_local_files, uncommitted_local_bytes, last_local_commit_ts

            if is_remote:
                while staged_bytes >= MODAL_XFER_STAGE_BACKPRESSURE_BYTES and bg_upload_tasks:
                    done, _ = await asyncio.wait(
                        list(bg_upload_tasks), return_when=asyncio.FIRST_COMPLETED
                    )
                    for t in done:
                        await t

            src_path = item["source_path"]
            rel_path = item["rel_path"]
            item_size = int(item.get("size") or 0)
            dest_path = (dest_base / rel_path).resolve()
            if not dest_path.is_relative_to(root):
                _mark_file_failed(src_path, "недопустимый путь")
                return

            rel_vault = dest_path.relative_to(root).as_posix()
            if skip_existing:
                exists_already = (rel_vault in remote_existing) if is_remote else dest_path.is_file()
                if exists_already:
                    _record_progress(item_size, skipped=True)
                    _record_success_for_folder(src_path, add_to_deferred=False)
                    return

            tmp_path = dest_path.parent / f".modal_xfer_{secrets.token_hex(6)}.tmp"
            completed_ok = False
            file_sz = item_size
            is_large = item_size >= MODAL_XFER_LARGE_FILE_THRESHOLD

            async def _download_and_prepare() -> None:
                nonlocal completed_ok, file_sz
                async with transfer_sem:
                    await run_in_threadpool(ensure_dir, dest_path.parent)
                    dl_req_path = f"/api/download/{quote(src_path, safe='/')}"
                    dl_url = f"{src_url}{dl_req_path}"
                    try:
                        if source_is_local:
                            src_local_path = _resolve_local_source(src_path)
                            if src_local_path is None or not src_local_path.is_file():
                                raise RuntimeError('HTTP 404: {"detail":"Файл не найден в хранилище."}')
                            if needs_reencrypt:
                                async with reencrypt_sem:
                                    await run_in_threadpool(
                                        gdrive_bridge.reencrypt_container_file,
                                        src_local_path,
                                        source_password,
                                        dest_path,
                                        target_key_bytes,
                                        target_salt_b64,
                                        target_iterations,
                                        epoch,
                                        key_cache=reencrypt_key_cache,
                                        preserve_src=True,
                                    )
                            else:
                                await run_in_threadpool(shutil.copyfile, src_local_path, dest_path)
                            file_sz = dest_path.stat().st_size if dest_path.exists() else item_size
                            _record_progress(file_sz)
                        else:
                            if source_vol is not None:
                                clean_src = _normalize_remote_rel(src_path)
                                try:
                                    with open(tmp_path, "wb", buffering=4 * 1024 * 1024) as out_f:
                                        async for chunk in source_vol.read_file.aio(f"/vault/{clean_src}"):
                                            if len(chunk) >= 262144:
                                                await asyncio.to_thread(out_f.write, chunk)
                                            else:
                                                out_f.write(chunk)
                                            _record_progress(len(chunk))
                                except FileNotFoundError:
                                    raise RuntimeError('HTTP 404: {"detail":"Файл не найден в хранилище."}')
                            else:
                                async with http_client.stream(
                                    "GET", dl_url, headers=_sign_source_headers("GET", dl_req_path)
                                ) as resp:
                                    if resp.status_code != 200:
                                        body = (await resp.aread()).decode("utf-8", errors="replace")[:200]
                                        raise RuntimeError(f"HTTP {resp.status_code}: {body}")
                                    with open(tmp_path, "wb", buffering=4 * 1024 * 1024) as out_f:
                                        async for chunk in resp.aiter_bytes(chunk_size=1024 * 1024):
                                            if len(chunk) >= 262144:
                                                await asyncio.to_thread(out_f.write, chunk)
                                            else:
                                                out_f.write(chunk)
                                            _record_progress(len(chunk))

                            if needs_reencrypt:
                                async with reencrypt_sem:
                                    await run_in_threadpool(
                                        gdrive_bridge.reencrypt_container_file,
                                        tmp_path,
                                        source_password,
                                        dest_path,
                                        target_key_bytes,
                                        target_salt_b64,
                                        target_iterations,
                                        epoch,
                                        key_cache=reencrypt_key_cache,
                                    )
                            else:
                                os.replace(tmp_path, dest_path)
                            file_sz = dest_path.stat().st_size if dest_path.exists() else item_size

                        completed_ok = True
                    except asyncio.CancelledError:
                        raise
                    except Exception as file_exc:
                        _mark_file_failed(src_path, file_exc)
                    finally:
                        try:
                            tmp_path.unlink(missing_ok=True)
                        except OSError:
                            pass

            if is_large:
                async with large_file_sem:
                    await _download_and_prepare()
            else:
                await _download_and_prepare()

            if not completed_ok:
                return

            if is_remote:
                batch_to_upload: Optional[list[tuple[Path, str, str, int]]] = None
                async with batch_lock:
                    pending_remote_upload.append((dest_path, rel_vault, src_path, file_sz))
                    pending_remote_bytes += file_sz
                    staged_bytes += file_sz
                    if (
                        len(pending_remote_upload) >= MODAL_XFER_BATCH_FILES
                        or pending_remote_bytes >= MODAL_XFER_BATCH_BYTES
                    ):
                        batch_to_upload = list(pending_remote_upload)
                        pending_remote_upload.clear()
                        pending_remote_bytes = 0
                if batch_to_upload:
                    up_task = asyncio.create_task(_upload_remote_batch(http_client, batch_to_upload))
                    _track_bg_task(up_task, bg_upload_tasks)
            else:
                adjust_storage_used_cache(file_sz)
                to_delete: list[str] = []
                do_commit = False
                async with local_batch_lock:
                    if delete_source:
                        if _record_success_for_folder(src_path) is None:
                            pending_delete_after_commit.append(src_path)
                    uncommitted_local_files += 1
                    uncommitted_local_bytes += file_sz
                    now_mono = time.monotonic()
                    if (
                        uncommitted_local_files >= MODAL_XFER_LOCAL_COMMIT_FILES
                        or uncommitted_local_bytes >= MODAL_XFER_LOCAL_COMMIT_BYTES
                        or (now_mono - last_local_commit_ts) >= MODAL_XFER_LOCAL_COMMIT_INTERVAL_SEC
                    ):
                        uncommitted_local_files = 0
                        uncommitted_local_bytes = 0
                        last_local_commit_ts = now_mono
                        do_commit = True
                        if pending_delete_after_commit:
                            to_delete = list(pending_delete_after_commit)
                            pending_delete_after_commit.clear()
                if do_commit:
                    async with commit_lock:
                        await _retry_volume_op(commit_volume)
                    if to_delete:
                        del_task = asyncio.create_task(_delete_source_batch(http_client, to_delete))
                        _track_bg_task(del_task, bg_delete_tasks)

        try:
            if source_is_local and is_remote and not needs_reencrypt:
                await _run_local_to_remote_direct()
            elif source_is_local and not is_remote:
                await _run_local_to_local()
            else:
                async with httpx.AsyncClient(
                    timeout=httpx.Timeout(30.0, read=600.0, write=120.0),
                    limits=httpx.Limits(max_connections=64, max_keepalive_connections=32),
                    http2=False,
                    follow_redirects=True,
                ) as client:
                    await asyncio.gather(*(_transfer_one(client, item) for item in items))

                    if is_remote:
                        await _flush_remote_batch(client)
                        if bg_upload_tasks:
                            await asyncio.gather(*list(bg_upload_tasks))
                    else:
                        async with commit_lock:
                            await _retry_volume_op(commit_volume)
                        async with local_batch_lock:
                            remaining_delete = list(pending_delete_after_commit)
                            pending_delete_after_commit.clear()
                        if remaining_delete:
                            await _delete_source_batch(client, remaining_delete)

                    if await _finalize_source_folders_deletion(client) and source_is_local:
                        async with commit_lock:
                            await _retry_volume_op(commit_volume)

                    if bg_delete_tasks:
                        await asyncio.gather(*list(bg_delete_tasks))

            job["files_failed"] = len(failed_files)
            job["failed_files"] = failed_files[:50]
            if failed_files and len(failed_files) == len(items):
                final_status = "error"
                job["error"] = failed_files[0]
            else:
                final_status = "done"
                if failed_files:
                    job["warning"] = f"Ошибок при переносе файлов: {len(failed_files)}"
            job["speed_bps"] = 0
            job["remaining_bytes"] = 0
            _mark_job_finished(job, final_status)
        except asyncio.CancelledError:
            for t in list(bg_upload_tasks) + list(bg_delete_tasks):
                if not t.done():
                    t.cancel()
            if bg_upload_tasks or bg_delete_tasks:
                await asyncio.gather(*(list(bg_upload_tasks) + list(bg_delete_tasks)), return_exceptions=True)
            job["speed_bps"] = 0
            job["error"] = "Операция остановлена пользователем."
            _mark_job_finished(job, "cancelled")
        except Exception as exc:
            job["speed_bps"] = 0
            job["error"] = str(exc) or exc.__class__.__name__
            _mark_job_finished(job, "error")
        finally:
            reencrypt_key_cache.clear()
            if staging_root is not None:
                shutil.rmtree(staging_root, ignore_errors=True)

    await _run_with_job_sync(job, _run_transfer())


@api.get("/{full_path:path}")
async def serve_spa(full_path: str):
    """Отдаёт статику сборки; неизвестные пути — с index.html (SPA)."""
    if full_path == "api" or full_path.startswith("api/"):
        raise HTTPException(status_code=404, detail="Неизвестный API-маршрут.")

    if full_path:
        target = static_path(full_path)
        if target is None:
            raise HTTPException(status_code=404, detail="Недопустимый путь.")
        if target.is_file():
            return FileResponse(path=str(target))

    index_file = DIST_DIR / "index.html"
    if index_file.is_file():
        return FileResponse(path=str(index_file))

    return JSONResponse(
        {
            "status": "error",
            "app": "ModalCloud Vault",
            "detail": "Сборка интерфейса не найдена. Выполните 'npm run build' перед развёртыванием."
        },
        status_code=503
    )


@app.function(
    image=image,
    volumes={"/data": volume},
    env={"MODALCLOUD_QUOTA_BYTES": str(1024 ** 4)},  # квота хранилища: 1 ТБ
    timeout=86400,
    cpu=4.0,
    memory=4096,
)
async def gdrive_import_worker(payload: dict) -> None:
    """Автономный воркер Modal для импорта Google Drive -> Modal Volume (работает при закрытом браузере)."""
    os.makedirs(VAULT_DIR, exist_ok=True)
    await _execute_gdrive_import(payload)


@app.function(
    image=image,
    volumes={"/data": volume},
    env={"MODALCLOUD_QUOTA_BYTES": str(1024 ** 4)},  # квота хранилища: 1 ТБ
    timeout=86400,
    cpu=8.0,
    memory=8192,
)
async def gdrive_export_worker(payload: dict) -> None:
    """Автономный воркер Modal для экспорта Modal Volume -> Google Drive и Drive -> Drive (работает при закрытом браузере)."""
    os.makedirs(VAULT_DIR, exist_ok=True)
    kind = payload.get("kind")
    if kind == "batch":
        await _execute_gdrive_export_batch(payload)
    elif kind == "drive_to_drive":
        await _execute_gdrive_to_gdrive(payload)
    else:
        await _execute_gdrive_export(payload)


@app.function(
    image=image,
    volumes={"/data": volume},
    env={"MODALCLOUD_QUOTA_BYTES": str(1024 ** 4)},  # квота хранилища: 1 ТБ
    timeout=86400,
    cpu=8.0,
    memory=8192,
)
async def modal_transfer_worker(payload: dict) -> None:
    """Автономный воркер Modal для прямого переноса Modal <-> Modal."""
    os.makedirs(VAULT_DIR, exist_ok=True)
    await _execute_modal_transfer(payload)


@app.function(
    image=image,
    volumes={"/data": volume},
    env={"MODALCLOUD_QUOTA_BYTES": str(1024 ** 4)},  # квота хранилища: 1 ТБ
    timeout=3600,
    cpu=1.0,
    memory=1024,
    min_containers=0,
    max_containers=1,
    scaledown_window=60
)
@modal.asgi_app()
def web():
    os.makedirs(VAULT_DIR, exist_ok=True)
    return api
