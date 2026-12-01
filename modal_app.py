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

import base64
import hashlib
import hmac
import io
import json
import mimetypes
import os
import re
import secrets
import shutil
import threading
import time
import uuid
import zipfile
from pathlib import Path
from typing import List, Optional
from urllib.parse import quote, unquote

import modal
from fastapi import FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool

VAULT_DIR = "/data/vault"

# Каталог сборки фронтенда: локальный — источник для образа,
# /app/dist — то, что монтируется в контейнер.
LOCAL_DIST = Path(__file__).resolve().parent / "dist"
DIST_DIR = Path("/app/dist") if Path("/app/dist").is_dir() else LOCAL_DIST

CONTAINER_FORMAT = "MODALCLOUD"
MAX_UPLOAD_SIZE = 100 * 1024 * 1024 * 1024  # 100 GB (102400 MB)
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


def dir_size(path: Path) -> int:
    """Рекурсивный размер каталога в байтах (без скрытых элементов)."""
    total = 0
    try:
        for base, dirs, files in os.walk(path):
            dirs[:] = [d for d in dirs if not d.startswith(".")]
            for name in files:
                if name.startswith("."):
                    continue
                try:
                    total += (Path(base) / name).stat().st_size
                except OSError:
                    continue
    except OSError:
        return 0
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


def storage_used_bytes() -> int:
    """Считает занятое место (только пользовательские файлы, без служебных каталогов)."""
    root = vault_root()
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
    return used


def check_quota(incoming: int) -> None:
    """Проверяет, что после загрузки хранилище не превысит установленную квоту."""
    if QUOTA_BYTES <= 0 or incoming <= 0:
        return
    if storage_used_bytes() + incoming > QUOTA_BYTES:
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

image = (
    modal.Image.debian_slim(python_version="3.11")
    .pip_install("fastapi", "uvicorn", "python-multipart", "pillow")
    .add_local_dir(
        str(LOCAL_DIST),
        remote_path="/app/dist",
        ignore=["*.map"]
    )
)

api = FastAPI(title="ModalCloud Vault API")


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
        if not verify_request_signature(get_auth_state(), parsed, request.method, candidates):
            # Локальный кэш Volume мог устареть — перечитываем и проверяем ещё раз.
            await reload_volume()
            if not verify_request_signature(get_auth_state(force=True), parsed, request.method, candidates):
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
def sanitize_filename(filename: Optional[str]) -> str:
    """Приводит имя файла/папки к безопасному виду, сохраняя оригинальное имя и любое расширение."""
    base = os.path.basename(filename or "")
    clean = "".join(c for c in base if c.isalnum() or c in "._- ")
    clean = clean.strip(". ")
    if not clean:
        clean = f"vault_file_{int(time.time())}"
    return clean[:200]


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


async def commit_volume() -> None:
    """Фиксирует изменения Volume; ошибка не должна ломать сам запрос."""
    try:
        await run_in_threadpool(volume.commit)
        _metadata_state["dirty"] = False
    except Exception as exc:
        print(f"Volume commit error: {exc}")


async def reload_volume() -> None:
    """Обновляет содержимое Volume из хранилища."""
    try:
        await run_in_threadpool(volume.reload)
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
async def auth_status():
    """Состояние хранилища: настроено ли оно и какая соль используется."""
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
async def auth_state():
    """Текущее состояние ключа хранилища (только для подписанных запросов).

    Отдаёт соль предыдущей эпохи, если она ещё доступна: клиенту она нужна,
    чтобы продолжить перешифровку файлов после смены мастер-пароля.
    """
    auth = get_auth_state()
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


@api.get("/api/files")
async def list_vault_files(path: str = "", sort: str = "modified", order: str = "desc"):
    """Отдаёт содержимое каталога хранилища с метаданными, сортировкой и отметками."""
    await reload_volume()

    root = vault_root()
    root.mkdir(parents=True, exist_ok=True)
    target_dir = resolve_vault_path(path, allow_root=True)

    if not target_dir.exists() or not target_dir.is_dir():
        raise HTTPException(status_code=404, detail="Каталог не найден.")

    sort_key = (sort or "modified").lower()
    if sort_key not in {"name", "size", "modified"}:
        sort_key = "modified"
    reverse = (order or "desc").lower() != "asc"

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
                folders.append({
                    "name": entry.name,
                    "path": rel,
                    "modified": int(stat.st_mtime),
                    "count": sub_count,
                    "size": dir_size(entry),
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
        breadcrumbs = [{"name": "Корень", "path": ""}]
        if current_rel:
            parts = current_rel.split("/")
            cum_path = []
            for part in parts:
                cum_path.append(part)
                breadcrumbs.append({"name": part, "path": "/".join(cum_path)})

        return {
            "current_path": current_rel,
            "breadcrumbs": breadcrumbs,
            "folders": folders,
            "files": files,
            "total_size": total_size,
            "count": len(files) + len(folders)
        }

    result = await run_in_threadpool(collect)
    return result


@api.get("/api/folders")
async def list_all_folders():
    """Возвращает список всех папок в Modal Volume для быстрых селекторов и перемещения."""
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


@api.get("/api/folders/tree")
async def list_folder_tree():
    """Возвращает дерево папок хранилища для боковой панели навигации."""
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
async def create_folder(req: FolderCreateRequest):
    root = vault_root()
    raw_name = (req.name or "").strip().replace("\\", "/")
    raw_parts = [p for p in raw_name.split("/") if p]
    if not raw_parts:
        raise HTTPException(status_code=400, detail="Недопустимое имя папки.")
    if any(p.startswith(".") for p in raw_parts):
        raise HTTPException(status_code=400, detail="Недопустимое имя папки (служебные имена запрещены).")
    parts = [sanitize_filename(p) for p in raw_parts]
    if not parts:
        raise HTTPException(status_code=400, detail="Недопустимое имя папки.")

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
async def download_encrypted_file(filename: str):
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
async def delete_vault_file(filename: str):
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
    timeout=3600,
    memory=2048,
    min_containers=0,
    max_containers=1,
    scaledown_window=300
)
@modal.asgi_app()
def web():
    os.makedirs(VAULT_DIR, exist_ok=True)
    return api
