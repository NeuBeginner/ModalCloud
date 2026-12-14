"""Прямой сервер-серверный мост Google Drive <-> ModalCloud.

Обеспечивает потоковое скачивание файлов из Google Drive (через OAuth-токен
пользователя или по публичной ссылке) с немедленным шифрованием на сервере
Modal в стандартный бинарный контейнер MODALCLOUD v2 (AES-256-GCM), а также
потоковую расшифровку контейнера во временный файл и возобновляемую загрузку
(resumable upload) обратно в Google Drive без прогона файлов через ПК клиента.
"""

from __future__ import annotations

import asyncio
import base64
import errno
import hashlib
import html
import io
import json
import logging
import mimetypes
import os
import random
import re
import secrets
import shutil
import struct
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, AsyncIterator, Awaitable, Callable, Optional
from urllib.parse import parse_qs, unquote, urlencode, urlparse

import httpx
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

logger = logging.getLogger("modalcloud.gdrive")
if not logger.handlers:
    _handler = logging.StreamHandler(sys.stderr)
    _handler.setFormatter(logging.Formatter("[gdrive] %(levelname)s: %(message)s"))
    logger.addHandler(_handler)
logger.setLevel(logging.INFO)
logger.propagate = False

GDRIVE_API_BASE = "https://www.googleapis.com/drive/v3"
GDRIVE_UPLOAD_BASE = "https://www.googleapis.com/upload/drive/v3"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"

STREAM_CHUNK_SIZE = 8 * 1024 * 1024  # 8 МБ
UPLOAD_CHUNK_SIZE = 64 * 1024 * 1024  # 64 МБ (кратно 256 КБ по требованиям Drive API)
GDRIVE_MULTIPART_THRESHOLD = 5 * 1024 * 1024  # 5 МБ — загрузка в Google Drive за 1 HTTP-запрос
GDRIVE_IN_MEMORY_EXPORT_LIMIT = 32 * 1024 * 1024  # 32 МБ — расшифровка в памяти без временных файлов
RANGE_CHUNK_SIZE = 4 * 1024 * 1024  # 4 МБ на один параллельный Range-запрос (< 64 МБ)
RANGE_MEDIUM_CHUNK_SIZE = 16 * 1024 * 1024  # 16 МБ для средних файлов (64–512 МБ)
RANGE_MEDIUM_THRESHOLD = 64 * 1024 * 1024
RANGE_LARGE_CHUNK_SIZE = 32 * 1024 * 1024  # 32 МБ для крупных файлов (>= 512 МБ)
RANGE_LARGE_THRESHOLD = 512 * 1024 * 1024
RANGE_MIN_SIZE = 4 * 1024 * 1024  # Порог включения параллельного Range-скачивания
RANGE_DOWNLOAD_CONCURRENCY = 12
RANGE_FOLDER_DOWNLOAD_CONCURRENCY = 6
GDRIVE_IMPORT_CONCURRENCY = 20
GDRIVE_LARGE_IMPORT_CONCURRENCY = 4
GDRIVE_EXPORT_CONCURRENCY = 20
GDRIVE_LARGE_EXPORT_CONCURRENCY = 4
GDRIVE_LIST_CONCURRENCY = 12
_TRANSIENT_HTTP_STATUSES = (429, 500, 502, 503, 504)
_MAX_DRIVE_RETRIES = 10
_UNKNOWN_403_MAX_RETRIES = 4
_FOLDER_RETRY_COOLDOWNS = (15.0, 30.0)
_RATE_LIMIT_BASE_DELAY = 1.5
_MAX_RETRY_BACKOFF_SECONDS = 30.0
_RANGE_READ_TIMEOUT = httpx.Timeout(connect=15.0, read=45.0, write=30.0, pool=60.0)
_UPLOAD_CHUNK_TIMEOUT = httpx.Timeout(connect=20.0, read=120.0, write=120.0, pool=60.0)

CONTAINER_MAGIC = "MODALCLOUD"
CONTAINER_VERSION = 2
SUPPORTED_CONTAINER_VERSIONS = (1, 2, 3)
CONTAINER_CIPHER = "AES-256-GCM"
CONTAINER_KDF = "PBKDF2-SHA-256"
MIN_ITERATIONS = 100_000
MAX_ITERATIONS = 2_000_000
# Порог перехода на сегментированный формат v3 (запас до лимита AES-GCM 64 GiB - 32 B).
CHUNKED_THRESHOLD_BYTES = 32 * 1024 * 1024 * 1024
V3_CHUNK_SIZE = 64 * 1024 * 1024  # 64 МБ на один AES-GCM сегмент

GDRIVE_SHORTCUT_MIME = "application/vnd.google-apps.shortcut"

GOOGLE_WORKSPACE_EXPORTS: dict[str, tuple[str, str]] = {
    "application/vnd.google-apps.document": (
        ".docx",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ),
    "application/vnd.google-apps.spreadsheet": (
        ".xlsx",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ),
    "application/vnd.google-apps.presentation": (
        ".pptx",
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    ),
    "application/vnd.google-apps.drawing": (".pdf", "application/pdf"),
}

DOCS_PUBLIC_EXPORTS: dict[str, tuple[str, str, str]] = {
    "document": (
        "docx",
        ".docx",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ),
    "spreadsheets": (
        "xlsx",
        ".xlsx",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ),
    "presentation": (
        "pptx",
        ".pptx",
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    ),
    "drawings": ("pdf", ".pdf", "application/pdf"),
}

_RAW_ID_RE = re.compile(r"^[A-Za-z0-9_-]{10,128}$")
_DRIVE_FILE_PATH_RE = re.compile(r"/file/d/([A-Za-z0-9_-]{10,128})")
_DOCS_PATH_RE = re.compile(
    r"/(document|spreadsheets|presentation|drawings)/(?:u/\d+/)?d/([A-Za-z0-9_-]{10,128})"
)
_FORM_ACTION_RE = re.compile(r'<form[^>]+action=["\']([^"\']+)["\']', re.IGNORECASE)
_HIDDEN_INPUT_RE = re.compile(
    r'<input[^>]+type=["\']hidden["\'][^>]*>',
    re.IGNORECASE,
)
_ATTR_RE_TEMPLATE = r'\b%s=["\']([^"\']*)["\']'


def extract_gdrive_file_id(url_or_id: str) -> tuple[str, Optional[str]]:
    """Извлекает (file_id, doc_kind) из ссылки Google Drive / Docs или raw ID."""
    raw = (url_or_id or "").strip()
    if not raw:
        raise ValueError("Укажите ссылку или ID файла Google Drive.")

    if _RAW_ID_RE.match(raw):
        return raw, None

    parsed = urlparse(raw)
    if not parsed.scheme and ("drive.google.com" in raw or "docs.google.com" in raw):
        parsed = urlparse(f"https://{raw}")

    host = (parsed.hostname or "").lower()
    if host not in {
        "drive.google.com",
        "docs.google.com",
        "drive.usercontent.google.com",
    }:
        raise ValueError("Не удалось распознать ссылку Google Drive или Google Docs.")

    if "drive.google.com" in host or "drive.usercontent.google.com" in host:
        match = _DRIVE_FILE_PATH_RE.search(parsed.path)
        if match:
            return match.group(1), None
        query_id = (parse_qs(parsed.query).get("id") or [None])[0]
        if query_id and _RAW_ID_RE.match(query_id):
            return query_id, None

    if "docs.google.com" in host:
        match = _DOCS_PATH_RE.search(parsed.path)
        if match:
            return match.group(2), match.group(1)

    raise ValueError("Не удалось распознать ID файла Google Drive из ссылки.")


def parse_content_disposition_filename(header_val: Optional[str]) -> Optional[str]:
    """Извлекает имя файла из заголовка Content-Disposition (включая RFC 5987)."""
    if not header_val:
        return None

    star_match = re.search(r"filename\*\s*=\s*(?:UTF-8|utf-8)''([^;]+)", header_val)
    if star_match:
        decoded = unquote(star_match.group(1).strip().strip('"'))
        if decoded:
            return os.path.basename(decoded)

    plain_match = re.search(r'filename\s*=\s*"([^"]+)"', header_val)
    if plain_match:
        decoded = unquote(plain_match.group(1).strip())
        if decoded:
            return os.path.basename(decoded)

    bare_match = re.search(r"filename\s*=\s*([^;\s]+)", header_val)
    if bare_match:
        decoded = unquote(bare_match.group(1).strip().strip('"'))
        if decoded:
            return os.path.basename(decoded)

    return None


def _truncate_utf8_bytes(text: str, max_bytes: int) -> str:
    """Обрезает строку так, чтобы её UTF-8 представление не превышало max_bytes байт."""
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    return encoded[:max_bytes].decode("utf-8", errors="ignore")


def container_filename_for(original_name: str, sanitize_fn: Callable[[Optional[str]], str]) -> str:
    """Формирует безопасное имя контейнера *.modalcloud длиной до 200 байт UTF-8."""
    clean = sanitize_fn(original_name)
    suffix = ".modalcloud"
    max_stem_bytes = 200 - len(suffix.encode("utf-8"))
    if clean.lower().endswith(suffix) and len(clean) > len(suffix):
        stem = clean[: -len(suffix)].rstrip(". ")
        stem = _truncate_utf8_bytes(stem, max_stem_bytes).rstrip(". ") or "vault_file"
        return f"{stem}{suffix}"
    clean = _truncate_utf8_bytes(clean, max_stem_bytes).rstrip(". ") or "vault_file"
    return f"{clean}{suffix}"


def _validate_header_dict(envelope: Any) -> dict[str, Any]:
    if not isinstance(envelope, dict):
        raise ValueError("Некорректная структура заголовка контейнера.")
    if envelope.get("format") != CONTAINER_MAGIC:
        raise ValueError(f"Неизвестный формат контейнера (ожидался {CONTAINER_MAGIC}).")
    version = envelope.get("version")
    if version not in SUPPORTED_CONTAINER_VERSIONS:
        raise ValueError(f"Неподдерживаемая версия контейнера: v{version}.")
    if envelope.get("cipher") != CONTAINER_CIPHER:
        raise ValueError(f"Неподдерживаемый алгоритм шифрования: {envelope.get('cipher')}.")
    if envelope.get("kdf") != CONTAINER_KDF:
        raise ValueError(f"Неподдерживаемый KDF: {envelope.get('kdf')}.")

    iterations = envelope.get("iterations")
    if (
        not isinstance(iterations, int)
        or isinstance(iterations, bool)
        or not (MIN_ITERATIONS <= iterations <= MAX_ITERATIONS)
    ):
        raise ValueError(f"Недопустимое число итераций PBKDF2: {iterations}.")

    try:
        salt = base64.b64decode(envelope.get("salt") or "", validate=True)
        iv = base64.b64decode(envelope.get("iv") or "", validate=True)
    except Exception as exc:
        raise ValueError("Заголовок контейнера содержит повреждённые base64-поля.") from exc

    if len(salt) != 16:
        raise ValueError(f"Некорректная длина соли ({len(salt)} байт).")
    if len(iv) != 12:
        raise ValueError(f"Некорректная длина IV ({len(iv)} байт).")

    cleaned = dict(envelope)
    cleaned.pop("ciphertext", None)
    return cleaned


def validate_container_header_dict(envelope: dict[str, Any]) -> dict[str, Any]:
    """Проверяет распарсенный словарь заголовка контейнера MODALCLOUD и возвращает очищенную копию."""
    return _validate_header_dict(envelope)


def parse_container_header_first_line(first_line: bytes) -> Optional[dict[str, Any]]:
    """Пытается распарсить JSON-заголовок v2/v3 из первой строки контейнера."""
    if first_line.endswith(b"\n") and first_line[:-1].rstrip().endswith(b"}"):
        try:
            header = json.loads(first_line[:-1].decode("utf-8"))
            if isinstance(header, dict) and header.get("version") in (2, 3):
                return _validate_header_dict(header)
        except ValueError:
            raise
        except Exception:
            pass
    return None


def read_container_header(file_path: Path) -> dict[str, Any]:
    """Читает и проверяет JSON-заголовок контейнера MODALCLOUD (v1 или v2) без шифротекста."""
    if not file_path.is_file():
        raise FileNotFoundError("Файл контейнера не найден.")

    with open(file_path, "rb") as handle:
        first_line = handle.readline(256 * 1024)
        parsed_v2 = parse_container_header_first_line(first_line)
        if parsed_v2 is not None:
            return parsed_v2

        file_size = file_path.stat().st_size
        if file_size > 64 * 1024 * 1024:
            raise ValueError("Файл не является корректным контейнером ModalCloud.")
        handle.seek(0)
        raw_text = handle.read().decode("utf-8")

    try:
        envelope = json.loads(raw_text)
    except Exception as exc:
        raise ValueError("Файл не является корректным контейнером ModalCloud.") from exc
    return _validate_header_dict(envelope)


def _ensure_dir(path: Path) -> None:
    """Безопасно создаёт каталог в Modal Volume, избегая лишнего mkdir на существующей папке."""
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


def _derive_chunk_iv(base_iv: bytes, chunk_index: int) -> bytes:
    """Вычисляет детерминированный 12-байтовый IV для сегмента v3 без коллизий."""
    tail = (int.from_bytes(base_iv[4:12], "big") ^ chunk_index) & 0xFFFFFFFFFFFFFFFF
    return base_iv[:4] + tail.to_bytes(8, "big")


def _v3_chunk_aad(chunk_index: int, is_last: bool) -> bytes:
    """AAD сегмента v3: защищает от перестановки и обрезания чанков."""
    return struct.pack(">QB", chunk_index, 1 if is_last else 0)


def _encrypt_v3_chunk_to_handle(
    aesgcm: AESGCM,
    base_iv: bytes,
    chunk_index: int,
    block: bytes,
    is_last: bool,
    handle: Any,
) -> int:
    ct = aesgcm.encrypt(_derive_chunk_iv(base_iv, chunk_index), block, _v3_chunk_aad(chunk_index, is_last))
    handle.write(struct.pack(">I", len(ct)))
    handle.write(ct)
    return len(ct) + 4


def _build_container_header_bytes(
    *,
    iterations: int,
    salt_b64: str,
    iv: bytes,
    original_name: str,
    original_type: str,
    original_size: int,
    scope: str,
    epoch: Optional[str],
    version: int = CONTAINER_VERSION,
    chunk_size: Optional[int] = None,
) -> bytes:
    header: dict[str, Any] = {
        "format": CONTAINER_MAGIC,
        "version": version,
        "cipher": CONTAINER_CIPHER,
        "kdf": CONTAINER_KDF,
        "iterations": iterations,
        "salt": salt_b64,
        "iv": base64.b64encode(iv).decode("ascii"),
        "originalName": original_name or "file",
        "originalType": original_type or "application/octet-stream",
        "originalSize": original_size,
        "isFolder": False,
        "folderName": None,
        "fileCount": 1,
        "filesList": None,
        "scope": scope,
        "epoch": epoch,
    }
    if version == 3:
        header["chunkSize"] = int(chunk_size or V3_CHUNK_SIZE)
    return json.dumps(header, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"


def _encrypt_and_write_chunk(encryptor: Any, handle: Any, chunk: bytes) -> None:
    encrypted = encryptor.update(chunk)
    if encrypted:
        handle.write(encrypted)


def _finalize_cipher_to_handle(encryptor: Any, handle: Any) -> None:
    tail = encryptor.finalize()
    if tail:
        handle.write(tail)
    handle.write(encryptor.tag)


def _finalize_part_from_body(body_tmp: Path, part_tmp: Path, header_bytes: bytes) -> int:
    with open(part_tmp, "wb") as part_out, open(body_tmp, "rb") as body_in:
        part_out.write(header_bytes)
        shutil.copyfileobj(body_in, part_out, length=STREAM_CHUNK_SIZE)
    return part_tmp.stat().st_size


def _rewrite_header_if_needed(
    part_tmp: Path,
    old_header_len: int,
    new_header_bytes: bytes,
    fallback_part_tmp: Path,
) -> Path:
    if len(new_header_bytes) == old_header_len:
        with open(part_tmp, "r+b") as fh:
            fh.seek(0)
            fh.write(new_header_bytes)
        return part_tmp

    with open(fallback_part_tmp, "wb") as out_fh, open(part_tmp, "rb") as in_fh:
        in_fh.seek(old_header_len)
        out_fh.write(new_header_bytes)
        shutil.copyfileobj(in_fh, out_fh, length=STREAM_CHUNK_SIZE)
    return fallback_part_tmp


async def _write_encrypted_stream(
    byte_iter: AsyncIterator[bytes],
    encryptor: Any,
    out_handle: Any,
    max_size: int,
    quota_check_fn: Callable[[int], None],
    progress_cb: Optional[Callable[[int], None]],
) -> int:
    """Буферизует входящие байты до STREAM_CHUNK_SIZE и конвейерно шифрует/пишет в файл."""
    total_plain = 0
    last_quota_checked = 0
    buf = bytearray()
    write_queue: asyncio.Queue[Optional[tuple[bytes, int]]] = asyncio.Queue(maxsize=2)

    async def _writer_loop() -> None:
        nonlocal last_quota_checked
        while True:
            item = await write_queue.get()
            if item is None:
                break
            block, cur_plain = item
            if cur_plain - last_quota_checked >= 256 * 1024 * 1024:
                await asyncio.to_thread(quota_check_fn, cur_plain + 4096)
                last_quota_checked = cur_plain
            await asyncio.to_thread(_encrypt_and_write_chunk, encryptor, out_handle, block)
        await asyncio.to_thread(_finalize_cipher_to_handle, encryptor, out_handle)

    async def _enqueue(block: bytes, cur_plain: int) -> None:
        if writer_task.done():
            writer_task.result()
        while True:
            try:
                write_queue.put_nowait((block, cur_plain))
                return
            except asyncio.QueueFull:
                if writer_task.done():
                    writer_task.result()
                await asyncio.sleep(0.005)

    writer_task = asyncio.create_task(_writer_loop())
    try:
        async for chunk in byte_iter:
            if not chunk:
                continue
            total_plain += len(chunk)
            if total_plain > max_size:
                raise ValueError("Размер файла превышает максимально допустимый предел.")
            buf.extend(chunk)
            while len(buf) >= STREAM_CHUNK_SIZE:
                block = bytes(buf[:STREAM_CHUNK_SIZE])
                del buf[:STREAM_CHUNK_SIZE]
                await _enqueue(block, total_plain)
            if progress_cb:
                progress_cb(total_plain)

        if buf:
            await _enqueue(bytes(buf), total_plain)

        if writer_task.done():
            writer_task.result()
        await write_queue.put(None)
        await writer_task
    finally:
        if not writer_task.done():
            writer_task.cancel()
            await asyncio.gather(writer_task, return_exceptions=True)

    return total_plain


async def _write_encrypted_stream_v3(
    byte_iter: AsyncIterator[bytes],
    key: bytes,
    base_iv: bytes,
    out_handle: Any,
    max_size: int,
    quota_check_fn: Callable[[int], None],
    progress_cb: Optional[Callable[[int], None]],
    chunk_size: int = V3_CHUNK_SIZE,
) -> int:
    """Шифрует поток сегментами по chunk_size в формат MODALCLOUD v3 (без лимита 64 GiB)."""
    aesgcm = AESGCM(key)
    total_plain = 0
    last_quota_checked = 0
    buf = bytearray()
    chunk_index = 0
    pending_block: Optional[bytes] = None
    write_queue: asyncio.Queue[Optional[tuple[int, bytes, bool, int]]] = asyncio.Queue(maxsize=2)

    async def _writer_loop() -> None:
        nonlocal last_quota_checked
        while True:
            item = await write_queue.get()
            if item is None:
                break
            idx, block, is_last, cur_plain = item
            if cur_plain - last_quota_checked >= 256 * 1024 * 1024:
                await asyncio.to_thread(quota_check_fn, cur_plain + 4096)
                last_quota_checked = cur_plain
            await asyncio.to_thread(
                _encrypt_v3_chunk_to_handle, aesgcm, base_iv, idx, block, is_last, out_handle
            )

    async def _enqueue(idx: int, block: bytes, is_last: bool, cur_plain: int) -> None:
        if writer_task.done():
            writer_task.result()
        while True:
            try:
                write_queue.put_nowait((idx, block, is_last, cur_plain))
                return
            except asyncio.QueueFull:
                if writer_task.done():
                    writer_task.result()
                await asyncio.sleep(0.005)

    writer_task = asyncio.create_task(_writer_loop())
    try:
        async for chunk in byte_iter:
            if not chunk:
                continue
            total_plain += len(chunk)
            if total_plain > max_size:
                raise ValueError("Размер файла превышает максимально допустимый предел.")
            buf.extend(chunk)
            while len(buf) >= chunk_size:
                block = bytes(buf[:chunk_size])
                del buf[:chunk_size]
                if pending_block is not None:
                    await _enqueue(chunk_index, pending_block, False, total_plain)
                    chunk_index += 1
                pending_block = block
            if progress_cb:
                progress_cb(total_plain)

        tail_block = bytes(buf) if buf else b""
        if pending_block is not None and tail_block:
            await _enqueue(chunk_index, pending_block, False, total_plain)
            chunk_index += 1
            await _enqueue(chunk_index, tail_block, True, total_plain)
        elif pending_block is not None:
            await _enqueue(chunk_index, pending_block, True, total_plain)
        else:
            await _enqueue(chunk_index, tail_block, True, total_plain)

        if writer_task.done():
            writer_task.result()
        await write_queue.put(None)
        await writer_task
    finally:
        if not writer_task.done():
            writer_task.cancel()
            await asyncio.gather(writer_task, return_exceptions=True)

    return total_plain


async def stream_encrypt_to_container(
    byte_iter: AsyncIterator[bytes],
    dest_path: Path,
    key: bytes,
    salt_b64: str,
    iterations: int,
    original_name: str,
    original_type: str,
    epoch: Optional[str],
    max_size: int,
    quota_check_fn: Callable[[int], None],
    progress_cb: Optional[Callable[[int], None]] = None,
    scope: str = "master",
    expected_size: Optional[int] = None,
) -> tuple[int, int]:
    """Потоково шифрует байты из async-итератора в контейнер MODALCLOUD v2 или v3.

    Файлы больше CHUNKED_THRESHOLD_BYTES (32 GiB) и потоки неизвестного размера
    автоматически пишутся в сегментированный формат v3, обходя лимит AES-GCM (64 GiB).
    """
    if len(key) != 32:
        raise ValueError("Ключ шифрования должен иметь длину 32 байта (AES-256).")

    try:
        salt_bytes = base64.b64decode(salt_b64, validate=True)
    except Exception as exc:
        raise ValueError("Некорректный формат salt (base64).") from exc
    if len(salt_bytes) != 16:
        raise ValueError("Соль PBKDF2 должна иметь длину 16 байт.")
    if not isinstance(iterations, int) or not (MIN_ITERATIONS <= iterations <= MAX_ITERATIONS):
        raise ValueError(f"Недопустимое число итераций PBKDF2: {iterations}.")

    token = secrets.token_hex(6)
    part_tmp = dest_path.parent / f".{dest_path.name}.{token}.part.tmp"
    part_tmp2 = dest_path.parent / f".{dest_path.name}.{token}.part2.tmp"
    body_tmp: Optional[Path] = None

    iv = secrets.token_bytes(12)
    direct_mode = expected_size is not None and expected_size >= 0
    use_v3 = (expected_size is None) or (expected_size > CHUNKED_THRESHOLD_BYTES)
    target_version = 3 if use_v3 else CONTAINER_VERSION
    encryptor = None if use_v3 else Cipher(algorithms.AES(key), modes.GCM(iv)).encryptor()

    try:
        if direct_mode:
            await asyncio.to_thread(_ensure_dir, dest_path.parent)
            initial_header = _build_container_header_bytes(
                iterations=iterations,
                salt_b64=salt_b64,
                iv=iv,
                original_name=original_name,
                original_type=original_type,
                original_size=int(expected_size),  # type: ignore[arg-type]
                scope=scope,
                epoch=epoch,
                version=target_version,
            )
            out_handle = await asyncio.to_thread(open, part_tmp, "wb", STREAM_CHUNK_SIZE)
            try:
                await asyncio.to_thread(out_handle.write, initial_header)
                if use_v3:
                    total_plain = await _write_encrypted_stream_v3(
                        byte_iter, key, iv, out_handle, max_size, quota_check_fn, progress_cb
                    )
                else:
                    total_plain = await _write_encrypted_stream(
                        byte_iter, encryptor, out_handle, max_size, quota_check_fn, progress_cb
                    )
            finally:
                await asyncio.to_thread(out_handle.close)

            await asyncio.to_thread(quota_check_fn, total_plain + 4096)

            active_part = part_tmp
            if total_plain != expected_size:
                actual_header = _build_container_header_bytes(
                    iterations=iterations,
                    salt_b64=salt_b64,
                    iv=iv,
                    original_name=original_name,
                    original_type=original_type,
                    original_size=total_plain,
                    scope=scope,
                    epoch=epoch,
                    version=target_version,
                )
                active_part = await asyncio.to_thread(
                    _rewrite_header_if_needed,
                    part_tmp,
                    len(initial_header),
                    actual_header,
                    part_tmp2,
                )

            container_size = (await asyncio.to_thread(active_part.stat)).st_size
            await asyncio.to_thread(os.replace, active_part, dest_path)
            return total_plain, container_size

        local_tmp_dir = Path(tempfile.gettempdir()) / "modalcloud_gdrive_tmp"
        await asyncio.to_thread(_ensure_dir, local_tmp_dir)
        body_tmp = local_tmp_dir / f".{dest_path.name}.{token}.body.tmp"

        body_out = await asyncio.to_thread(open, body_tmp, "wb", STREAM_CHUNK_SIZE)
        try:
            if use_v3:
                total_plain = await _write_encrypted_stream_v3(
                    byte_iter, key, iv, body_out, max_size, quota_check_fn, progress_cb
                )
            else:
                total_plain = await _write_encrypted_stream(
                    byte_iter, encryptor, body_out, max_size, quota_check_fn, progress_cb
                )
        finally:
            await asyncio.to_thread(body_out.close)

        await asyncio.to_thread(quota_check_fn, total_plain + 4096)
        header_bytes = _build_container_header_bytes(
            iterations=iterations,
            salt_b64=salt_b64,
            iv=iv,
            original_name=original_name,
            original_type=original_type,
            original_size=total_plain,
            scope=scope,
            epoch=epoch,
            version=target_version,
        )

        await asyncio.to_thread(_ensure_dir, dest_path.parent)
        container_size = await asyncio.to_thread(_finalize_part_from_body, body_tmp, part_tmp, header_bytes)
        await asyncio.to_thread(os.replace, part_tmp, dest_path)
        return total_plain, container_size
    finally:
        if body_tmp is not None:
            body_tmp.unlink(missing_ok=True)
        part_tmp.unlink(missing_ok=True)
        part_tmp2.unlink(missing_ok=True)


def stream_decrypt_container_to_temp(
    src_path: Path,
    key: bytes,
    temp_dir: Path,
    progress_cb: Optional[Callable[[int, int], None]] = None,
) -> tuple[Path, dict[str, Any]]:
    """Расшифровывает контейнер MODALCLOUD v1/v2/v3 во временный файл с проверкой GCM-тега."""
    if len(key) != 32:
        raise ValueError("Ключ расшифровки должен иметь длину 32 байта (AES-256).")

    header = read_container_header(src_path)
    iv = base64.b64decode(header["iv"], validate=True)
    version = header["version"]

    _ensure_dir(temp_dir)
    temp_path = temp_dir / f".gdrive_export_{secrets.token_hex(8)}.tmp"

    try:
        if version == 3:
            file_size = src_path.stat().st_size
            aesgcm = AESGCM(key)
            with open(src_path, "rb", buffering=STREAM_CHUNK_SIZE) as src_in:
                header_line = src_in.readline()
                ct_offset = len(header_line)
                ct_total = file_size - ct_offset
                if ct_total < 20:
                    raise ValueError("Контейнер v3 не содержит корректный шифротекст.")

                remaining = ct_total
                chunk_idx = 0
                saw_last = False
                max_seg = int(header.get("chunkSize") or V3_CHUNK_SIZE) + 16 + 1024 * 1024
                with open(temp_path, "wb", buffering=STREAM_CHUNK_SIZE) as out:
                    while remaining > 0:
                        if remaining < 4:
                            raise ValueError("Повреждённый заголовок сегмента в контейнере v3.")
                        len_buf = src_in.read(4)
                        if len(len_buf) != 4:
                            raise ValueError("Неожиданный конец контейнера v3.")
                        remaining -= 4
                        (ct_len,) = struct.unpack(">I", len_buf)
                        if ct_len < 16 or ct_len > remaining or ct_len > max_seg:
                            raise ValueError("Повреждённый размер сегмента в контейнере v3.")
                        ct_bytes = src_in.read(ct_len)
                        if len(ct_bytes) != ct_len:
                            raise ValueError("Неожиданный конец сегмента в контейнере v3.")
                        remaining -= ct_len
                        is_last = remaining == 0
                        try:
                            plain = aesgcm.decrypt(
                                _derive_chunk_iv(iv, chunk_idx),
                                ct_bytes,
                                _v3_chunk_aad(chunk_idx, is_last),
                            )
                        except InvalidTag as exc:
                            raise ValueError("Неверный пароль или повреждённый контейнер.") from exc
                        if plain:
                            out.write(plain)
                        if is_last:
                            saw_last = True
                        chunk_idx += 1
                        if progress_cb:
                            progress_cb(ct_total - remaining, ct_total)
                if not saw_last:
                    raise ValueError("Контейнер v3 оборван до завершающего сегмента.")
        elif version == 2:
            file_size = src_path.stat().st_size
            with open(src_path, "rb", buffering=STREAM_CHUNK_SIZE) as src_in:
                header_line = src_in.readline()
                ct_offset = len(header_line)
                ct_total = file_size - ct_offset
                if ct_total < 16:
                    raise ValueError("Контейнер v2 не содержит корректный шифротекст.")

                payload_len = ct_total - 16
                src_in.seek(ct_offset + payload_len)
                tag = src_in.read(16)
                if len(tag) != 16:
                    raise ValueError("Повреждён тег аутентификации контейнера.")

                decryptor = Cipher(algorithms.AES(key), modes.GCM(iv, tag)).decryptor()
                src_in.seek(ct_offset)
                remaining = payload_len
                written = 0

                with open(temp_path, "wb", buffering=STREAM_CHUNK_SIZE) as out:
                    while remaining > 0:
                        chunk = src_in.read(min(STREAM_CHUNK_SIZE, remaining))
                        if not chunk:
                            break
                        remaining -= len(chunk)
                        plain = decryptor.update(chunk)
                        if plain:
                            out.write(plain)
                            written += len(plain)
                        if progress_cb:
                            progress_cb(payload_len - remaining, payload_len)

                    try:
                        tail = decryptor.finalize()
                    except InvalidTag as exc:
                        raise ValueError("Неверный пароль или повреждённый контейнер.") from exc
                    if tail:
                        out.write(tail)
        else:
            envelope = json.loads(src_path.read_text(encoding="utf-8"))
            try:
                ct_bytes = base64.b64decode(envelope.get("ciphertext") or "", validate=True)
            except Exception as exc:
                raise ValueError("Контейнер v1 содержит повреждённые base64-данные.") from exc
            try:
                plaintext = AESGCM(key).decrypt(iv, ct_bytes, None)
            except InvalidTag as exc:
                raise ValueError("Неверный пароль или повреждённый контейнер.") from exc
            temp_path.write_bytes(plaintext)
            if progress_cb:
                progress_cb(len(plaintext), len(plaintext))

        return temp_path, header
    except BaseException:
        temp_path.unlink(missing_ok=True)
        raise


def resolve_container_key(
    header: dict[str, Any],
    *,
    key: Optional[bytes] = None,
    password: Optional[str] = None,
    file_password: Optional[str] = None,
    key_cache: Optional[dict[tuple[str, str, int], bytes]] = None,
    key_cache_lock: Optional[threading.Lock] = None,
) -> bytes:
    """Возвращает 32-байтный AES-ключ для контейнера (готовый или выведенный из пароля с кэшем)."""
    if key is not None:
        if len(key) != 32:
            raise ValueError("Ключ расшифровки должен иметь длину 32 байта (AES-256).")
        return key

    scope = str(header.get("scope") or "master").strip().lower()
    if scope == "file":
        effective_pw = file_password or password
        if not effective_pw:
            raise ValueError("Контейнер защищён отдельным паролем файла.")
    else:
        effective_pw = password or file_password
        if not effective_pw:
            raise ValueError("Требуется мастер-пароль для расшифровки контейнера.")

    salt_b64 = str(header["salt"])
    iterations = int(header.get("iterations") or 600_000)
    cache_key = (effective_pw, salt_b64, iterations)

    if key_cache is not None:
        if key_cache_lock is not None:
            with key_cache_lock:
                cached = key_cache.get(cache_key)
        else:
            cached = key_cache.get(cache_key)
        if cached is not None:
            return cached

    salt = base64.b64decode(salt_b64, validate=True)
    derived = hashlib.pbkdf2_hmac(
        "sha256",
        effective_pw.encode("utf-8"),
        salt,
        iterations,
        dklen=32,
    )
    if key_cache is not None:
        if key_cache_lock is not None:
            with key_cache_lock:
                key_cache[cache_key] = derived
        else:
            key_cache[cache_key] = derived
    return derived


def parse_container_header_bytes(raw_bytes: bytes) -> tuple[dict[str, Any], int]:
    """Разбирает заголовок контейнера из буфера в памяти; возвращает (header, ct_offset)."""
    nl_idx = raw_bytes.find(b"\n")
    if 0 <= nl_idx < 256 * 1024:
        parsed_v2 = parse_container_header_first_line(raw_bytes[: nl_idx + 1])
        if parsed_v2 is not None:
            return parsed_v2, nl_idx + 1
    try:
        envelope = json.loads(raw_bytes.decode("utf-8"))
    except Exception as exc:
        raise ValueError("Файл не является корректным контейнером ModalCloud.") from exc
    return _validate_header_dict(envelope), 0


def decrypt_container_bytes(
    raw_bytes: bytes,
    *,
    key: Optional[bytes] = None,
    password: Optional[str] = None,
    file_password: Optional[str] = None,
    key_cache: Optional[dict[tuple[str, str, int], bytes]] = None,
    key_cache_lock: Optional[threading.Lock] = None,
) -> tuple[bytes, dict[str, Any]]:
    """Расшифровывает контейнер MODALCLOUD v1/v2/v3 полностью в памяти без временных файлов."""
    header, ct_offset = parse_container_header_bytes(raw_bytes)
    eff_key = resolve_container_key(
        header,
        key=key,
        password=password,
        file_password=file_password,
        key_cache=key_cache,
        key_cache_lock=key_cache_lock,
    )
    iv = base64.b64decode(header["iv"], validate=True)
    version = header["version"]
    aesgcm = AESGCM(eff_key)

    if version == 3:
        mv = memoryview(raw_bytes)
        ct_total = len(raw_bytes) - ct_offset
        if ct_total < 20:
            raise ValueError("Контейнер v3 не содержит корректный шифротекст.")
        pos = ct_offset
        remaining = ct_total
        chunk_idx = 0
        saw_last = False
        max_seg = int(header.get("chunkSize") or V3_CHUNK_SIZE) + 16 + 1024 * 1024
        out = bytearray()
        while remaining > 0:
            if remaining < 4:
                raise ValueError("Повреждённый заголовок сегмента в контейнере v3.")
            (ct_len,) = struct.unpack(">I", mv[pos : pos + 4])
            pos += 4
            remaining -= 4
            if ct_len < 16 or ct_len > remaining or ct_len > max_seg:
                raise ValueError("Повреждённый размер сегмента в контейнере v3.")
            ct_bytes = bytes(mv[pos : pos + ct_len])
            pos += ct_len
            remaining -= ct_len
            is_last = remaining == 0
            try:
                plain = aesgcm.decrypt(_derive_chunk_iv(iv, chunk_idx), ct_bytes, _v3_chunk_aad(chunk_idx, is_last))
            except InvalidTag as exc:
                raise ValueError("Неверный пароль или повреждённый контейнер.") from exc
            if plain:
                out.extend(plain)
            if is_last:
                saw_last = True
            chunk_idx += 1
        if not saw_last:
            raise ValueError("Контейнер v3 оборван до завершающего сегмента.")
        return bytes(out), header

    if version == 2:
        if len(raw_bytes) - ct_offset < 16:
            raise ValueError("Контейнер v2 не содержит корректный шифротекст.")
        try:
            plaintext = aesgcm.decrypt(iv, memoryview(raw_bytes)[ct_offset:], None)
        except InvalidTag as exc:
            raise ValueError("Неверный пароль или повреждённый контейнер.") from exc
        return plaintext, header

    envelope = json.loads(raw_bytes.decode("utf-8"))
    try:
        ct_bytes = base64.b64decode(envelope.get("ciphertext") or "", validate=True)
    except Exception as exc:
        raise ValueError("Контейнер v1 содержит повреждённые base64-данные.") from exc
    try:
        plaintext = aesgcm.decrypt(iv, ct_bytes, None)
    except InvalidTag as exc:
        raise ValueError("Неверный пароль или повреждённый контейнер.") from exc
    return plaintext, header


def _extract_attr(tag_html: str, attr_name: str) -> Optional[str]:
    pattern = re.compile(_ATTR_RE_TEMPLATE % re.escape(attr_name), re.IGNORECASE)
    match = pattern.search(tag_html)
    return html.unescape(match.group(1)) if match else None


def _parse_gdrive_confirm_form(html_text: str, fallback_url: str) -> Optional[str]:
    """Разбирает HTML-форму подтверждения скачивания Google Drive (anti-virus warning)."""
    form_match = _FORM_ACTION_RE.search(html_text)
    if not form_match:
        return None
    action_url = html.unescape(form_match.group(1))
    if action_url.startswith("/"):
        parsed_fb = urlparse(fallback_url)
        action_url = f"{parsed_fb.scheme}://{parsed_fb.netloc}{action_url}"

    params: dict[str, str] = {}
    for inp_match in _HIDDEN_INPUT_RE.finditer(html_text):
        tag = inp_match.group(0)
        name = _extract_attr(tag, "name")
        value = _extract_attr(tag, "value")
        if name and value is not None:
            params[name] = value

    if not params and "confirm=" not in action_url:
        return None
    if params:
        sep = "&" if "?" in action_url else "?"
        return f"{action_url}{sep}{urlencode(params)}"
    return action_url


class GDriveTokenManager:
    """Хранит OAuth access_token и при 401 автоматически обновляет его через refresh_token."""

    def __init__(
        self,
        access_token: str,
        refresh_token: Optional[str] = None,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
    ) -> None:
        self.access_token = (access_token or "").strip()
        self.refresh_token = (refresh_token or "").strip()
        self.client_id = (client_id or "").strip()
        self.client_secret = (client_secret or "").strip()
        self._lock = asyncio.Lock()

    @property
    def can_refresh(self) -> bool:
        return bool(self.refresh_token and self.client_id)

    def clear(self) -> None:
        self.access_token = ""
        self.refresh_token = ""
        self.client_id = ""
        self.client_secret = ""

    async def refresh(self, client: httpx.AsyncClient, failed_token: str) -> Optional[str]:
        if not self.can_refresh:
            return None
        async with self._lock:
            if self.access_token and self.access_token != failed_token:
                return self.access_token
            form = {
                "client_id": self.client_id,
                "refresh_token": self.refresh_token,
                "grant_type": "refresh_token",
            }
            if self.client_secret:
                form["client_secret"] = self.client_secret
            resp: Optional[httpx.Response] = None
            for attempt in range(3):
                try:
                    resp = await client.post(GOOGLE_TOKEN_URL, data=form)
                except (httpx.TransportError, httpx.StreamError, asyncio.TimeoutError):
                    if attempt < 2:
                        await asyncio.sleep(0.5 * (2**attempt))
                        continue
                    return None
                if resp.status_code in _TRANSIENT_HTTP_STATUSES and attempt < 2:
                    await asyncio.sleep(0.5 * (2**attempt))
                    continue
                break
            if resp is None or resp.status_code != 200:
                return None
            payload = resp.json()
            new_token = str(payload.get("access_token") or "").strip()
            if not new_token:
                return None
            self.access_token = new_token
            return new_token


class _DriveRateLimiter:
    """Координирует паузу (cooldown) и адаптивный pacing (AIMD) между воркерами при 403/429/5xx."""

    def __init__(self, *, min_write_interval: float = 0.15) -> None:
        self._cooldown_until: float = 0.0
        self._next_slot: float = 0.0
        self._min_write_interval: float = max(0.0, float(min_write_interval))
        self._adaptive_interval: float = 0.0
        self._consecutive_limits: int = 0
        self._lock_loop: Optional[asyncio.AbstractEventLoop] = None
        self._lock: Optional[asyncio.Lock] = None

    def _get_lock(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        if self._lock is None or self._lock_loop is not loop:
            self._lock = asyncio.Lock()
            self._lock_loop = loop
        return self._lock

    async def wait_if_needed(self, *, is_write: bool = False) -> None:
        lock = self._get_lock()
        async with lock:
            now = time.monotonic()
            gap = max(self._adaptive_interval, self._min_write_interval if is_write else 0.0)
            in_cooldown = self._cooldown_until > now
            if gap <= 0.0 and not in_cooldown:
                return
            scheduled = max(now, self._cooldown_until, self._next_slot)
            stagger = gap if gap > 0.0 else 0.05
            self._next_slot = scheduled + stagger
        wait = scheduled - time.monotonic()
        if wait > 0:
            await asyncio.sleep(wait)

    async def sleep_and_cooldown(self, delay: float) -> None:
        if delay <= 0:
            return
        lock = self._get_lock()
        async with lock:
            now = time.monotonic()
            self._consecutive_limits += 1
            if self._adaptive_interval <= 0.0:
                self._adaptive_interval = 0.12
            else:
                self._adaptive_interval = min(1.5, self._adaptive_interval * 1.4)
            target = now + delay
            if target > self._cooldown_until:
                self._cooldown_until = target
            if self._next_slot < self._cooldown_until:
                self._next_slot = self._cooldown_until
        await asyncio.sleep(delay)
        async with lock:
            if self._cooldown_until <= target:
                self._cooldown_until = 0.0
                self._next_slot = min(self._next_slot, time.monotonic())

    def on_success(self) -> None:
        self._cooldown_until = 0.0
        if self._consecutive_limits > 0 or self._adaptive_interval > 0.0:
            self._consecutive_limits = 0
            self._adaptive_interval = max(0.0, self._adaptive_interval * 0.96 - 0.005)


class _DriveQuotaError(ValueError):
    """Ошибка исчерпания квоты/rate-limit Google Drive после исчерпания ретраев."""


def _resolve_token_manager(
    access_token: str,
    token_manager: Optional[GDriveTokenManager],
) -> GDriveTokenManager:
    if token_manager is not None:
        return token_manager
    return GDriveTokenManager(access_token=access_token)


_TRANSIENT_403_REASONS = frozenset({
    "userratelimitexceeded",
    "ratelimitexceeded",
    "sharingratelimitexceeded",
    "quotaexceeded",
    "dailylimitexceeded",
    "downloadquotaexceeded",
    "servicenotavailable",
    "limitexceeded",
    "backenderror",
    "internalerror",
})

_PERMANENT_403_REASONS = frozenset({
    "cannotdownloadfile",
    "insufficientfilepermissions",
    "appnotauthorizedtofile",
    "domainpolicy",
    "filenotdownloadable",
    "filenevermodifiable",
    "storagequotaexceeded",
})

_QUOTA_403_REASONS = frozenset({
    "downloadquotaexceeded",
    "dailylimitexceeded",
    "quotaexceeded",
    "userratelimitexceeded",
    "ratelimitexceeded",
    "sharingratelimitexceeded",
})


def _extract_drive_error_info(body_text: str) -> tuple[str, str]:
    """Извлекает (reason, message) из JSON-ответа ошибки Google Drive API."""
    if not body_text:
        return "", ""
    try:
        payload = json.loads(body_text)
    except Exception:
        return "", ""
    if not isinstance(payload, dict):
        return "", ""
    err = payload.get("error")
    if not isinstance(err, dict):
        return "", ""
    top_msg = str(err.get("message") or "").strip()
    errors = err.get("errors")
    reason = ""
    detail_msg = ""
    if isinstance(errors, list) and errors and isinstance(errors[0], dict):
        reason = str(errors[0].get("reason") or "").strip()
        detail_msg = str(errors[0].get("message") or "").strip()
    return reason, (detail_msg or top_msg)


def _format_drive_error_detail(body_text: str) -> str:
    """Формирует компактное описание ошибки Google Drive для логов."""
    reason, api_msg = _extract_drive_error_info(body_text)
    if reason and api_msg:
        return f"{reason}: {api_msg}"[:160]
    if reason:
        return reason[:160]
    if api_msg:
        return api_msg[:160]
    snippet = " ".join((body_text or "").split())
    return snippet[:160]


def _is_transient_drive_403(status: int, body_text: str) -> bool:
    """Возвращает True, если HTTP 403 вызван временным лимитом/сбоем Google Drive."""
    if status != 403:
        return False
    reason, _ = _extract_drive_error_info(body_text)
    reason_lower = reason.lower()
    if reason_lower in _PERMANENT_403_REASONS:
        return False
    if reason_lower in _TRANSIENT_403_REASONS:
        return True
    lower = body_text.lower()
    if "storagequotaexceeded" in lower:
        return False
    return any(
        marker in lower
        for marker in (
            "userratelimitexceeded",
            "ratelimitexceeded",
            "quotaexceeded",
            "downloadquotaexceeded",
            "dailylimitexceeded",
            "rate limit",
            "too many requests",
            "automated queries",
        )
    )


def _is_unknown_retryable_403(status: int, body_text: str) -> bool:
    """Возвращает True для нетипичного/не-JSON 403, который может быть временным сбоем CDN/edge."""
    if status != 403:
        return False
    if _is_abusive_file_403(status, body_text) or _is_transient_drive_403(status, body_text):
        return False
    reason, api_msg = _extract_drive_error_info(body_text)
    reason_lower = reason.lower()
    if reason_lower in _PERMANENT_403_REASONS:
        return False
    msg_lower = api_msg.lower()
    return (
        not reason
        or "temporar" in msg_lower
        or "try again" in msg_lower
        or reason_lower == "forbidden"
    )


def _is_abusive_file_403(status: int, body_text: str) -> bool:
    """Возвращает True, если Google Drive требует acknowledgeAbuse=true для скачивания."""
    if status != 403:
        return False
    reason, _ = _extract_drive_error_info(body_text)
    return reason.lower() == "cannotdownloadabusivefile" or "cannotdownloadabusivefile" in body_text.lower()


async def _drive_request_with_refresh(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    tm: GDriveTokenManager,
    *,
    rate_limiter: Optional[_DriveRateLimiter] = None,
    retry_unknown_403: bool = True,
    **kwargs: Any,
) -> httpx.Response:
    """Выполняет запрос к Google Drive API с ретраем сетевых сбоев, 429/5xx, временных 403 и 401."""
    base_headers = dict(kwargs.pop("headers", None) or {})
    last_refreshed_token: Optional[str] = None
    unknown_403_count = 0
    last_exc: Optional[Exception] = None
    resp: Optional[httpx.Response] = None
    is_write = method.upper() in ("POST", "PUT", "PATCH", "DELETE")
    for attempt in range(_MAX_DRIVE_RETRIES):
        if rate_limiter is not None:
            await rate_limiter.wait_if_needed(is_write=is_write)
        used_token = tm.access_token
        headers = {**base_headers, "Authorization": f"Bearer {used_token}"}
        try:
            resp = await client.request(method, url, headers=headers, **kwargs)
        except (httpx.TransportError, httpx.StreamError, asyncio.TimeoutError) as exc:
            last_exc = exc
            if attempt + 1 < _MAX_DRIVE_RETRIES:
                delay = 0.8 * (2**attempt)
                logger.warning(
                    "Google Drive API transport error [%s %s] (attempt %s/%s, retry in %.2fs): %s",
                    method,
                    url,
                    attempt + 1,
                    _MAX_DRIVE_RETRIES,
                    delay,
                    exc,
                )
                if rate_limiter is not None:
                    await rate_limiter.sleep_and_cooldown(delay)
                else:
                    await asyncio.sleep(delay)
                continue
            raise
        if resp.status_code == 401 and used_token != last_refreshed_token and tm.can_refresh:
            last_refreshed_token = used_token
            new_tok = await tm.refresh(client, used_token)
            if new_tok:
                continue
        is_transient = (
            resp.status_code in _TRANSIENT_HTTP_STATUSES
            or _is_transient_drive_403(resp.status_code, resp.text)
        )
        is_unknown_403 = (
            retry_unknown_403
            and not is_transient
            and _is_unknown_retryable_403(resp.status_code, resp.text)
            and unknown_403_count < _UNKNOWN_403_MAX_RETRIES
        )
        if (is_transient or is_unknown_403) and attempt + 1 < _MAX_DRIVE_RETRIES:
            if is_unknown_403:
                unknown_403_count += 1
            delay = _retry_delay_for_response(
                resp,
                attempt,
                base_delay=0.8,
                context=f"{method} {url}",
                detail=_format_drive_error_detail(resp.text),
            )
            if rate_limiter is not None:
                await rate_limiter.sleep_and_cooldown(delay)
            else:
                await asyncio.sleep(delay)
            continue
        if rate_limiter is not None and resp.status_code < 400:
            rate_limiter.on_success()
        return resp
    if last_exc is not None:
        raise last_exc
    assert resp is not None
    return resp


def _raise_drive_http_error(
    status: int,
    body_text: str = "",
    file_name: Optional[str] = None,
) -> None:
    file_ctx = f" «{file_name}»" if file_name else ""
    if status == 401:
        raise ValueError("Токен доступа Google Drive истёк или недействителен. Войдите заново.")
    if status == 403:
        reason, api_msg = _extract_drive_error_info(body_text)
        reason_lower = reason.lower()
        lower = body_text.lower()
        if reason_lower == "storagequotaexceeded" or "storagequotaexceeded" in lower:
            raise ValueError(
                f"Недостаточно места в Google Drive (превышена квота хранилища) для{file_ctx}."
            )
        if reason_lower == "downloadquotaexceeded" or "downloadquotaexceeded" in lower:
            raise _DriveQuotaError(
                f"Google Drive временно ограничил скачивание файла{file_ctx} (превышена квота). Попробуйте позже."
            )
        if reason_lower in ("userratelimitexceeded", "ratelimitexceeded", "sharingratelimitexceeded") or "rate" in lower:
            raise _DriveQuotaError(
                f"Google Drive временно ограничил частоту запросов для{file_ctx} (превышен лимит API). Попробуйте позже."
            )
        if reason_lower in _QUOTA_403_REASONS or "quota" in lower:
            raise _DriveQuotaError(
                f"Google Drive временно ограничил операцию для{file_ctx} (превышена квота). Попробуйте позже."
            )
        if reason_lower == "cannotdownloadabusivefile":
            raise ValueError(
                f"Google Drive заблокировал скачивание файла{file_ctx} (помечен как подозрительный/вредоносный)."
            )
        if reason_lower == "cannotdownloadfile":
            raise ValueError(
                f"Владелец запретил скачивание файла{file_ctx} в настройках доступа Google Drive."
            )
        detail = f" [{reason}]" if reason else (f" ({api_msg[:120]})" if api_msg else "")
        raise ValueError(f"Нет доступа к файлу Google Drive{file_ctx} (проверьте права доступа){detail}.")
    if status == 404:
        raise ValueError(f"Файл{file_ctx} не найден в Google Drive или ссылка недоступна.")
    raise ValueError(f"Ошибка Google Drive{file_ctx} (HTTP {status}).")


async def _list_gdrive_folder_children(
    client: httpx.AsyncClient,
    folder_id: str,
    access_token: str,
    token_manager: Optional[GDriveTokenManager] = None,
    *,
    folder_name: Optional[str] = None,
    rate_limiter: Optional[_DriveRateLimiter] = None,
) -> list[dict[str, Any]]:
    """Возвращает все дочерние файлы и подпапки внутри папки Google Drive."""
    tm = _resolve_token_manager(access_token, token_manager)
    items: list[dict[str, Any]] = []
    page_token: Optional[str] = None
    while True:
        params: dict[str, str] = {
            "q": f"'{folder_id}' in parents and trashed = false",
            "fields": "nextPageToken,files(id,name,mimeType,size,shortcutDetails)",
            "pageSize": "1000",
            "includeItemsFromAllDrives": "true",
            "supportsAllDrives": "true",
        }
        if page_token:
            params["pageToken"] = page_token
        resp = await _drive_request_with_refresh(
            client,
            "GET",
            f"{GDRIVE_API_BASE}/files",
            tm,
            rate_limiter=rate_limiter,
            params=params,
        )
        if resp.status_code != 200:
            _raise_drive_http_error(resp.status_code, resp.text, file_name=folder_name)
        data = resp.json()
        items.extend(data.get("files") or [])
        page_token = data.get("nextPageToken")
        if not page_token:
            break
    return items


class _RangeNotSupportedError(Exception):
    """Сервер не поддержал HTTP Range-запросы (требуется fallback на обычный stream)."""


def _retry_delay_for_response(
    resp: httpx.Response,
    attempt: int,
    *,
    base_delay: float = 0.5,
    context: Optional[str] = None,
    detail: Optional[str] = None,
) -> float:
    """Вычисляет задержку ретрая (экспоненциальный backoff с jitter + Retry-After) и логирует 403/429/5xx."""
    eff_base = max(base_delay, _RATE_LIMIT_BASE_DELAY) if resp.status_code in (403, 429) else base_delay
    raw_delay = min(eff_base * (2**attempt), _MAX_RETRY_BACKOFF_SECONDS)
    delay = raw_delay * random.uniform(0.75, 1.25)
    retry_after = (resp.headers.get("retry-after") or "").strip()
    if resp.status_code in (403, 429, 503) and retry_after.isdigit():
        delay = max(delay, min(float(retry_after), 60.0))
    label = f" [{context}]" if context else ""
    detail_part = f" — {detail}" if detail else ""
    logger.warning(
        "Google Drive transient HTTP %s%s (attempt %s/%s, retry in %.2fs)%s",
        resp.status_code,
        label,
        attempt + 1,
        _MAX_DRIVE_RETRIES,
        delay,
        detail_part,
    )
    return delay


async def _iter_gdrive_range_chunks(
    client: httpx.AsyncClient,
    url: str,
    total_size: int,
    *,
    params: Optional[dict[str, str]] = None,
    tm: Optional[GDriveTokenManager] = None,
    chunk_size: Optional[int] = None,
    concurrency: Optional[int] = None,
    file_name: Optional[str] = None,
    refresh_url_fn: Optional[Callable[[str], Awaitable[Optional[str]]]] = None,
    allow_abuse_ack: bool = False,
    rate_limiter: Optional[_DriveRateLimiter] = None,
    download_progress_cb: Optional[Callable[[int], None]] = None,
) -> AsyncIterator[bytes]:
    """Скачивает файл параллельными Range-запросами в скользящем окне и отдаёт чанки по порядку."""
    if total_size <= 0:
        return

    if chunk_size is not None:
        eff_chunk_size = chunk_size
    elif total_size >= RANGE_LARGE_THRESHOLD:
        eff_chunk_size = RANGE_LARGE_CHUNK_SIZE
    elif total_size >= RANGE_MEDIUM_THRESHOLD:
        eff_chunk_size = RANGE_MEDIUM_CHUNK_SIZE
    else:
        eff_chunk_size = RANGE_CHUNK_SIZE
    eff_concurrency = concurrency or RANGE_DOWNLOAD_CONCURRENCY
    total_chunks = (total_size + eff_chunk_size - 1) // eff_chunk_size
    worker_count = max(1, min(eff_concurrency, total_chunks))
    sem = asyncio.Semaphore(worker_count)
    eff_rate_limiter = rate_limiter or _DriveRateLimiter()
    current_url = url
    current_params = dict(params) if params is not None else None
    url_lock = asyncio.Lock()
    completed_bytes = 0
    active_chunk_bytes: dict[int, int] = {}

    def _report_download_progress() -> None:
        if download_progress_cb is not None:
            download_progress_cb(completed_bytes + sum(active_chunk_bytes.values()))

    async def _fetch_chunk(idx: int) -> bytes:
        nonlocal current_url, current_params, completed_bytes
        start = idx * eff_chunk_size
        end = min(total_size - 1, start + eff_chunk_size - 1)
        expected_len = end - start + 1
        last_refreshed_token: Optional[str] = None
        refreshed_url = False
        acked_abuse = False
        unknown_403_count = 0
        just_slept = False
        last_exc: Optional[Exception] = None

        try:
            async with sem:
                for attempt in range(_MAX_DRIVE_RETRIES):
                    if not just_slept:
                        await eff_rate_limiter.wait_if_needed()
                    just_slept = False
                    active_chunk_bytes[idx] = 0
                    used_url = current_url
                    headers: dict[str, str] = {"Range": f"bytes={start}-{end}"}
                    used_token = ""
                    if tm is not None and tm.access_token:
                        used_token = tm.access_token
                        headers["Authorization"] = f"Bearer {used_token}"
                    try:
                        async with client.stream(
                            "GET",
                            used_url,
                            params=current_params,
                            headers=headers,
                            timeout=_RANGE_READ_TIMEOUT,
                            follow_redirects=True,
                        ) as resp:
                            if resp.status_code == 206:
                                buf = bytearray()
                                async for part in resp.aiter_bytes(chunk_size=1024 * 1024):
                                    if not part:
                                        continue
                                    buf.extend(part)
                                    active_chunk_bytes[idx] = len(buf)
                                    _report_download_progress()
                                body = bytes(buf)
                                if len(body) != expected_len:
                                    active_chunk_bytes[idx] = 0
                                    last_exc = httpx.RemoteProtocolError(
                                        f"Неполный Range-чанк {start}-{end}: получено {len(body)} из {expected_len} байт."
                                    )
                                    if attempt + 1 < _MAX_DRIVE_RETRIES:
                                        await asyncio.sleep(0.5 * (2**attempt))
                                        continue
                                    raise last_exc
                                active_chunk_bytes.pop(idx, None)
                                completed_bytes += len(body)
                                eff_rate_limiter.on_success()
                                _report_download_progress()
                                return body

                            err_text = (await resp.aread()).decode("utf-8", errors="ignore")
                    except (httpx.TransportError, httpx.StreamError, asyncio.TimeoutError) as exc:
                        active_chunk_bytes[idx] = 0
                        last_exc = exc
                        if attempt + 1 < _MAX_DRIVE_RETRIES:
                            delay = 0.5 * (2**attempt)
                            logger.warning(
                                "Google Drive Range transport error [%s] (attempt %s/%s, retry in %.2fs): %s",
                                file_name or start,
                                attempt + 1,
                                _MAX_DRIVE_RETRIES,
                                delay,
                                exc,
                            )
                            await eff_rate_limiter.sleep_and_cooldown(delay)
                            just_slept = True
                            continue
                        raise

                    if (
                        resp.status_code == 401
                        and tm is not None
                        and used_token != last_refreshed_token
                        and tm.can_refresh
                    ):
                        last_refreshed_token = used_token
                        new_tok = await tm.refresh(client, used_token)
                        if new_tok:
                            continue

                    if (
                        allow_abuse_ack
                        and not acked_abuse
                        and _is_abusive_file_403(resp.status_code, err_text)
                    ):
                        acked_abuse = True
                        if current_params is None:
                            current_params = {"acknowledgeAbuse": "true"}
                        else:
                            current_params["acknowledgeAbuse"] = "true"
                        continue

                    is_transient = (
                        resp.status_code in _TRANSIENT_HTTP_STATUSES
                        or _is_transient_drive_403(resp.status_code, err_text)
                    )
                    if is_transient and attempt + 1 < _MAX_DRIVE_RETRIES:
                        delay = _retry_delay_for_response(
                            resp,
                            attempt,
                            base_delay=0.5,
                            context=file_name or f"range:{start}-{end}",
                            detail=_format_drive_error_detail(err_text),
                        )
                        await eff_rate_limiter.sleep_and_cooldown(delay)
                        just_slept = True
                        continue

                    ctype = (resp.headers.get("content-type") or "").lower()
                    if (
                        refresh_url_fn is not None
                        and not refreshed_url
                        and (
                            resp.status_code in (401, 403, 410)
                            or (resp.status_code == 200 and "text/html" in ctype)
                        )
                    ):
                        refreshed_url = True
                        async with url_lock:
                            if current_url == used_url:
                                new_url = await refresh_url_fn(used_url)
                                if new_url:
                                    current_url = new_url
                        if current_url != used_url:
                            continue

                    if (
                        _is_unknown_retryable_403(resp.status_code, err_text)
                        and unknown_403_count < _UNKNOWN_403_MAX_RETRIES
                        and attempt + 1 < _MAX_DRIVE_RETRIES
                    ):
                        unknown_403_count += 1
                        delay = _retry_delay_for_response(
                            resp,
                            attempt,
                            base_delay=0.5,
                            context=file_name or f"range:{start}-{end}",
                            detail=_format_drive_error_detail(err_text),
                        )
                        await eff_rate_limiter.sleep_and_cooldown(delay)
                        just_slept = True
                        continue

                    if resp.status_code == 200:
                        raise _RangeNotSupportedError()

                    _raise_drive_http_error(resp.status_code, err_text, file_name=file_name)

            if last_exc is not None:
                raise last_exc
            raise ValueError(f"Не удалось скачать Range-чанк {start}-{end}.")
        finally:
            active_chunk_bytes.pop(idx, None)

    in_flight: dict[int, asyncio.Task[bytes]] = {}
    ready: dict[int, bytes] = {}
    next_to_schedule = 0
    next_to_yield = 0
    max_window = worker_count + 2

    try:
        while next_to_yield < total_chunks:
            while next_to_schedule < total_chunks and (len(in_flight) + len(ready)) < max_window:
                in_flight[next_to_schedule] = asyncio.create_task(_fetch_chunk(next_to_schedule))
                next_to_schedule += 1

            if next_to_yield in ready:
                yield ready.pop(next_to_yield)
                next_to_yield += 1
                continue

            done, _ = await asyncio.wait(in_flight.values(), return_when=asyncio.FIRST_COMPLETED)
            for finished in done:
                done_idx = next(k for k, v in in_flight.items() if v is finished)
                in_flight.pop(done_idx)
                ready[done_idx] = finished.result()
    finally:
        pending = [t for t in in_flight.values() if not t.done()]
        for t in pending:
            t.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)


def _check_existing_container(
    dest_path: Path,
    total_expected: int,
) -> Optional[int]:
    """Проверяет существующий контейнер на диске; возвращает его размер или None."""
    if not dest_path.is_file():
        return None
    try:
        existing_header = read_container_header(dest_path)
        if int(existing_header.get("originalSize") or -1) == total_expected:
            return dest_path.stat().st_size
    except Exception:
        return None
    return None


async def _resolve_existing_container(
    dest_path: Path,
    total_expected: int,
    existing_check_fn: Optional[Callable[[Path, int], Optional[int]]] = None,
) -> Optional[int]:
    """Проверяет наличие готового контейнера локально или через внешний индекс (remote volume)."""
    if existing_check_fn is not None:
        return existing_check_fn(dest_path, total_expected)
    return await asyncio.to_thread(_check_existing_container, dest_path, total_expected)


async def _import_single_gdrive_file_oauth(
    client: httpx.AsyncClient,
    meta: dict[str, Any],
    access_token: str,
    dest_dir: Path,
    sanitize_fn: Callable[[Optional[str]], str],
    key: bytes,
    salt_b64: str,
    iterations: int,
    epoch: Optional[str],
    max_size: int,
    quota_check_fn: Callable[[int], None],
    custom_name: Optional[str] = None,
    progress_cb: Optional[Callable[[int, Optional[int]], None]] = None,
    token_manager: Optional[GDriveTokenManager] = None,
    skip_existing: bool = False,
    range_concurrency: int = RANGE_DOWNLOAD_CONCURRENCY,
    rate_limiter: Optional[_DriveRateLimiter] = None,
    existing_check_fn: Optional[Callable[[Path, int], Optional[int]]] = None,
) -> dict[str, Any]:
    file_id = str(meta["id"])
    mime_type = meta.get("mimeType") or "application/octet-stream"
    orig_name = (custom_name or meta.get("name") or f"gdrive_{file_id}").strip()
    total_expected = int(meta["size"]) if str(meta.get("size", "")).isdigit() else None

    if mime_type in GOOGLE_WORKSPACE_EXPORTS:
        ext, export_mime = GOOGLE_WORKSPACE_EXPORTS[mime_type]
        if not orig_name.lower().endswith(ext):
            orig_name = f"{orig_name}{ext}"
        mime_type = export_mime
        download_url = f"{GDRIVE_API_BASE}/files/{file_id}/export"
        download_params = {"mimeType": export_mime}
        total_expected = None
    elif mime_type.startswith("application/vnd.google-apps."):
        raise ValueError(f"Формат Google Workspace ({mime_type}) не поддерживается для прямого экспорта.")
    else:
        download_url = f"{GDRIVE_API_BASE}/files/{file_id}"
        download_params = {"alt": "media", "supportsAllDrives": "true"}

    container_name = container_filename_for(orig_name, sanitize_fn)
    dest_path = dest_dir / container_name

    if skip_existing and total_expected is not None:
        existing_size = await _resolve_existing_container(dest_path, total_expected, existing_check_fn)
        if existing_size is not None:
            if progress_cb:
                progress_cb(total_expected, total_expected)
            return {
                "container_name": container_name,
                "dest_path": dest_path,
                "original_name": orig_name,
                "original_size": total_expected,
                "container_size": existing_size,
                "skipped": True,
            }

    if total_expected is not None:
        if total_expected > max_size:
            raise ValueError("Размер файла превышает максимально допустимый лимит.")
        await asyncio.to_thread(quota_check_fn, total_expected + 4096)

    tm = _resolve_token_manager(access_token, token_manager)

    max_reported = 0

    def _on_prog(transferred: int) -> None:
        nonlocal max_reported
        if transferred > max_reported:
            max_reported = transferred
        if progress_cb:
            progress_cb(max_reported, total_expected)

    if total_expected is not None and total_expected >= RANGE_MIN_SIZE:
        try:
            plain_size, container_size = await stream_encrypt_to_container(
                _iter_gdrive_range_chunks(
                    client,
                    download_url,
                    total_expected,
                    params=download_params,
                    tm=tm,
                    concurrency=range_concurrency,
                    file_name=orig_name,
                    allow_abuse_ack=True,
                    rate_limiter=rate_limiter,
                    download_progress_cb=_on_prog,
                ),
                dest_path=dest_path,
                key=key,
                salt_b64=salt_b64,
                iterations=iterations,
                original_name=orig_name,
                original_type=mime_type,
                epoch=epoch,
                max_size=max_size,
                quota_check_fn=quota_check_fn,
                progress_cb=_on_prog,
                expected_size=total_expected,
            )
            return {
                "container_name": container_name,
                "dest_path": dest_path,
                "original_name": orig_name,
                "original_size": plain_size,
                "container_size": container_size,
            }
        except _RangeNotSupportedError:
            pass

    plain_size = 0
    container_size = 0
    last_refreshed_token: Optional[str] = None
    acked_abuse = False
    unknown_403_count = 0
    just_slept = False
    for attempt in range(_MAX_DRIVE_RETRIES):
        if rate_limiter is not None and not just_slept:
            await rate_limiter.wait_if_needed()
        just_slept = False
        used_token = tm.access_token
        headers = {"Authorization": f"Bearer {used_token}"}
        try:
            async with client.stream("GET", download_url, params=download_params, headers=headers) as resp:
                if (
                    resp.status_code == 401
                    and used_token != last_refreshed_token
                    and tm.can_refresh
                ):
                    await resp.aread()
                    last_refreshed_token = used_token
                    new_tok = await tm.refresh(client, used_token)
                    if new_tok:
                        continue
                    _raise_drive_http_error(resp.status_code, "", file_name=orig_name)

                if resp.status_code in _TRANSIENT_HTTP_STATUSES and attempt + 1 < _MAX_DRIVE_RETRIES:
                    err_preview = (await resp.aread()).decode("utf-8", errors="ignore")
                    delay = _retry_delay_for_response(
                        resp,
                        attempt,
                        base_delay=0.8,
                        context=orig_name,
                        detail=_format_drive_error_detail(err_preview),
                    )
                    if rate_limiter is not None:
                        await rate_limiter.sleep_and_cooldown(delay)
                    else:
                        await asyncio.sleep(delay)
                    just_slept = True
                    continue

                if resp.status_code != 200:
                    err_body = (await resp.aread()).decode("utf-8", errors="ignore")
                    if not acked_abuse and _is_abusive_file_403(resp.status_code, err_body):
                        acked_abuse = True
                        download_params["acknowledgeAbuse"] = "true"
                        continue
                    is_transient_403 = _is_transient_drive_403(resp.status_code, err_body)
                    is_unknown_403 = (
                        not is_transient_403
                        and _is_unknown_retryable_403(resp.status_code, err_body)
                        and unknown_403_count < _UNKNOWN_403_MAX_RETRIES
                    )
                    if (is_transient_403 or is_unknown_403) and attempt + 1 < _MAX_DRIVE_RETRIES:
                        if is_unknown_403:
                            unknown_403_count += 1
                        delay = _retry_delay_for_response(
                            resp,
                            attempt,
                            base_delay=0.8,
                            context=orig_name,
                            detail=_format_drive_error_detail(err_body),
                        )
                        if rate_limiter is not None:
                            await rate_limiter.sleep_and_cooldown(delay)
                        else:
                            await asyncio.sleep(delay)
                        just_slept = True
                        continue
                    _raise_drive_http_error(resp.status_code, err_body, file_name=orig_name)

                if total_expected is None and str(resp.headers.get("content-length", "")).isdigit():
                    total_expected = int(resp.headers["content-length"])

                plain_size, container_size = await stream_encrypt_to_container(
                    resp.aiter_bytes(1024 * 1024),
                    dest_path=dest_path,
                    key=key,
                    salt_b64=salt_b64,
                    iterations=iterations,
                    original_name=orig_name,
                    original_type=mime_type,
                    epoch=epoch,
                    max_size=max_size,
                    quota_check_fn=quota_check_fn,
                    progress_cb=_on_prog,
                    expected_size=total_expected,
                )
                break
        except (httpx.TransportError, httpx.StreamError, asyncio.TimeoutError) as exc:
            if attempt + 1 < _MAX_DRIVE_RETRIES:
                if progress_cb:
                    progress_cb(0, total_expected)
                delay = 0.8 * (2**attempt)
                logger.warning(
                    "Google Drive stream transport error [%s] (attempt %s/%s, retry in %.2fs): %s",
                    orig_name,
                    attempt + 1,
                    _MAX_DRIVE_RETRIES,
                    delay,
                    exc,
                )
                if rate_limiter is not None:
                    await rate_limiter.sleep_and_cooldown(delay)
                else:
                    await asyncio.sleep(delay)
                just_slept = True
                continue
            raise

    return {
        "container_name": container_name,
        "dest_path": dest_path,
        "original_name": orig_name,
        "original_size": plain_size,
        "container_size": container_size,
    }


def _is_fatal_folder_error(exc: Exception) -> bool:
    """Возвращает True, если ошибка критична для всей папки и требует немедленной остановки."""
    if isinstance(exc, (asyncio.CancelledError, MemoryError)):
        return True
    if isinstance(exc, OSError) and exc.errno == errno.ENOSPC:
        return True
    if getattr(exc, "status_code", None) in (413, 507):
        return True
    msg = str(exc).lower()
    return (
        "токен доступа google drive истёк" in msg
        or "квота хранилища" in msg
        or "storage quota" in msg
        or msg == "quota exceeded"
    )


def _is_permanent_file_error(exc: Exception) -> bool:
    """Возвращает True, если ошибка доступа к конкретному файлу постоянна и повтор бессмысленен."""
    msg = str(exc).lower()
    return any(
        marker in msg
        for marker in (
            "запретил скачивание",
            "помечен как подозрительный",
            "не найден в google drive",
            "не поддерживается для прямого экспорта",
            "превышает максимально допустимый",
            "insufficientfilepermissions",
            "domainpolicy",
            "appnotauthorizedtofile",
            "filenotdownloadable",
            "filenevermodifiable",
        )
    )


async def _resolve_gdrive_shortcut(
    client: httpx.AsyncClient,
    meta: dict[str, Any],
    tm: GDriveTokenManager,
    rate_limiter: Optional[_DriveRateLimiter] = None,
    *,
    max_hops: int = 5,
) -> dict[str, Any]:
    """Разрешает цепочку ярлыков Google Drive (application/vnd.google-apps.shortcut) до целевого объекта."""
    cur = meta
    seen_ids: set[str] = set()
    cur_id = str(cur.get("id") or "").strip()
    if cur_id:
        seen_ids.add(cur_id)

    for _ in range(max_hops):
        if cur.get("mimeType") != GDRIVE_SHORTCUT_MIME:
            return cur
        details = cur.get("shortcutDetails")
        target_id = str(details.get("targetId") or "").strip() if isinstance(details, dict) else ""
        if not target_id:
            raise ValueError("Ярлык Google Drive не указывает на доступный файл или папку.")
        if target_id in seen_ids:
            raise ValueError("Обнаружена циклическая ссылка в ярлыке Google Drive.")
        seen_ids.add(target_id)

        resp = await _drive_request_with_refresh(
            client,
            "GET",
            f"{GDRIVE_API_BASE}/files/{target_id}",
            tm,
            rate_limiter=rate_limiter,
            params={"fields": "id,name,mimeType,size,shortcutDetails", "supportsAllDrives": "true"},
        )
        if resp.status_code != 200:
            _raise_drive_http_error(resp.status_code, resp.text, file_name=cur.get("name"))
        cur = resp.json()

    if cur.get("mimeType") == GDRIVE_SHORTCUT_MIME:
        raise ValueError("Превышена глубина вложенности ярлыков Google Drive.")
    return cur


async def import_from_gdrive_oauth(
    client: httpx.AsyncClient,
    file_id: str,
    access_token: str,
    dest_dir: Path,
    sanitize_fn: Callable[[Optional[str]], str],
    key: bytes,
    salt_b64: str,
    iterations: int,
    epoch: Optional[str],
    max_size: int,
    quota_check_fn: Callable[[int], None],
    custom_name: Optional[str] = None,
    progress_cb: Optional[Callable[[int, Optional[int]], None]] = None,
    token_manager: Optional[GDriveTokenManager] = None,
    file_done_cb: Optional[Callable[[dict[str, Any]], Awaitable[None]]] = None,
    existing_check_fn: Optional[Callable[[Path, int], Optional[int]]] = None,
    progress_detail_cb: Optional[Callable[[int, Optional[int], int], None]] = None,
) -> dict[str, Any]:
    """Скачивает файл или рекурсивно папку из Google Drive по OAuth и шифрует на Modal."""
    tm = _resolve_token_manager(access_token, token_manager)
    rate_limiter = _DriveRateLimiter()
    meta_resp = await _drive_request_with_refresh(
        client,
        "GET",
        f"{GDRIVE_API_BASE}/files/{file_id}",
        tm,
        rate_limiter=rate_limiter,
        params={"fields": "id,name,mimeType,size,shortcutDetails", "supportsAllDrives": "true"},
    )
    if meta_resp.status_code != 200:
        _raise_drive_http_error(meta_resp.status_code, meta_resp.text)

    meta = meta_resp.json()
    initial_name = (custom_name or meta.get("name") or f"gdrive_{file_id}").strip()
    if meta.get("mimeType") == GDRIVE_SHORTCUT_MIME:
        meta = await _resolve_gdrive_shortcut(client, meta, tm, rate_limiter)
        file_id = str(meta["id"])
        custom_name = custom_name or initial_name

    mime_type = meta.get("mimeType") or "application/octet-stream"
    if mime_type != "application/vnd.google-apps.folder":
        return await _import_single_gdrive_file_oauth(
            client=client,
            meta=meta,
            access_token=tm.access_token,
            dest_dir=dest_dir,
            sanitize_fn=sanitize_fn,
            key=key,
            salt_b64=salt_b64,
            iterations=iterations,
            epoch=epoch,
            max_size=max_size,
            quota_check_fn=quota_check_fn,
            custom_name=custom_name,
            progress_cb=progress_cb,
            token_manager=tm,
            rate_limiter=rate_limiter,
        )

    orig_folder_name = (custom_name or meta.get("name") or f"gdrive_{file_id}").strip()
    clean_folder_name = sanitize_fn(orig_folder_name)
    root_folder_path = dest_dir / clean_folder_name
    await asyncio.to_thread(_ensure_dir, root_folder_path)

    total_plain = 0
    total_container = 0
    files_done = 0
    completed_plain = 0
    skipped_plain = 0
    active_bytes: dict[int, int] = {}
    list_sem = asyncio.Semaphore(GDRIVE_LIST_CONCURRENCY)
    import_sem = asyncio.Semaphore(GDRIVE_IMPORT_CONCURRENCY)
    large_import_sem = asyncio.Semaphore(GDRIVE_LARGE_IMPORT_CONCURRENCY)
    file_done_lock = asyncio.Lock()

    download_tasks: list[asyncio.Task] = []
    failed_items: list[dict[str, Any]] = []
    visited_folder_ids: set[str] = {file_id}
    task_idx = 0
    discovered_total_bytes = 0
    all_sizes_known = True
    walk_finished = False

    def _emit_total_progress() -> None:
        if not progress_cb and not progress_detail_cb:
            return
        current_transferred = completed_plain + sum(active_bytes.values())
        total_arg: Optional[int] = None
        if (walk_finished and task_idx > 0 and (all_sizes_known or discovered_total_bytes > 0)) or discovered_total_bytes > 0:
            total_arg = max(discovered_total_bytes, current_transferred)
        if progress_cb:
            progress_cb(current_transferred, total_arg)
        if progress_detail_cb:
            progress_detail_cb(current_transferred, total_arg, skipped_plain)

    async def _download_one(
        idx: int,
        child: dict[str, Any],
        local_dir: Path,
        sem: Optional[asyncio.Semaphore] = None,
        range_conc: int = RANGE_FOLDER_DOWNLOAD_CONCURRENCY,
    ) -> None:
        nonlocal total_plain, total_container, files_done, completed_plain, skipped_plain
        child_name = (child.get("name") or child.get("id") or "item").strip()
        child_mime = child.get("mimeType") or "application/octet-stream"
        child_size_raw = str(child.get("size", ""))
        is_large = (
            child_mime not in GOOGLE_WORKSPACE_EXPORTS
            and child_size_raw.isdigit()
            and int(child_size_raw) >= RANGE_MIN_SIZE
        )
        if child_mime not in GOOGLE_WORKSPACE_EXPORTS and child_size_raw.isdigit():
            child_expected = int(child_size_raw)
            child_container_name = container_filename_for(child_name, sanitize_fn)
            child_dest = local_dir / child_container_name
            existing_size = await _resolve_existing_container(
                child_dest,
                child_expected,
                existing_check_fn,
            )
            if existing_size is not None:
                skipped_plain += child_expected
                completed_plain += child_expected
                total_plain += child_expected
                total_container += existing_size
                files_done += 1
                if file_done_cb is not None:
                    async with file_done_lock:
                        await file_done_cb({
                            "container_name": child_container_name,
                            "dest_path": child_dest,
                            "original_name": child_name,
                            "original_size": child_expected,
                            "container_size": existing_size,
                            "skipped": True,
                        })
                _emit_total_progress()
                return

        eff_sem = sem if sem is not None else (large_import_sem if is_large else import_sem)
        async with eff_sem:
            def _file_prog(transferred: int, _total: Optional[int]) -> None:
                active_bytes[idx] = transferred
                _emit_total_progress()

            try:
                res = await _import_single_gdrive_file_oauth(
                    client=client,
                    meta=child,
                    access_token=tm.access_token,
                    dest_dir=local_dir,
                    sanitize_fn=sanitize_fn,
                    key=key,
                    salt_b64=salt_b64,
                    iterations=iterations,
                    epoch=epoch,
                    max_size=max_size,
                    quota_check_fn=quota_check_fn,
                    custom_name=None,
                    progress_cb=_file_prog,
                    token_manager=tm,
                    skip_existing=True,
                    range_concurrency=range_conc,
                    rate_limiter=rate_limiter,
                    existing_check_fn=existing_check_fn,
                )
            except Exception as exc:
                if _is_fatal_folder_error(exc):
                    raise
                logger.warning("Google Drive folder item failed [%s]: %s", child_name, exc)
                failed_items.append({
                    "child": child,
                    "local_dir": local_dir,
                    "name": child_name,
                    "error": str(exc) or repr(exc),
                    "exc": exc,
                    "permanent": _is_permanent_file_error(exc),
                })
                return
            finally:
                active_bytes.pop(idx, None)
                _emit_total_progress()

        if res.get("skipped"):
            skipped_plain += res["original_size"]
        completed_plain += res["original_size"]
        total_plain += res["original_size"]
        total_container += res["container_size"]
        files_done += 1
        _emit_total_progress()
        if file_done_cb is not None:
            async with file_done_lock:
                await file_done_cb(res)

    async def _walk_and_spawn(
        g_folder_id: str,
        local_dir: Path,
        folder_name: Optional[str] = orig_folder_name,
        *,
        is_root: bool = True,
    ) -> None:
        nonlocal task_idx, discovered_total_bytes, all_sizes_known
        try:
            async with list_sem:
                children = await _list_gdrive_folder_children(
                    client,
                    g_folder_id,
                    tm.access_token,
                    token_manager=tm,
                    folder_name=folder_name,
                    rate_limiter=rate_limiter,
                )
        except Exception as exc:
            if is_root or _is_fatal_folder_error(exc):
                raise
            label = folder_name or g_folder_id
            logger.warning("Google Drive subfolder listing failed [%s]: %s", label, exc)
            failed_items.append({
                "child": None,
                "local_dir": local_dir,
                "name": label,
                "error": str(exc) or repr(exc),
                "exc": exc,
                "permanent": True,
            })
            return

        sub_tasks = []
        for child in children:
            child_mime = child.get("mimeType") or ""
            child_name = (child.get("name") or child.get("id") or "item").strip()
            if child_mime == "application/vnd.google-apps.folder":
                sub_id = str(child["id"])
                if sub_id in visited_folder_ids:
                    continue
                visited_folder_ids.add(sub_id)
                sub_dir = local_dir / sanitize_fn(child_name)
                await asyncio.to_thread(_ensure_dir, sub_dir)
                sub_tasks.append(_walk_and_spawn(sub_id, sub_dir, child_name, is_root=False))
                continue

            if child_mime == GDRIVE_SHORTCUT_MIME:
                details = child.get("shortcutDetails") or {}
                target_id = str(details.get("targetId") or "").strip() if isinstance(details, dict) else ""
                target_mime = str(details.get("targetMimeType") or "").strip() if isinstance(details, dict) else ""
                if not target_id:
                    continue
                if target_mime == "application/vnd.google-apps.folder":
                    if target_id in visited_folder_ids:
                        continue
                    visited_folder_ids.add(target_id)
                    sub_dir = local_dir / sanitize_fn(child_name)
                    await asyncio.to_thread(_ensure_dir, sub_dir)
                    sub_tasks.append(_walk_and_spawn(target_id, sub_dir, child_name, is_root=False))
                    continue
                try:
                    resolved = await _resolve_gdrive_shortcut(client, child, tm, rate_limiter)
                except Exception as exc:
                    if _is_fatal_folder_error(exc):
                        raise
                    logger.warning("Google Drive shortcut resolution failed [%s]: %s", child_name, exc)
                    failed_items.append({
                        "child": None,
                        "local_dir": local_dir,
                        "name": child_name,
                        "error": str(exc) or repr(exc),
                        "exc": exc,
                        "permanent": True,
                    })
                    continue
                if resolved.get("mimeType") == "application/vnd.google-apps.folder":
                    resolved_id = str(resolved["id"])
                    if resolved_id in visited_folder_ids:
                        continue
                    visited_folder_ids.add(resolved_id)
                    sub_dir = local_dir / sanitize_fn(child_name)
                    await asyncio.to_thread(_ensure_dir, sub_dir)
                    sub_tasks.append(_walk_and_spawn(resolved_id, sub_dir, child_name, is_root=False))
                    continue
                child = dict(resolved)
                child["name"] = child_name
                child_mime = child.get("mimeType") or ""

            if child_mime.startswith("application/vnd.google-apps.") and child_mime not in GOOGLE_WORKSPACE_EXPORTS:
                continue

            if child_mime not in GOOGLE_WORKSPACE_EXPORTS and str(child.get("size", "")).isdigit():
                discovered_total_bytes += int(child["size"])
            else:
                all_sizes_known = False

            idx = task_idx
            task_idx += 1
            download_tasks.append(asyncio.create_task(_download_one(idx, child, local_dir)))

        _emit_total_progress()
        if sub_tasks:
            await asyncio.gather(*sub_tasks)

    try:
        await _walk_and_spawn(file_id, root_folder_path, orig_folder_name, is_root=True)
        walk_finished = True
        _emit_total_progress()
        if download_tasks:
            await asyncio.gather(*download_tasks)

        for pass_idx, cooldown in enumerate(_FOLDER_RETRY_COOLDOWNS, start=1):
            retry_candidates = [
                item for item in failed_items
                if item.get("child") is not None and not item.get("permanent")
            ]
            if not retry_candidates:
                break
            logger.warning(
                "Google Drive folder cooldown retry pass %s/%s for %s file(s) after %.1fs",
                pass_idx,
                len(_FOLDER_RETRY_COOLDOWNS),
                len(retry_candidates),
                cooldown,
            )
            await asyncio.sleep(cooldown)
            failed_items = [
                item for item in failed_items
                if item.get("child") is None or item.get("permanent")
            ]
            retry_sem = asyncio.Semaphore(2)
            retry_tasks: list[asyncio.Task] = []
            for item in retry_candidates:
                idx = task_idx
                task_idx += 1
                t = asyncio.create_task(
                    _download_one(idx, item["child"], item["local_dir"], retry_sem, 2)
                )
                download_tasks.append(t)
                retry_tasks.append(t)
            if retry_tasks:
                await asyncio.gather(*retry_tasks)
    except Exception:
        for t in download_tasks:
            if not t.done():
                t.cancel()
        if download_tasks:
            await asyncio.gather(*download_tasks, return_exceptions=True)
        raise

    if failed_items and files_done == 0:
        raise failed_items[0]["exc"]

    warning: Optional[str] = None
    failed_summary: list[dict[str, str]] = []
    if failed_items:
        failed_summary = [
            {"name": str(item["name"]), "error": str(item["error"])}
            for item in failed_items[:50]
        ]
        first = failed_items[0]
        warning = (
            f"Пропущено файлов из-за ошибок доступа/загрузки: {len(failed_items)} "
            f"(например, «{first['name']}»: {first['error']})"
        )
        logger.warning("Google Drive folder import completed with partial failures: %s", warning)

    return {
        "container_name": clean_folder_name,
        "dest_path": root_folder_path,
        "original_name": orig_folder_name,
        "original_size": total_plain,
        "container_size": total_container,
        "is_folder": True,
        "files_imported": files_done,
        "skipped_bytes": skipped_plain,
        "files_failed": len(failed_items),
        "failed_files": failed_summary,
        "warning": warning,
    }


async def import_from_gdrive_public(
    client: httpx.AsyncClient,
    url_or_id: str,
    dest_dir: Path,
    sanitize_fn: Callable[[Optional[str]], str],
    key: bytes,
    salt_b64: str,
    iterations: int,
    epoch: Optional[str],
    max_size: int,
    quota_check_fn: Callable[[int], None],
    custom_name: Optional[str] = None,
    progress_cb: Optional[Callable[[int, Optional[int]], None]] = None,
) -> dict[str, Any]:
    """Скачивает публичный файл Google Drive / Docs по ссылке и шифрует в Modal Volume."""
    file_id, doc_kind = extract_gdrive_file_id(url_or_id)

    default_ext = ""
    default_mime = "application/octet-stream"
    if doc_kind and doc_kind in DOCS_PUBLIC_EXPORTS:
        fmt, default_ext, default_mime = DOCS_PUBLIC_EXPORTS[doc_kind]
        target_url = f"https://docs.google.com/{doc_kind}/d/{file_id}/export?format={fmt}"
    else:
        target_url = f"https://drive.usercontent.google.com/download?id={file_id}&export=download&confirm=t"

    for attempt in range(3):
        async with client.stream("GET", target_url, follow_redirects=True) as resp:
            if resp.status_code != 200:
                err_body = (await resp.aread()).decode("utf-8", errors="ignore")
                _raise_drive_http_error(resp.status_code, err_body)

            final_url_str = str(resp.url)
            if "accounts.google.com" in final_url_str.lower():
                raise ValueError("Файл закрыт от публичного доступа (требуется вход в Google).")

            content_type = (resp.headers.get("content-type") or "").split(";")[0].strip().lower()
            if content_type == "text/html" and attempt == 0:
                html_bytes = await resp.aread()
                html_text = html_bytes.decode("utf-8", errors="ignore")
                next_url = _parse_gdrive_confirm_form(html_text, target_url)
                if next_url:
                    target_url = next_url
                    continue
                if "ServiceLogin" in html_text or "accounts.google.com" in html_text:
                    raise ValueError("Файл приватный — откройте доступ по ссылке или войдите через OAuth.")
                raise ValueError("Google Drive вернул HTML-страницу вместо файла (проверьте публичность ссылки).")

            if content_type == "text/html":
                raise ValueError("Не удалось скачать файл по публичной ссылке: Google вернул HTML-страницу.")

            cd_name = parse_content_disposition_filename(resp.headers.get("content-disposition"))
            orig_name = (custom_name or cd_name or f"gdrive_{file_id}{default_ext}").strip()
            if doc_kind and default_ext and not orig_name.lower().endswith(default_ext):
                orig_name = f"{orig_name}{default_ext}"

            mime_type = content_type or mimetypes.guess_type(orig_name)[0] or default_mime
            total_expected = (
                int(resp.headers["content-length"])
                if str(resp.headers.get("content-length", "")).isdigit()
                else None
            )
            if total_expected is not None:
                if total_expected > max_size:
                    raise ValueError("Размер файла превышает максимально допустимый предел.")
                await asyncio.to_thread(quota_check_fn, total_expected + 4096)

            container_name = container_filename_for(orig_name, sanitize_fn)
            dest_path = dest_dir / container_name

            max_reported = 0

            def _on_prog(transferred: int) -> None:
                nonlocal max_reported
                if transferred > max_reported:
                    max_reported = transferred
                if progress_cb:
                    progress_cb(max_reported, total_expected)

            if (
                total_expected is not None
                and total_expected >= RANGE_MIN_SIZE
                and not (doc_kind and doc_kind in DOCS_PUBLIC_EXPORTS)
            ):
                resolved_url = str(resp.url)
                await resp.aclose()

                async def _refresh_public_url(_old_url: str) -> Optional[str]:
                    probe_url = target_url
                    for _ in range(2):
                        async with client.stream("GET", probe_url, follow_redirects=True) as probe_resp:
                            if probe_resp.status_code != 200:
                                return None
                            probe_ct = (probe_resp.headers.get("content-type") or "").split(";")[0].strip().lower()
                            if probe_ct == "text/html":
                                html_text = (await probe_resp.aread()).decode("utf-8", errors="ignore")
                                next_u = _parse_gdrive_confirm_form(html_text, probe_url)
                                if next_u:
                                    probe_url = next_u
                                    continue
                                return None
                            return str(probe_resp.url)
                    return None

                try:
                    plain_size, container_size = await stream_encrypt_to_container(
                        _iter_gdrive_range_chunks(
                            client,
                            resolved_url,
                            total_expected,
                            concurrency=RANGE_DOWNLOAD_CONCURRENCY,
                            file_name=orig_name,
                            refresh_url_fn=_refresh_public_url,
                            download_progress_cb=_on_prog,
                        ),
                        dest_path=dest_path,
                        key=key,
                        salt_b64=salt_b64,
                        iterations=iterations,
                        original_name=orig_name,
                        original_type=mime_type,
                        epoch=epoch,
                        max_size=max_size,
                        quota_check_fn=quota_check_fn,
                        progress_cb=_on_prog,
                        expected_size=total_expected,
                    )
                    return {
                        "container_name": container_name,
                        "dest_path": dest_path,
                        "original_name": orig_name,
                        "original_size": plain_size,
                        "container_size": container_size,
                    }
                except _RangeNotSupportedError:
                    target_url = resolved_url
                    continue

            plain_size, container_size = await stream_encrypt_to_container(
                resp.aiter_bytes(STREAM_CHUNK_SIZE),
                dest_path=dest_path,
                key=key,
                salt_b64=salt_b64,
                iterations=iterations,
                original_name=orig_name,
                original_type=mime_type,
                epoch=epoch,
                max_size=max_size,
                quota_check_fn=quota_check_fn,
                progress_cb=_on_prog,
                expected_size=total_expected,
            )

            return {
                "container_name": container_name,
                "dest_path": dest_path,
                "original_name": orig_name,
                "original_size": plain_size,
                "container_size": container_size,
            }

    raise ValueError("Не удалось завершить скачивание файла из Google Drive.")


def _parse_acked_range_offset(range_hdr: Optional[str], fallback: int) -> int:
    if range_hdr and "-" in range_hdr:
        try:
            return int(range_hdr.split("-", 1)[1]) + 1
        except ValueError:
            pass
    return fallback


async def _query_resumable_offset(
    client: httpx.AsyncClient,
    upload_url: str,
    total_size: Optional[int],
    tm: GDriveTokenManager,
    fallback_offset: int,
) -> tuple[int, Optional[dict[str, Any]]]:
    """Запрашивает у Google Drive последний подтверждённый байт resumable-сессии."""
    total_marker = str(total_size) if total_size is not None else "*"
    try:
        headers = {
            "Content-Length": "0",
            "Content-Range": f"bytes */{total_marker}",
        }
        if tm.access_token:
            headers["Authorization"] = f"Bearer {tm.access_token}"
        status_resp = await client.put(
            upload_url,
            headers=headers,
            content=b"",
            timeout=_RANGE_READ_TIMEOUT,
        )
        if status_resp.status_code in (200, 201):
            data = status_resp.json()
            done_size = int(data.get("size") or (total_size if total_size is not None else fallback_offset))
            return done_size, data
        if status_resp.status_code == 308:
            range_hdr = status_resp.headers.get("Range") or status_resp.headers.get("range")
            return _parse_acked_range_offset(range_hdr, 0), None
    except Exception:
        pass
    return fallback_offset, None


async def upload_to_gdrive_multipart(
    client: httpx.AsyncClient,
    plain_bytes: bytes,
    file_name: str,
    mime_type: str,
    access_token: str,
    drive_folder_id: Optional[str] = None,
    progress_cb: Optional[Callable[[int, int], None]] = None,
    token_manager: Optional[GDriveTokenManager] = None,
    rate_limiter: Optional[_DriveRateLimiter] = None,
) -> dict[str, Any]:
    """Загружает небольшой файл в Google Drive за 1 HTTP-запрос через uploadType=multipart."""
    total_size = len(plain_bytes)
    effective_mime = mime_type or mimetypes.guess_type(file_name)[0] or "application/octet-stream"
    metadata: dict[str, Any] = {"name": file_name or "file"}
    if drive_folder_id and drive_folder_id != "root":
        metadata["parents"] = [drive_folder_id]

    boundary = f"modalcloud_{secrets.token_hex(12)}"
    meta_json = json.dumps(metadata, ensure_ascii=False).encode("utf-8")
    body = (
        f"--{boundary}\r\n"
        f"Content-Type: application/json; charset=UTF-8\r\n\r\n"
    ).encode("utf-8") + meta_json + (
        f"\r\n--{boundary}\r\n"
        f"Content-Type: {effective_mime}\r\n\r\n"
    ).encode("utf-8") + plain_bytes + f"\r\n--{boundary}--".encode("utf-8")

    tm = _resolve_token_manager(access_token, token_manager)
    resp = await _drive_request_with_refresh(
        client,
        "POST",
        f"{GDRIVE_UPLOAD_BASE}/files",
        tm,
        rate_limiter=rate_limiter,
        params={
            "uploadType": "multipart",
            "fields": "id,name,webViewLink,size",
            "supportsAllDrives": "true",
        },
        headers={"Content-Type": f"multipart/related; boundary={boundary}"},
        content=body,
        timeout=_UPLOAD_CHUNK_TIMEOUT,
    )
    if resp.status_code not in (200, 201):
        _raise_drive_http_error(resp.status_code, resp.text, file_name=file_name)
    result_data = resp.json()
    if progress_cb:
        progress_cb(total_size, total_size)
    return {
        "drive_file_id": result_data.get("id"),
        "name": result_data.get("name") or file_name,
        "web_view_link": result_data.get("webViewLink"),
        "size": int(result_data.get("size") or total_size),
    }


async def _upload_resumable_from_handle(
    client: httpx.AsyncClient,
    handle: Any,
    total_size: int,
    file_name: str,
    mime_type: str,
    access_token: str,
    drive_folder_id: Optional[str] = None,
    progress_cb: Optional[Callable[[int, int], None]] = None,
    token_manager: Optional[GDriveTokenManager] = None,
    rate_limiter: Optional[_DriveRateLimiter] = None,
) -> dict[str, Any]:
    """Общая реализация Google Drive Resumable Upload для файлового или буферного потока."""
    effective_mime = mime_type or mimetypes.guess_type(file_name)[0] or "application/octet-stream"

    metadata: dict[str, Any] = {"name": file_name or "file"}
    if drive_folder_id and drive_folder_id != "root":
        metadata["parents"] = [drive_folder_id]

    tm = _resolve_token_manager(access_token, token_manager)
    init_headers = {
        "Content-Type": "application/json; charset=UTF-8",
        "X-Upload-Content-Type": effective_mime,
        "X-Upload-Content-Length": str(total_size),
    }

    init_resp = await _drive_request_with_refresh(
        client,
        "POST",
        f"{GDRIVE_UPLOAD_BASE}/files",
        tm,
        rate_limiter=rate_limiter,
        params={
            "uploadType": "resumable",
            "fields": "id,name,webViewLink,size",
            "supportsAllDrives": "true",
        },
        headers=init_headers,
        json=metadata,
    )
    if init_resp.status_code not in (200, 201):
        _raise_drive_http_error(init_resp.status_code, init_resp.text, file_name=file_name)

    upload_url = init_resp.headers.get("Location") or init_resp.headers.get("location")
    if not upload_url:
        raise ValueError("Google Drive не вернул URL сессии загрузки (Location).")

    if total_size == 0:
        empty_resp = await client.put(
            upload_url,
            headers={"Content-Length": "0", "Content-Type": effective_mime},
            content=b"",
            timeout=_RANGE_READ_TIMEOUT,
        )
        if empty_resp.status_code not in (200, 201):
            _raise_drive_http_error(empty_resp.status_code, empty_resp.text, file_name=file_name)
        result_data = empty_resp.json()
        if progress_cb:
            progress_cb(0, 0)
        return {
            "drive_file_id": result_data.get("id"),
            "name": result_data.get("name") or file_name,
            "web_view_link": result_data.get("webViewLink"),
            "size": int(result_data.get("size") or 0),
        }

    offset = 0
    consecutive_failures = 0
    result_data: Optional[dict[str, Any]] = None
    while offset < total_size:
        handle.seek(offset)
        chunk = handle.read(UPLOAD_CHUNK_SIZE)
        if not chunk:
            break
        end_byte = offset + len(chunk) - 1
        last_refreshed_token: Optional[str] = None
        put_resp: Optional[httpx.Response] = None

        while True:
            if rate_limiter is not None:
                await rate_limiter.wait_if_needed(is_write=True)
            used_token = tm.access_token
            chunk_headers = {
                "Content-Length": str(len(chunk)),
                "Content-Range": f"bytes {offset}-{end_byte}/{total_size}",
                "Content-Type": effective_mime,
            }
            if used_token:
                chunk_headers["Authorization"] = f"Bearer {used_token}"

            try:
                put_resp = await client.put(
                    upload_url,
                    headers=chunk_headers,
                    content=chunk,
                    timeout=_UPLOAD_CHUNK_TIMEOUT,
                )
            except (httpx.TransportError, httpx.StreamError, asyncio.TimeoutError):
                consecutive_failures += 1
                if consecutive_failures >= _MAX_DRIVE_RETRIES:
                    raise
                offset, maybe_done = await _query_resumable_offset(
                    client, upload_url, total_size, tm, offset
                )
                if maybe_done is not None:
                    result_data = maybe_done
                    offset = total_size
                    break
                delay = 0.8 * (2 ** (consecutive_failures - 1))
                if rate_limiter is not None:
                    await rate_limiter.sleep_and_cooldown(delay)
                else:
                    await asyncio.sleep(delay)
                break  # перечитаем чанк с актуального offset

            if (
                put_resp.status_code == 401
                and used_token != last_refreshed_token
                and tm.can_refresh
            ):
                last_refreshed_token = used_token
                new_tok = await tm.refresh(client, used_token)
                if new_tok:
                    continue

            if (
                put_resp.status_code in _TRANSIENT_HTTP_STATUSES
                or _is_transient_drive_403(put_resp.status_code, put_resp.text)
            ):
                consecutive_failures += 1
                if consecutive_failures >= _MAX_DRIVE_RETRIES:
                    _raise_drive_http_error(put_resp.status_code, put_resp.text, file_name=file_name)
                delay = _retry_delay_for_response(
                    put_resp,
                    consecutive_failures - 1,
                    base_delay=0.8,
                    context=file_name,
                    detail=_format_drive_error_detail(put_resp.text),
                )
                if rate_limiter is not None:
                    await rate_limiter.sleep_and_cooldown(delay)
                else:
                    await asyncio.sleep(delay)
                offset, maybe_done = await _query_resumable_offset(
                    client, upload_url, total_size, tm, offset
                )
                if maybe_done is not None:
                    result_data = maybe_done
                    offset = total_size
                    break
                put_resp = None
                break  # перечитаем чанк с актуального offset

            break

        if result_data is not None:
            if progress_cb:
                progress_cb(total_size, total_size)
            break

        if put_resp is None:
            continue

        if put_resp.status_code in (200, 201):
            consecutive_failures = 0
            if rate_limiter is not None:
                rate_limiter.on_success()
            result_data = put_resp.json()
            offset = total_size
            if progress_cb:
                progress_cb(total_size, total_size)
            break

        if put_resp.status_code == 308:
            consecutive_failures = 0
            if rate_limiter is not None:
                rate_limiter.on_success()
            range_hdr = put_resp.headers.get("Range") or put_resp.headers.get("range")
            offset = _parse_acked_range_offset(range_hdr, end_byte + 1)
            if progress_cb:
                progress_cb(offset, total_size)
            continue

        _raise_drive_http_error(put_resp.status_code, put_resp.text, file_name=file_name)

    if result_data is None:
        raise ValueError("Загрузка в Google Drive завершилась без подтверждения от сервера.")

    return {
        "drive_file_id": result_data.get("id"),
        "name": result_data.get("name") or file_name,
        "web_view_link": result_data.get("webViewLink"),
        "size": int(result_data.get("size") or total_size),
    }


async def upload_bytes_to_gdrive(
    client: httpx.AsyncClient,
    plain_bytes: bytes,
    file_name: str,
    mime_type: str,
    access_token: str,
    drive_folder_id: Optional[str] = None,
    progress_cb: Optional[Callable[[int, int], None]] = None,
    token_manager: Optional[GDriveTokenManager] = None,
    rate_limiter: Optional[_DriveRateLimiter] = None,
) -> dict[str, Any]:
    """Загружает байты в Google Drive: за 1 multipart-запрос до 5 МБ, иначе resumable."""
    if len(plain_bytes) <= GDRIVE_MULTIPART_THRESHOLD:
        return await upload_to_gdrive_multipart(
            client=client,
            plain_bytes=plain_bytes,
            file_name=file_name,
            mime_type=mime_type,
            access_token=access_token,
            drive_folder_id=drive_folder_id,
            progress_cb=progress_cb,
            token_manager=token_manager,
            rate_limiter=rate_limiter,
        )
    with io.BytesIO(plain_bytes) as bio:
        return await _upload_resumable_from_handle(
            client=client,
            handle=bio,
            total_size=len(plain_bytes),
            file_name=file_name,
            mime_type=mime_type,
            access_token=access_token,
            drive_folder_id=drive_folder_id,
            progress_cb=progress_cb,
            token_manager=token_manager,
            rate_limiter=rate_limiter,
        )


async def upload_to_gdrive_resumable(
    client: httpx.AsyncClient,
    plain_path: Path,
    file_name: str,
    mime_type: str,
    access_token: str,
    drive_folder_id: Optional[str] = None,
    progress_cb: Optional[Callable[[int, int], None]] = None,
    token_manager: Optional[GDriveTokenManager] = None,
    rate_limiter: Optional[_DriveRateLimiter] = None,
) -> dict[str, Any]:
    """Загружает расшифрованный файл в Google Drive через Resumable Upload API."""
    total_size = plain_path.stat().st_size
    with open(plain_path, "rb", buffering=STREAM_CHUNK_SIZE) as handle:
        return await _upload_resumable_from_handle(
            client=client,
            handle=handle,
            total_size=total_size,
            file_name=file_name,
            mime_type=mime_type,
            access_token=access_token,
            drive_folder_id=drive_folder_id,
            progress_cb=progress_cb,
            token_manager=token_manager,
            rate_limiter=rate_limiter,
        )


_DRIVE_FOLDER_MIME = "application/vnd.google-apps.folder"
_TRANSIENT_REMOTE_VOL_MARKERS = (
    "too many layers",
    "429",
    "rate limit",
    "temporarily unavailable",
    "deadline exceeded",
    "resource exhausted",
)


def _escape_drive_query_literal(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


class _DriveFolderResolver:
    """Потокобезопасный кэш создания и поиска цепочек подпапок на Google Drive."""

    def __init__(
        self,
        client: httpx.AsyncClient,
        tm: GDriveTokenManager,
        rate_limiter: _DriveRateLimiter,
    ) -> None:
        self._client = client
        self._tm = tm
        self._rate_limiter = rate_limiter
        self._cache: dict[tuple[str, str], str] = {}
        self._locks: dict[tuple[str, str], asyncio.Lock] = {}
        self._newly_created: set[str] = set()

    async def _ensure_single(self, parent_id: str, name: str) -> str:
        eff_parent = parent_id or "root"
        key = (eff_parent, name)
        cached = self._cache.get(key)
        if cached:
            return cached

        lock = self._locks.setdefault(key, asyncio.Lock())
        async with lock:
            cached = self._cache.get(key)
            if cached:
                return cached

            if eff_parent not in self._newly_created:
                escaped = _escape_drive_query_literal(name)
                parent_q = "root" if eff_parent == "root" else _escape_drive_query_literal(eff_parent)
                q = (
                    f"'{parent_q}' in parents and name = '{escaped}' "
                    f"and mimeType = '{_DRIVE_FOLDER_MIME}' and trashed = false"
                )
                find_resp = await _drive_request_with_refresh(
                    self._client,
                    "GET",
                    f"{GDRIVE_API_BASE}/files",
                    self._tm,
                    rate_limiter=self._rate_limiter,
                    params={
                        "q": q,
                        "fields": "files(id,name)",
                        "pageSize": "1",
                        "supportsAllDrives": "true",
                        "includeItemsFromAllDrives": "true",
                    },
                )
                if find_resp.status_code != 200:
                    _raise_drive_http_error(find_resp.status_code, find_resp.text, file_name=name)
                found = (find_resp.json().get("files") or [])
                if found and found[0].get("id"):
                    fid = str(found[0]["id"])
                    self._cache[key] = fid
                    return fid

            metadata: dict[str, Any] = {
                "name": name,
                "mimeType": _DRIVE_FOLDER_MIME,
            }
            if eff_parent != "root":
                metadata["parents"] = [eff_parent]

            create_resp = await _drive_request_with_refresh(
                self._client,
                "POST",
                f"{GDRIVE_API_BASE}/files",
                self._tm,
                rate_limiter=self._rate_limiter,
                params={"fields": "id,name", "supportsAllDrives": "true"},
                headers={"Content-Type": "application/json; charset=UTF-8"},
                json=metadata,
            )
            if create_resp.status_code not in (200, 201):
                _raise_drive_http_error(create_resp.status_code, create_resp.text, file_name=name)
            fid = str(create_resp.json()["id"])
            self._cache[key] = fid
            self._newly_created.add(fid)
            return fid

    async def ensure_path(self, root_folder_id: Optional[str], rel_dir: str) -> Optional[str]:
        cur = (root_folder_id or "").strip() or "root"
        clean_rel = (rel_dir or "").replace("\\", "/").strip("/")
        if not clean_rel:
            return None if cur == "root" else cur
        for part in clean_rel.split("/"):
            if not part or part == ".":
                continue
            cur = await self._ensure_single(cur, part)
        return None if cur == "root" else cur


async def _read_remote_volume_bytes(remote_vol: Any, remote_path: str) -> bytes:
    """Читает небольшой файл из удалённого Modal Volume в память с ретраями transient-сбоев."""
    for attempt in range(5):
        buf = bytearray()
        try:
            async for chunk in remote_vol.read_file.aio(remote_path):
                if chunk:
                    buf.extend(chunk)
            return bytes(buf)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            msg = str(exc).lower()
            is_transient = any(m in msg for m in _TRANSIENT_REMOTE_VOL_MARKERS)
            if not is_transient or attempt >= 4:
                raise
            await asyncio.sleep(min(20.0, 1.5 * (2 ** attempt)))
    return b""


async def _download_remote_volume_to_file(remote_vol: Any, remote_path: str, dest_path: Path) -> None:
    """Потоково скачивает файл из удалённого Modal Volume на диск с ретраями transient-сбоев."""
    for attempt in range(5):
        try:
            with open(dest_path, "wb", buffering=STREAM_CHUNK_SIZE) as handle:
                async for chunk in remote_vol.read_file.aio(remote_path):
                    if chunk:
                        handle.write(chunk)
            return
        except asyncio.CancelledError:
            dest_path.unlink(missing_ok=True)
            raise
        except Exception as exc:
            dest_path.unlink(missing_ok=True)
            msg = str(exc).lower()
            is_transient = any(m in msg for m in _TRANSIENT_REMOTE_VOL_MARKERS)
            if not is_transient or attempt >= 4:
                raise
            await asyncio.sleep(min(20.0, 1.5 * (2 ** attempt)))


async def export_batch_to_gdrive(
    client: httpx.AsyncClient,
    items: list[dict[str, Any]],
    access_token: str,
    *,
    drive_folder_id: Optional[str] = None,
    password: Optional[str] = None,
    file_password: Optional[str] = None,
    local_resolver: Optional[Callable[[str], Path]] = None,
    remote_vol: Any = None,
    temp_dir: Optional[Path] = None,
    token_manager: Optional[GDriveTokenManager] = None,
    rate_limiter: Optional[_DriveRateLimiter] = None,
    progress_detail_cb: Optional[Callable[[int, int, int, int, int], None]] = None,
    concurrency: int = GDRIVE_EXPORT_CONCURRENCY,
    large_concurrency: int = GDRIVE_LARGE_EXPORT_CONCURRENCY,
) -> dict[str, Any]:
    """Параллельно расшифровывает и загружает набор файлов/папок Modal -> Google Drive."""
    if not items:
        return {
            "files_done": 0,
            "total_files": 0,
            "files_failed": 0,
            "failed_files": [],
            "transferred_bytes": 0,
            "total_bytes": 0,
            "root_drive_folder_id": drive_folder_id,
        }

    tm = _resolve_token_manager(access_token, token_manager)
    limiter = rate_limiter or _DriveRateLimiter()
    folder_resolver = _DriveFolderResolver(client, tm, limiter)
    eff_temp_dir = temp_dir or (Path(tempfile.gettempdir()) / "modalcloud_gdrive_tmp")
    key_cache: dict[tuple[str, str, int], bytes] = {}
    key_cache_lock = threading.Lock()

    total_files = len(items)
    total_bytes = sum(max(0, int(it.get("size") or 0)) for it in items)
    completed_bytes = 0
    files_done = 0
    files_failed = 0
    failed_files: list[str] = []
    active_bytes: dict[int, int] = {}
    last_emit = 0.0
    first_root_drive_id: Optional[str] = None

    def _emit_progress(force: bool = False) -> None:
        nonlocal last_emit
        if not progress_detail_cb:
            return
        now = time.monotonic()
        if not force and (now - last_emit) < 0.25:
            return
        last_emit = now
        cur = min(total_bytes, completed_bytes + sum(active_bytes.values())) if total_bytes > 0 else (
            completed_bytes + sum(active_bytes.values())
        )
        progress_detail_cb(cur, total_bytes, files_done, total_files, files_failed)

    large_sem = asyncio.Semaphore(max(1, large_concurrency))
    next_idx = 0

    async def _export_one(idx: int, item: dict[str, Any]) -> None:
        nonlocal completed_bytes, files_done, files_failed, first_root_drive_id
        vault_path = str(item.get("vault_path") or "").strip("/")
        rel_dir = str(item.get("rel_dir") or "").replace("\\", "/").strip("/")
        item_size = max(0, int(item.get("size") or 0))
        custom_name = item.get("custom_name")
        raw_name = vault_path.rsplit("/", 1)[-1]
        fallback_name = raw_name[:-11] if raw_name.lower().endswith(".modalcloud") else raw_name

        enc_tmp: Optional[Path] = None
        plain_tmp: Optional[Path] = None
        try:
            target_parent_id = await folder_resolver.ensure_path(drive_folder_id, rel_dir)
            if first_root_drive_id is None and rel_dir:
                top_dir = rel_dir.split("/", 1)[0]
                first_root_drive_id = folder_resolver._cache.get((drive_folder_id or "root", top_dir))

            use_in_memory = 0 < item_size <= GDRIVE_IN_MEMORY_EXPORT_LIMIT
            if item_size == 0 and local_resolver is not None:
                local_p = local_resolver(vault_path)
                if local_p.is_file() and local_p.stat().st_size <= GDRIVE_IN_MEMORY_EXPORT_LIMIT:
                    use_in_memory = True

            if use_in_memory:
                if remote_vol is not None:
                    raw_container = await _read_remote_volume_bytes(remote_vol, f"/vault/{vault_path}")
                elif local_resolver is not None:
                    local_p = local_resolver(vault_path)
                    raw_container = await asyncio.to_thread(local_p.read_bytes)
                else:
                    raise ValueError("Не задан источник Modal Volume.")

                if len(raw_container) <= GDRIVE_IN_MEMORY_EXPORT_LIMIT + 1024 * 1024:
                    plain_bytes, header = await asyncio.to_thread(
                        decrypt_container_bytes,
                        raw_container,
                        password=password,
                        file_password=file_password,
                        key_cache=key_cache,
                        key_cache_lock=key_cache_lock,
                    )
                    del raw_container
                    export_name = str(custom_name or header.get("originalName") or fallback_name).strip() or fallback_name
                    export_mime = str(header.get("originalType") or "application/octet-stream")

                    def _on_mem_prog(done: int, tot: int) -> None:
                        if tot > 0 and item_size > 0:
                            active_bytes[idx] = min(item_size, int(item_size * (done / tot)))
                        else:
                            active_bytes[idx] = done
                        _emit_progress(False)

                    uploaded = await upload_bytes_to_gdrive(
                        client=client,
                        plain_bytes=plain_bytes,
                        file_name=export_name,
                        mime_type=export_mime,
                        access_token=tm.access_token,
                        drive_folder_id=target_parent_id,
                        progress_cb=_on_mem_prog,
                        token_manager=tm,
                        rate_limiter=limiter,
                    )
                else:
                    use_in_memory = False
                    del raw_container

            if not use_in_memory:
                async with large_sem:
                    if remote_vol is not None:
                        await asyncio.to_thread(_ensure_dir, eff_temp_dir)
                        enc_tmp = eff_temp_dir / f".gdrive_batch_enc_{secrets.token_hex(8)}.tmp"
                        await _download_remote_volume_to_file(remote_vol, f"/vault/{vault_path}", enc_tmp)
                        src_file = enc_tmp
                    elif local_resolver is not None:
                        src_file = local_resolver(vault_path)
                    else:
                        raise ValueError("Не задан источник Modal Volume.")

                    header = await asyncio.to_thread(read_container_header, src_file)
                    file_key = await asyncio.to_thread(
                        resolve_container_key,
                        header,
                        password=password,
                        file_password=file_password,
                        key_cache=key_cache,
                        key_cache_lock=key_cache_lock,
                    )
                    plain_tmp, _ = await asyncio.to_thread(
                        stream_decrypt_container_to_temp,
                        src_file,
                        file_key,
                        eff_temp_dir,
                    )
                    if enc_tmp is not None:
                        enc_tmp.unlink(missing_ok=True)
                        enc_tmp = None

                    export_name = str(custom_name or header.get("originalName") or fallback_name).strip() or fallback_name
                    export_mime = str(header.get("originalType") or "application/octet-stream")

                    def _on_disk_prog(done: int, tot: int) -> None:
                        if tot > 0 and item_size > 0:
                            active_bytes[idx] = min(item_size, int(item_size * (done / tot)))
                        else:
                            active_bytes[idx] = done
                        _emit_progress(False)

                    uploaded = await upload_to_gdrive_resumable(
                        client=client,
                        plain_path=plain_tmp,
                        file_name=export_name,
                        mime_type=export_mime,
                        access_token=tm.access_token,
                        drive_folder_id=target_parent_id,
                        progress_cb=_on_disk_prog,
                        token_manager=tm,
                        rate_limiter=limiter,
                    )

            active_bytes.pop(idx, None)
            completed_bytes += item_size if item_size > 0 else int(uploaded.get("size") or 0)
            files_done += 1
            _emit_progress(False)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            active_bytes.pop(idx, None)
            files_failed += 1
            if len(failed_files) < 50:
                failed_files.append(f"{vault_path}: {exc}")
            logger.warning("GDrive batch export item failed (%s): %s", vault_path, exc)
            _emit_progress(False)
        finally:
            if enc_tmp is not None:
                enc_tmp.unlink(missing_ok=True)
            if plain_tmp is not None:
                plain_tmp.unlink(missing_ok=True)

    async def _worker() -> None:
        nonlocal next_idx
        while True:
            if next_idx >= total_files:
                return
            idx = next_idx
            next_idx += 1
            await _export_one(idx, items[idx])

    worker_count = max(1, min(concurrency, total_files))
    _emit_progress(True)
    await asyncio.gather(*(_worker() for _ in range(worker_count)))
    _emit_progress(True)

    return {
        "files_done": files_done,
        "total_files": total_files,
        "files_failed": files_failed,
        "failed_files": failed_files,
        "transferred_bytes": completed_bytes,
        "total_bytes": total_bytes,
        "root_drive_folder_id": first_root_drive_id or drive_folder_id,
    }


async def _grant_temp_reader_permission(
    client: httpx.AsyncClient,
    file_id: str,
    dst_email: str,
    src_tm: GDriveTokenManager,
    src_limiter: Optional[_DriveRateLimiter] = None,
) -> Optional[str]:
    """Выдаёт временное право reader аккаунту-получателю для серверного копирования внутри Google."""
    clean_email = (dst_email or "").strip()
    if not file_id or not clean_email:
        return None
    try:
        resp = await _drive_request_with_refresh(
            client,
            "POST",
            f"{GDRIVE_API_BASE}/files/{file_id}/permissions",
            src_tm,
            rate_limiter=src_limiter,
            retry_unknown_403=False,
            params={
                "sendNotificationEmail": "false",
                "supportsAllDrives": "true",
                "fields": "id",
            },
            headers={"Content-Type": "application/json; charset=UTF-8"},
            json={
                "type": "user",
                "role": "reader",
                "emailAddress": clean_email,
            },
        )
        if resp.status_code in (200, 201):
            perm_id = str(resp.json().get("id") or "").strip()
            return perm_id or None
        if resp.status_code in (400, 403, 404):
            logger.info(
                "Server-side permission grant declined for %s -> %s (HTTP %s); falling back to RAM stream",
                file_id,
                clean_email,
                resp.status_code,
            )
            return None
        logger.warning(
            "Unexpected HTTP %s when granting temp permission on %s: %s",
            resp.status_code,
            file_id,
            resp.text[:200],
        )
        return None
    except Exception as exc:
        logger.warning("Failed to grant temp permission on %s (%s); falling back to RAM stream", file_id, exc)
        return None


async def _revoke_temp_permission(
    client: httpx.AsyncClient,
    file_id: str,
    permission_id: str,
    src_tm: GDriveTokenManager,
    src_limiter: Optional[_DriveRateLimiter] = None,
) -> None:
    """Best-effort отзыв временного разрешения после завершения или отмены переноса."""
    if not file_id or not permission_id:
        return
    try:
        resp = await _drive_request_with_refresh(
            client,
            "DELETE",
            f"{GDRIVE_API_BASE}/files/{file_id}/permissions/{permission_id}",
            src_tm,
            rate_limiter=src_limiter,
            retry_unknown_403=False,
            params={"supportsAllDrives": "true"},
        )
        if resp.status_code not in (200, 204, 404):
            logger.warning(
                "Could not revoke temp permission %s on %s (HTTP %s)",
                permission_id,
                file_id,
                resp.status_code,
            )
    except Exception as exc:
        logger.warning("Error revoking temp permission %s on %s: %s", permission_id, file_id, exc)


async def _try_server_copy_file(
    client: httpx.AsyncClient,
    src_file_id: str,
    file_name: str,
    target_parent_id: Optional[str],
    dst_tm: GDriveTokenManager,
    dst_limiter: Optional[_DriveRateLimiter] = None,
    *,
    retry_consistency: bool = True,
) -> Optional[dict[str, Any]]:
    """Пытается скопировать файл внутри серверов Google через files.copy.

    Возвращает dict с метаданными копии или None (сигнал для fallback на RAM-стриминг).
    При исчерпании квоты/rate-limit получателя пробрасывает _DriveQuotaError вместо
    бессмысленного fallback на RAM-загрузку в тот же аккаунт.
    """
    body: dict[str, Any] = {"name": file_name or "file"}
    if target_parent_id and target_parent_id != "root":
        body["parents"] = [target_parent_id]

    attempts = 2 if retry_consistency else 1
    for attempt in range(attempts):
        try:
            resp = await _drive_request_with_refresh(
                client,
                "POST",
                f"{GDRIVE_API_BASE}/files/{src_file_id}/copy",
                dst_tm,
                rate_limiter=dst_limiter,
                retry_unknown_403=False,
                params={
                    "fields": "id,name,webViewLink,size",
                    "supportsAllDrives": "true",
                },
                headers={"Content-Type": "application/json; charset=UTF-8"},
                json=body,
            )
        except Exception as exc:
            logger.warning("files.copy error for %s (%s): %s; falling back to RAM stream", file_name, src_file_id, exc)
            return None

        if resp.status_code in (200, 201):
            data = resp.json()
            return {
                "drive_file_id": data.get("id"),
                "name": data.get("name") or file_name,
                "web_view_link": data.get("webViewLink"),
                "size": int(data.get("size") or 0),
            }

        reason_lower = _extract_drive_error_info(resp.text)[0].lower()
        if resp.status_code == 403 and (
            _is_transient_drive_403(resp.status_code, resp.text)
            or reason_lower in _QUOTA_403_REASONS
        ):
            _raise_drive_http_error(resp.status_code, resp.text, file_name=file_name)

        non_retryable_403 = reason_lower in (
            "cannotcopyfile",
            "cannotdownloadfile",
            "domainpolicy",
            "appnotauthorizedtofile",
            "filenotdownloadable",
        )
        if (
            retry_consistency
            and attempt == 0
            and (resp.status_code == 404 or (resp.status_code == 403 and not non_retryable_403))
        ):
            await asyncio.sleep(0.3)
            continue
        if resp.status_code in (400, 403, 404):
            logger.info(
                "files.copy declined for %s (%s, HTTP %s); falling back to RAM stream",
                file_name,
                src_file_id,
                resp.status_code,
            )
            return None
        _raise_drive_http_error(resp.status_code, resp.text, file_name=file_name)
    return None


async def _iter_drive_download_stream(
    client: httpx.AsyncClient,
    url: str,
    params: dict[str, str],
    src_tm: GDriveTokenManager,
    src_limiter: Optional[_DriveRateLimiter],
    file_name: str,
    known_total_size: Optional[int],
    *,
    range_concurrency: Optional[int] = None,
    download_progress_cb: Optional[Callable[[int], None]] = None,
) -> AsyncIterator[bytes]:
    """Потоково читает файл из Google Drive (Range при >= RANGE_MIN_SIZE, иначе GET stream)."""
    if known_total_size is not None and known_total_size >= RANGE_MIN_SIZE:
        yielded_any = False
        try:
            async for chunk in _iter_gdrive_range_chunks(
                client,
                url,
                known_total_size,
                params=params,
                tm=src_tm,
                concurrency=range_concurrency,
                file_name=file_name,
                allow_abuse_ack=True,
                rate_limiter=src_limiter,
                download_progress_cb=download_progress_cb,
            ):
                yielded_any = True
                yield chunk
            return
        except _RangeNotSupportedError:
            if yielded_any:
                raise

    downloaded = 0
    last_refreshed_token: Optional[str] = None
    acked_abuse = False
    unknown_403_count = 0
    just_slept = False
    eff_params = dict(params)
    for attempt in range(_MAX_DRIVE_RETRIES):
        if src_limiter is not None and not just_slept:
            await src_limiter.wait_if_needed()
        just_slept = False
        used_token = src_tm.access_token
        headers: dict[str, str] = {"Authorization": f"Bearer {used_token}"}
        if downloaded > 0:
            headers["Range"] = f"bytes={downloaded}-"
        try:
            async with client.stream(
                "GET",
                url,
                params=eff_params,
                headers=headers,
                timeout=_RANGE_READ_TIMEOUT,
                follow_redirects=True,
            ) as resp:
                if resp.status_code == 401 and used_token != last_refreshed_token and src_tm.can_refresh:
                    await resp.aread()
                    last_refreshed_token = used_token
                    new_tok = await src_tm.refresh(client, used_token)
                    if new_tok:
                        continue
                    _raise_drive_http_error(resp.status_code, "", file_name=file_name)

                if not acked_abuse and _is_abusive_file_403(
                    resp.status_code,
                    (await resp.aread()).decode("utf-8", errors="ignore") if resp.status_code == 403 else "",
                ):
                    acked_abuse = True
                    eff_params["acknowledgeAbuse"] = "true"
                    continue

                if resp.status_code in (200, 206):
                    if src_limiter is not None:
                        src_limiter.on_success()
                    if downloaded > 0 and resp.status_code == 200:
                        # Сервер проигнорировал Range и шлёт с 0 — пропустим уже отданные байты.
                        to_skip = downloaded
                        async for part in resp.aiter_bytes(chunk_size=1024 * 1024):
                            if not part:
                                continue
                            if to_skip > 0:
                                if len(part) <= to_skip:
                                    to_skip -= len(part)
                                    continue
                                part = part[to_skip:]
                                to_skip = 0
                            downloaded += len(part)
                            if download_progress_cb is not None:
                                download_progress_cb(downloaded)
                            yield part
                        return
                    async for part in resp.aiter_bytes(chunk_size=1024 * 1024):
                        if not part:
                            continue
                        downloaded += len(part)
                        if download_progress_cb is not None:
                            download_progress_cb(downloaded)
                        yield part
                    return

                err_text = (await resp.aread()).decode("utf-8", errors="ignore")
        except (httpx.TransportError, httpx.StreamError, asyncio.TimeoutError):
            if attempt + 1 < _MAX_DRIVE_RETRIES:
                delay = 0.8 * (2**attempt)
                if src_limiter is not None:
                    await src_limiter.sleep_and_cooldown(delay)
                else:
                    await asyncio.sleep(delay)
                just_slept = True
                continue
            raise

        is_transient = (
            resp.status_code in _TRANSIENT_HTTP_STATUSES
            or _is_transient_drive_403(resp.status_code, err_text)
        )
        is_unknown_403 = (
            not is_transient
            and _is_unknown_retryable_403(resp.status_code, err_text)
            and unknown_403_count < _UNKNOWN_403_MAX_RETRIES
        )
        if (is_transient or is_unknown_403) and attempt + 1 < _MAX_DRIVE_RETRIES:
            if is_unknown_403:
                unknown_403_count += 1
            delay = _retry_delay_for_response(
                resp,
                attempt,
                base_delay=0.8,
                context=file_name,
                detail=_format_drive_error_detail(err_text),
            )
            if src_limiter is not None:
                await src_limiter.sleep_and_cooldown(delay)
            else:
                await asyncio.sleep(delay)
            just_slept = True
            continue

        _raise_drive_http_error(resp.status_code, err_text, file_name=file_name)


async def _put_resumable_chunk_bytes(
    client: httpx.AsyncClient,
    upload_url: str,
    chunk: bytes,
    start_offset: int,
    total_size: Optional[int],
    is_final: bool,
    effective_mime: str,
    dst_tm: GDriveTokenManager,
    dst_limiter: Optional[_DriveRateLimiter],
    file_name: str,
) -> tuple[int, Optional[dict[str, Any]]]:
    """Отправляет один чанк resumable-загрузки с ретраями и синхронизацией offset."""
    if is_final:
        final_total = start_offset + len(chunk)
        total_marker = str(final_total)
        query_total: Optional[int] = final_total
    else:
        total_marker = str(total_size) if total_size is not None else "*"
        query_total = total_size

    local_offset = 0
    consecutive_failures = 0
    while local_offset < len(chunk) or (is_final and len(chunk) == 0):
        sub = chunk[local_offset:]
        cur_start = start_offset + local_offset
        if len(sub) == 0:
            chunk_headers: dict[str, str] = {
                "Content-Length": "0",
                "Content-Range": f"bytes */{start_offset}",
                "Content-Type": effective_mime,
            }
        else:
            cur_end = cur_start + len(sub) - 1
            chunk_headers = {
                "Content-Length": str(len(sub)),
                "Content-Range": f"bytes {cur_start}-{cur_end}/{total_marker}",
                "Content-Type": effective_mime,
            }

        last_refreshed_token: Optional[str] = None
        put_resp: Optional[httpx.Response] = None
        while True:
            if dst_limiter is not None:
                await dst_limiter.wait_if_needed(is_write=True)
            used_token = dst_tm.access_token
            req_headers = dict(chunk_headers)
            if used_token:
                req_headers["Authorization"] = f"Bearer {used_token}"
            try:
                put_resp = await client.put(
                    upload_url,
                    headers=req_headers,
                    content=sub,
                    timeout=_UPLOAD_CHUNK_TIMEOUT,
                )
            except (httpx.TransportError, httpx.StreamError, asyncio.TimeoutError):
                consecutive_failures += 1
                if consecutive_failures >= _MAX_DRIVE_RETRIES:
                    raise
                acked, maybe_done = await _query_resumable_offset(
                    client, upload_url, query_total, dst_tm, cur_start
                )
                if maybe_done is not None:
                    return start_offset + len(chunk), maybe_done
                if acked > start_offset:
                    local_offset = min(len(chunk), acked - start_offset)
                delay = 0.8 * (2 ** (consecutive_failures - 1))
                if dst_limiter is not None:
                    await dst_limiter.sleep_and_cooldown(delay)
                else:
                    await asyncio.sleep(delay)
                put_resp = None
                break

            if put_resp.status_code == 401 and used_token != last_refreshed_token and dst_tm.can_refresh:
                last_refreshed_token = used_token
                new_tok = await dst_tm.refresh(client, used_token)
                if new_tok:
                    continue

            if (
                put_resp.status_code in _TRANSIENT_HTTP_STATUSES
                or _is_transient_drive_403(put_resp.status_code, put_resp.text)
            ):
                consecutive_failures += 1
                if consecutive_failures >= _MAX_DRIVE_RETRIES:
                    _raise_drive_http_error(put_resp.status_code, put_resp.text, file_name=file_name)
                delay = _retry_delay_for_response(
                    put_resp,
                    consecutive_failures - 1,
                    base_delay=0.8,
                    context=file_name,
                    detail=_format_drive_error_detail(put_resp.text),
                )
                if dst_limiter is not None:
                    await dst_limiter.sleep_and_cooldown(delay)
                else:
                    await asyncio.sleep(delay)
                acked, maybe_done = await _query_resumable_offset(
                    client, upload_url, query_total, dst_tm, cur_start
                )
                if maybe_done is not None:
                    return start_offset + len(chunk), maybe_done
                if acked > start_offset:
                    local_offset = min(len(chunk), acked - start_offset)
                put_resp = None
                break

            break

        if put_resp is None:
            if is_final and len(chunk) == 0:
                continue
            continue

        if put_resp.status_code in (200, 201):
            if dst_limiter is not None:
                dst_limiter.on_success()
            return start_offset + len(chunk), put_resp.json()

        if put_resp.status_code == 308:
            consecutive_failures = 0
            if dst_limiter is not None:
                dst_limiter.on_success()
            range_hdr = put_resp.headers.get("Range") or put_resp.headers.get("range")
            acked = _parse_acked_range_offset(range_hdr, cur_start + len(sub))
            if acked >= start_offset + len(chunk):
                return acked, None
            local_offset = max(0, acked - start_offset)
            continue

        _raise_drive_http_error(put_resp.status_code, put_resp.text, file_name=file_name)

    return start_offset + len(chunk), None


_STREAM_PIPELINE_CHUNK_SIZE = 32 * 1024 * 1024  # 32 МБ (кратно 256 КБ)
_QUOTA_CIRCUIT_MIN_ERRORS = 8
_QUOTA_CIRCUIT_MIN_ELAPSED_SEC = 90.0


async def _stream_gdrive_to_gdrive_ram(
    client: httpx.AsyncClient,
    src_file_id: str,
    file_name: str,
    mime_type: str,
    total_size: Optional[int],
    target_parent_id: Optional[str],
    src_tm: GDriveTokenManager,
    dst_tm: GDriveTokenManager,
    src_limiter: Optional[_DriveRateLimiter] = None,
    dst_limiter: Optional[_DriveRateLimiter] = None,
    progress_cb: Optional[Callable[[int, int], None]] = None,
    *,
    range_concurrency: Optional[int] = RANGE_FOLDER_DOWNLOAD_CONCURRENCY,
) -> dict[str, Any]:
    """Потоково переносит файл между двумя Google Drive через RAM с конвейеризацией download+upload."""
    eff_name = (file_name or f"gdrive_{src_file_id}").strip()
    orig_mime = mime_type or "application/octet-stream"
    known_total_size = total_size

    if orig_mime in GOOGLE_WORKSPACE_EXPORTS:
        ext, export_mime = GOOGLE_WORKSPACE_EXPORTS[orig_mime]
        if not eff_name.lower().endswith(ext):
            eff_name = f"{eff_name}{ext}"
        download_url = f"{GDRIVE_API_BASE}/files/{src_file_id}/export"
        download_params = {"mimeType": export_mime}
        effective_mime = export_mime
        known_total_size = None
    elif orig_mime.startswith("application/vnd.google-apps."):
        raise ValueError(f"Формат Google Workspace ({orig_mime}) не поддерживается для потокового переноса.")
    else:
        download_url = f"{GDRIVE_API_BASE}/files/{src_file_id}"
        download_params = {"alt": "media", "supportsAllDrives": "true"}
        effective_mime = orig_mime or mimetypes.guess_type(eff_name)[0] or "application/octet-stream"

    if known_total_size == 0:
        return await upload_bytes_to_gdrive(
            client=client,
            plain_bytes=b"",
            file_name=eff_name,
            mime_type=effective_mime,
            access_token=dst_tm.access_token,
            drive_folder_id=target_parent_id,
            progress_cb=progress_cb,
            token_manager=dst_tm,
            rate_limiter=dst_limiter,
        )

    fast_single_limit = min(GDRIVE_MULTIPART_THRESHOLD, UPLOAD_CHUNK_SIZE)
    if known_total_size is not None and known_total_size <= fast_single_limit:
        buf = bytearray()
        async for piece in _iter_drive_download_stream(
            client,
            download_url,
            download_params,
            src_tm,
            src_limiter,
            eff_name,
            known_total_size,
            range_concurrency=range_concurrency,
        ):
            buf.extend(piece)
            if progress_cb:
                progress_cb(min(known_total_size, len(buf) // 2), known_total_size)
        return await upload_bytes_to_gdrive(
            client=client,
            plain_bytes=bytes(buf),
            file_name=eff_name,
            mime_type=effective_mime,
            access_token=dst_tm.access_token,
            drive_folder_id=target_parent_id,
            progress_cb=progress_cb,
            token_manager=dst_tm,
            rate_limiter=dst_limiter,
        )

    metadata: dict[str, Any] = {"name": eff_name}
    if target_parent_id and target_parent_id != "root":
        metadata["parents"] = [target_parent_id]
    init_headers = {
        "Content-Type": "application/json; charset=UTF-8",
        "X-Upload-Content-Type": effective_mime,
    }
    if known_total_size is not None:
        init_headers["X-Upload-Content-Length"] = str(known_total_size)

    async def _init_resumable_session() -> str:
        init_resp = await _drive_request_with_refresh(
            client,
            "POST",
            f"{GDRIVE_UPLOAD_BASE}/files",
            dst_tm,
            rate_limiter=dst_limiter,
            params={
                "uploadType": "resumable",
                "fields": "id,name,webViewLink,size",
                "supportsAllDrives": "true",
            },
            headers=init_headers,
            json=metadata,
        )
        if init_resp.status_code not in (200, 201):
            _raise_drive_http_error(init_resp.status_code, init_resp.text, file_name=eff_name)
        loc = init_resp.headers.get("Location") or init_resp.headers.get("location")
        if not loc:
            raise ValueError("Google Drive не вернул URL сессии загрузки (Location).")
        return loc

    stream_chunk_size = min(UPLOAD_CHUNK_SIZE, _STREAM_PIPELINE_CHUNK_SIZE)
    chunk_queue: asyncio.Queue[Optional[tuple[bytes, bool]]] = asyncio.Queue(maxsize=2)
    dl_bytes = 0
    ul_bytes = 0
    last_prog_ts = 0.0

    def _emit_stream_prog(force: bool = False) -> None:
        nonlocal last_prog_ts
        if not progress_cb:
            return
        now = time.monotonic()
        if not force and (now - last_prog_ts) < 0.2:
            return
        last_prog_ts = now
        if known_total_size is not None and known_total_size > 0:
            combined = min(known_total_size, (dl_bytes + ul_bytes) // 2)
            progress_cb(combined, known_total_size)
        else:
            progress_cb(max(ul_bytes, dl_bytes // 2), max(dl_bytes, ul_bytes, 1))

    def _on_dl_prog(cur_dl: int) -> None:
        nonlocal dl_bytes
        if cur_dl > dl_bytes:
            dl_bytes = cur_dl
            _emit_stream_prog(False)

    init_task = asyncio.create_task(_init_resumable_session())

    async def _download_producer() -> None:
        nonlocal dl_bytes
        buf = bytearray()
        queued_bytes = 0
        async for piece in _iter_drive_download_stream(
            client,
            download_url,
            download_params,
            src_tm,
            src_limiter,
            eff_name,
            known_total_size,
            range_concurrency=range_concurrency,
            download_progress_cb=_on_dl_prog,
        ):
            buf.extend(piece)
            if known_total_size is None or known_total_size < RANGE_MIN_SIZE:
                cur_dl = queued_bytes + len(buf)
                if cur_dl > dl_bytes:
                    dl_bytes = cur_dl
                    _emit_stream_prog(False)
            while len(buf) > stream_chunk_size or (
                known_total_size is not None
                and len(buf) == stream_chunk_size
                and queued_bytes + len(buf) < known_total_size
            ):
                chunk = bytes(buf[:stream_chunk_size])
                del buf[:stream_chunk_size]
                queued_bytes += len(chunk)
                await chunk_queue.put((chunk, False))

        last_chunk = bytes(buf)
        buf.clear()
        await chunk_queue.put((last_chunk, True))
        await chunk_queue.put(None)

    async def _upload_consumer() -> tuple[int, Optional[dict[str, Any]]]:
        nonlocal ul_bytes
        upload_url = await init_task
        offset = 0
        result_data: Optional[dict[str, Any]] = None
        while True:
            item = await chunk_queue.get()
            if item is None:
                break
            chunk, is_final = item
            if result_data is not None:
                continue
            if is_final and offset == 0 and len(chunk) == 0:
                empty_resp = await client.put(
                    upload_url,
                    headers={
                        "Content-Length": "0",
                        "Content-Type": effective_mime,
                        **({"Authorization": f"Bearer {dst_tm.access_token}"} if dst_tm.access_token else {}),
                    },
                    content=b"",
                    timeout=_RANGE_READ_TIMEOUT,
                )
                if empty_resp.status_code not in (200, 201):
                    _raise_drive_http_error(empty_resp.status_code, empty_resp.text, file_name=eff_name)
                result_data = empty_resp.json()
                continue
            offset, maybe_done = await _put_resumable_chunk_bytes(
                client=client,
                upload_url=upload_url,
                chunk=chunk,
                start_offset=offset,
                total_size=known_total_size,
                is_final=is_final,
                effective_mime=effective_mime,
                dst_tm=dst_tm,
                dst_limiter=dst_limiter,
                file_name=eff_name,
            )
            ul_bytes = offset
            _emit_stream_prog(False)
            if maybe_done is not None:
                result_data = maybe_done
        return offset, result_data

    producer_task = asyncio.create_task(_download_producer())
    consumer_task = asyncio.create_task(_upload_consumer())
    try:
        done, pending = await asyncio.wait(
            {producer_task, consumer_task},
            return_when=asyncio.FIRST_EXCEPTION,
        )
        for finished in done:
            exc = finished.exception()
            if exc is not None:
                for p in pending:
                    p.cancel()
                if pending:
                    await asyncio.gather(*pending, return_exceptions=True)
                raise exc
        if pending:
            await asyncio.gather(*pending)
        offset, result_data = consumer_task.result()
    finally:
        for task in (producer_task, consumer_task, init_task):
            if not task.done():
                task.cancel()
        await asyncio.gather(producer_task, consumer_task, init_task, return_exceptions=True)

    if result_data is None:
        raise ValueError("Загрузка в Google Drive завершилась без подтверждения от сервера.")

    final_size = int(result_data.get("size") or offset)
    if progress_cb:
        progress_cb(final_size, final_size)
    return {
        "drive_file_id": result_data.get("id"),
        "name": result_data.get("name") or eff_name,
        "web_view_link": result_data.get("webViewLink"),
        "size": final_size,
    }


async def transfer_gdrive_to_gdrive(
    client: httpx.AsyncClient,
    items: list[dict[str, Any]],
    src_access_token: str,
    dst_access_token: str,
    *,
    src_token_manager: Optional[GDriveTokenManager] = None,
    dst_token_manager: Optional[GDriveTokenManager] = None,
    src_email: Optional[str] = None,
    dst_email: Optional[str] = None,
    dst_folder_id: Optional[str] = None,
    src_rate_limiter: Optional[_DriveRateLimiter] = None,
    dst_rate_limiter: Optional[_DriveRateLimiter] = None,
    progress_detail_cb: Optional[Callable[[int, int, int, int, int], None]] = None,
    skipped_cb: Optional[Callable[[int], None]] = None,
    concurrency: int = 5,
    stream_concurrency: int = 6,
    list_concurrency: int = 4,
) -> dict[str, Any]:
    """Гибридный перенос папок и файлов из одного Google Drive в другой (потоковый pipeline).

    Выдаёт временный reader-доступ к корневым элементам и ярлыкам папок, затем параллельно
    обходит папки, создаёт структуру у получателя, пропускает уже перенесённые дубликаты и
    запускает серверное копирование (files.copy) с конвейерным fallback на RAM-стриминг.
    """
    src_tm = _resolve_token_manager(src_access_token, src_token_manager)
    dst_tm = _resolve_token_manager(dst_access_token, dst_token_manager)
    src_limiter = src_rate_limiter or _DriveRateLimiter()
    dst_limiter = dst_rate_limiter or _DriveRateLimiter(min_write_interval=0.25)

    if not items:
        return {
            "files_done": 0,
            "total_files": 0,
            "files_failed": 0,
            "failed_files": [],
            "transferred_bytes": 0,
            "skipped_bytes": 0,
            "total_bytes": 0,
            "server_copied_files": 0,
            "streamed_files": 0,
            "root_drive_folder_id": dst_folder_id,
        }

    async def _fetch_meta(fid: str) -> dict[str, Any]:
        resp = await _drive_request_with_refresh(
            client,
            "GET",
            f"{GDRIVE_API_BASE}/files/{fid}",
            src_tm,
            rate_limiter=src_limiter,
            params={"fields": "id,name,mimeType,size,shortcutDetails", "supportsAllDrives": "true"},
        )
        if resp.status_code != 200:
            _raise_drive_http_error(resp.status_code, resp.text)
        return resp.json()

    # 1. Разрешаем только верхнеуровневые элементы, чтобы сразу выдать права и начать перенос.
    resolved_roots: list[dict[str, Any]] = []
    root_ids: list[str] = []
    seen_roots: set[str] = set()

    for raw_item in items:
        fid = str(raw_item.get("file_id") or raw_item.get("id") or "").strip()
        if not fid:
            continue
        item_name = str(raw_item.get("name") or "").strip()
        item_mime = str(raw_item.get("mime_type") or raw_item.get("mimeType") or "").strip()
        is_folder_hint = bool(raw_item.get("is_folder"))
        if not item_mime and is_folder_hint:
            item_mime = _DRIVE_FOLDER_MIME
        raw_size = raw_item.get("size")
        item_size = int(raw_size) if raw_size is not None and str(raw_size).isdigit() else None

        if not item_name or not item_mime or item_mime == GDRIVE_SHORTCUT_MIME or (not is_folder_hint and item_size is None):
            meta = await _fetch_meta(fid)
            if meta.get("mimeType") == GDRIVE_SHORTCUT_MIME:
                meta = await _resolve_gdrive_shortcut(client, meta, src_tm, src_limiter)
            fid = str(meta.get("id") or fid).strip()
            item_name = item_name or str(meta.get("name") or f"gdrive_{fid}").strip()
            item_mime = str(meta.get("mimeType") or item_mime or "application/octet-stream")
            if meta.get("size") is not None and str(meta.get("size")).isdigit():
                item_size = int(meta["size"])

        if fid not in seen_roots:
            seen_roots.add(fid)
            root_ids.append(fid)

        resolved_roots.append(
            {
                "file_id": fid,
                "name": item_name or f"gdrive_{fid}",
                "mime_type": item_mime or "application/octet-stream",
                "is_folder": (item_mime == _DRIVE_FOLDER_MIME or is_folder_hint),
                "size": item_size,
            }
        )

    if not resolved_roots:
        return {
            "files_done": 0,
            "total_files": 0,
            "files_failed": 0,
            "failed_files": [],
            "transferred_bytes": 0,
            "skipped_bytes": 0,
            "total_bytes": 0,
            "server_copied_files": 0,
            "streamed_files": 0,
            "root_drive_folder_id": dst_folder_id,
        }

    same_account = bool(src_email and dst_email and src_email.strip().lower() == dst_email.strip().lower())
    granted_perms: list[tuple[str, str]] = []
    server_copy_roots: set[str] = set()
    perm_grant_times: dict[str, float] = {}
    perm_attempted_roots: set[str] = set(root_ids)
    perm_grant_locks: dict[str, asyncio.Lock] = {}

    if same_account:
        server_copy_roots.update(root_ids)
    elif dst_email:
        perm_results = await asyncio.gather(
            *(_grant_temp_reader_permission(client, rid, dst_email, src_tm, src_limiter) for rid in root_ids)
        )
        now_ts = time.monotonic()
        for rid, perm_id in zip(root_ids, perm_results):
            if perm_id:
                granted_perms.append((rid, perm_id))
                server_copy_roots.add(rid)
                perm_grant_times[rid] = now_ts

    async def _ensure_shortcut_folder_perm(folder_id: str) -> None:
        if same_account or not dst_email or folder_id in perm_attempted_roots:
            return
        lock = perm_grant_locks.setdefault(folder_id, asyncio.Lock())
        async with lock:
            if folder_id in perm_attempted_roots:
                return
            perm_attempted_roots.add(folder_id)
            perm_id = await _grant_temp_reader_permission(client, folder_id, dst_email, src_tm, src_limiter)
            if perm_id:
                granted_perms.append((folder_id, perm_id))
                server_copy_roots.add(folder_id)
                perm_grant_times[folder_id] = time.monotonic()

    folder_resolver = _DriveFolderResolver(client, dst_tm, dst_limiter)
    list_sem = asyncio.Semaphore(max(1, list_concurrency))
    folder_sem = asyncio.Semaphore(max(1, min(2, concurrency)))
    copy_sem = asyncio.Semaphore(max(1, concurrency))
    stream_sem = asyncio.Semaphore(max(1, stream_concurrency))
    visited_folders: set[str] = set()
    first_root_drive_id: Optional[str] = None

    existing_files_cache: dict[str, dict[str, set[Optional[int]]]] = {}
    existing_files_locks: dict[str, asyncio.Lock] = {}

    async def _get_existing_files(parent_id: Optional[str]) -> dict[str, set[Optional[int]]]:
        eff_parent = (parent_id or "").strip() or "root"
        if eff_parent != "root" and eff_parent in folder_resolver._newly_created:
            return {}
        cached = existing_files_cache.get(eff_parent)
        if cached is not None:
            return cached
        lock = existing_files_locks.setdefault(eff_parent, asyncio.Lock())
        async with lock:
            cached = existing_files_cache.get(eff_parent)
            if cached is not None:
                return cached
            mapping: dict[str, set[Optional[int]]] = {}
            try:
                children = await _list_gdrive_folder_children(
                    client,
                    eff_parent,
                    dst_tm.access_token,
                    token_manager=dst_tm,
                    rate_limiter=dst_limiter,
                )
                for ch in children:
                    if ch.get("mimeType") == _DRIVE_FOLDER_MIME:
                        continue
                    cname = str(ch.get("name") or "").strip()
                    if not cname:
                        continue
                    csize = int(ch["size"]) if ch.get("size") is not None and str(ch.get("size")).isdigit() else None
                    mapping.setdefault(cname, set()).add(csize)
            except Exception as exc:
                logger.warning("Could not list existing files in target folder %s: %s", eff_parent, exc)
            existing_files_cache[eff_parent] = mapping
            return mapping

    total_files = 0
    total_bytes = 0
    completed_bytes = 0
    skipped_bytes = 0
    files_done = 0
    files_failed = 0
    failed_files: list[str] = []
    server_copied_files = 0
    streamed_files = 0
    active_bytes: dict[int, int] = {}
    last_emit = 0.0
    next_task_idx = 0
    transfer_tasks: list[asyncio.Task[None]] = []
    walk_tasks: set[asyncio.Task[None]] = set()

    consecutive_dst_quota_errors = 0
    first_quota_err_ts = 0.0
    quota_abort_exc: Optional[_DriveQuotaError] = None

    def _emit_progress(force: bool = False) -> None:
        nonlocal last_emit
        if not progress_detail_cb:
            return
        now = time.monotonic()
        if not force and (now - last_emit) < 0.25:
            return
        last_emit = now
        cur = completed_bytes + sum(active_bytes.values())
        eff_total = max(total_bytes, cur) if total_bytes > 0 else cur
        progress_detail_cb(cur, eff_total, files_done, total_files, files_failed)

    def _cancel_other_tasks() -> None:
        cur = asyncio.current_task()
        for t in (*transfer_tasks, *list(walk_tasks)):
            if t is not cur and not t.done():
                t.cancel()

    def _spawn_walk(coro: Awaitable[None]) -> asyncio.Task[None]:
        task = asyncio.create_task(coro)
        walk_tasks.add(task)
        task.add_done_callback(walk_tasks.discard)
        return task

    def _handle_dst_quota_error() -> None:
        nonlocal consecutive_dst_quota_errors, first_quota_err_ts, quota_abort_exc
        now_q = time.monotonic()
        if consecutive_dst_quota_errors == 0:
            first_quota_err_ts = now_q
        consecutive_dst_quota_errors += 1
        if (
            quota_abort_exc is None
            and consecutive_dst_quota_errors >= _QUOTA_CIRCUIT_MIN_ERRORS
            and (now_q - first_quota_err_ts) >= _QUOTA_CIRCUIT_MIN_ELAPSED_SEC
        ):
            quota_abort_exc = _DriveQuotaError(
                "Google Drive отклонил запись/копирование (исчерпан суточный лимит 750 ГБ/24 ч "
                "или квота аккаунта получателя). Уже перенесённые файлы сохранены — повторите "
                "перенос позже, дубликаты будут автоматически пропущены."
            )
            _cancel_other_tasks()

    async def _transfer_one(
        idx: int,
        fe: dict[str, Any],
        target_parent_id: Optional[str],
    ) -> None:
        nonlocal completed_bytes, skipped_bytes, files_done, files_failed
        nonlocal server_copied_files, streamed_files
        nonlocal consecutive_dst_quota_errors, first_quota_err_ts, quota_abort_exc
        fid = str(fe["file_id"])
        fname = str(fe["name"])
        fmime = str(fe.get("mime_type") or "application/octet-stream")
        fsize = fe.get("size")
        rel_dir = str(fe.get("rel_dir") or "")
        root_id = str(fe.get("root_item_id") or fid)
        was_shortcut = bool(fe.get("was_shortcut"))

        try:
            copied: Optional[dict[str, Any]] = None
            async with copy_sem:
                if quota_abort_exc is not None:
                    return
                existing_map = await _get_existing_files(target_parent_id)
                existing_sizes = existing_map.get(fname)
                if existing_sizes is not None and (fsize is None or fsize in existing_sizes):
                    done_size = int(fsize) if fsize is not None else 0
                    completed_bytes += max(0, done_size)
                    skipped_bytes += max(0, done_size)
                    files_done += 1
                    if skipped_cb is not None:
                        skipped_cb(skipped_bytes)
                    _emit_progress(False)
                    return

                if root_id in server_copy_roots:
                    use_consistency = (
                        not same_account
                        and not was_shortcut
                        and (time.monotonic() - perm_grant_times.get(root_id, 0.0)) < 20.0
                    )
                    copied = await _try_server_copy_file(
                        client=client,
                        src_file_id=fid,
                        file_name=fname,
                        target_parent_id=target_parent_id,
                        dst_tm=dst_tm,
                        dst_limiter=dst_limiter,
                        retry_consistency=use_consistency,
                    )

            if copied is not None:
                server_copied_files += 1
                done_size = int(fsize) if fsize is not None else int(copied.get("size") or 0)
            else:
                if quota_abort_exc is not None:
                    return

                def _on_ram_prog(done: int, tot: int) -> None:
                    if fsize is not None and tot > 0:
                        active_bytes[idx] = min(int(fsize), int(int(fsize) * (done / tot)))
                    else:
                        active_bytes[idx] = done
                    _emit_progress(False)

                async with stream_sem:
                    if quota_abort_exc is not None:
                        return
                    streamed = await _stream_gdrive_to_gdrive_ram(
                        client=client,
                        src_file_id=fid,
                        file_name=fname,
                        mime_type=fmime,
                        total_size=fsize,
                        target_parent_id=target_parent_id,
                        src_tm=src_tm,
                        dst_tm=dst_tm,
                        src_limiter=src_limiter,
                        dst_limiter=dst_limiter,
                        progress_cb=_on_ram_prog,
                        range_concurrency=RANGE_FOLDER_DOWNLOAD_CONCURRENCY,
                    )
                streamed_files += 1
                done_size = int(fsize) if fsize is not None else int(streamed.get("size") or 0)

            consecutive_dst_quota_errors = 0
            first_quota_err_ts = 0.0
            active_bytes.pop(idx, None)
            completed_bytes += max(0, done_size)
            files_done += 1
            _emit_progress(False)
        except asyncio.CancelledError:
            active_bytes.pop(idx, None)
            raise
        except Exception as exc:
            active_bytes.pop(idx, None)
            files_failed += 1
            if len(failed_files) < 50:
                display_path = f"{rel_dir}/{fname}" if rel_dir else fname
                failed_files.append(f"{display_path}: {exc}")
            logger.warning("GDrive->GDrive transfer item failed (%s): %s", fname, exc)
            if isinstance(exc, _DriveQuotaError):
                _handle_dst_quota_error()
            _emit_progress(False)

    def _schedule_file(fe: dict[str, Any], target_parent_id: Optional[str]) -> None:
        nonlocal next_task_idx, total_files, total_bytes
        if quota_abort_exc is not None:
            return
        idx = next_task_idx
        next_task_idx += 1
        total_files += 1
        if fe.get("size") is not None:
            total_bytes += max(0, int(fe["size"]))
        _emit_progress(False)
        transfer_tasks.append(asyncio.create_task(_transfer_one(idx, fe, target_parent_id)))

    def _record_walk_failure(display_path: str, exc: Exception) -> None:
        nonlocal total_files, files_failed
        total_files += 1
        files_failed += 1
        if len(failed_files) < 50:
            failed_files.append(f"{display_path}: {exc}")
        _emit_progress(False)

    async def _list_folder_safe(folder_id: str, rel_dir: str) -> tuple[Optional[list[dict[str, Any]]], Optional[Exception]]:
        try:
            async with list_sem:
                res = await _list_gdrive_folder_children(
                    client,
                    folder_id,
                    src_tm.access_token,
                    token_manager=src_tm,
                    folder_name=rel_dir.rsplit("/", 1)[-1],
                    rate_limiter=src_limiter,
                )
                return res, None
        except Exception as exc:
            return None, exc

    async def _ensure_folder_safe(rel_dir: str) -> tuple[Optional[str], Optional[Exception]]:
        try:
            async with folder_sem:
                if quota_abort_exc is not None:
                    return None, None
                res = await folder_resolver.ensure_path(dst_folder_id, rel_dir)
                return res, None
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            return None, exc

    async def _walk_folder(folder_id: str, rel_dir: str, root_item_id: str) -> None:
        nonlocal first_root_drive_id
        if quota_abort_exc is not None or folder_id in visited_folders:
            return
        visited_folders.add(folder_id)

        (target_parent_id, ensure_exc), (children, list_exc) = await asyncio.gather(
            _ensure_folder_safe(rel_dir),
            _list_folder_safe(folder_id, rel_dir),
        )
        if first_root_drive_id is None and rel_dir:
            top_dir = rel_dir.split("/", 1)[0]
            first_root_drive_id = folder_resolver._cache.get((dst_folder_id or "root", top_dir))

        if ensure_exc is not None:
            if _is_fatal_folder_error(ensure_exc):
                raise ensure_exc
            logger.warning("GDrive->GDrive folder creation failed (%s): %s", rel_dir or folder_id, ensure_exc)
            _record_walk_failure(rel_dir or folder_id, ensure_exc)
            if isinstance(ensure_exc, _DriveQuotaError):
                _handle_dst_quota_error()
            return
        if quota_abort_exc is not None:
            return

        if list_exc is not None:
            if _is_fatal_folder_error(list_exc):
                raise list_exc
            logger.warning("GDrive->GDrive folder listing failed (%s): %s", rel_dir or folder_id, list_exc)
            _record_walk_failure(rel_dir or folder_id, list_exc)
            return
        assert children is not None

        subtasks: list[asyncio.Task[None]] = []
        for child in children:
            if quota_abort_exc is not None:
                break
            child_name = str(child.get("name") or f"gdrive_{child.get('id')}").strip()
            eff = child
            was_shortcut = eff.get("mimeType") == GDRIVE_SHORTCUT_MIME
            if was_shortcut:
                try:
                    eff = await _resolve_gdrive_shortcut(client, eff, src_tm, src_limiter)
                except Exception as exc:
                    if _is_fatal_folder_error(exc):
                        raise
                    display_path = f"{rel_dir}/{child_name}" if rel_dir else child_name
                    logger.warning("GDrive->GDrive shortcut resolution failed (%s): %s", display_path, exc)
                    _record_walk_failure(display_path, exc)
                    continue
            eff_id = str(eff.get("id") or "").strip()
            if not eff_id:
                continue
            eff_mime = str(eff.get("mimeType") or "application/octet-stream")
            if eff_mime == _DRIVE_FOLDER_MIME:
                sub_rel = f"{rel_dir}/{child_name}" if rel_dir else child_name
                sub_root_id = root_item_id
                if was_shortcut:
                    sub_root_id = eff_id
                    if root_item_id in server_copy_roots:
                        await _ensure_shortcut_folder_perm(eff_id)
                subtasks.append(_spawn_walk(_walk_folder(eff_id, sub_rel, sub_root_id)))
            else:
                raw_size = eff.get("size")
                file_size = int(raw_size) if raw_size is not None and str(raw_size).isdigit() else None
                _schedule_file(
                    {
                        "file_id": eff_id,
                        "name": child_name or str(eff.get("name") or f"gdrive_{eff_id}").strip(),
                        "mime_type": eff_mime,
                        "size": file_size,
                        "rel_dir": rel_dir,
                        "root_item_id": root_item_id,
                        "was_shortcut": was_shortcut,
                    },
                    target_parent_id,
                )
        if subtasks and quota_abort_exc is None:
            sub_results = await asyncio.gather(*subtasks, return_exceptions=True)
            if quota_abort_exc is not None:
                return
            for res in sub_results:
                if isinstance(res, BaseException) and not isinstance(res, asyncio.CancelledError):
                    raise res
            if any(isinstance(res, asyncio.CancelledError) for res in sub_results):
                raise asyncio.CancelledError()

    async def _cleanup_permissions() -> None:
        if not granted_perms:
            return
        await asyncio.gather(
            *(
                _revoke_temp_permission(client, rid, pid, src_tm, src_limiter)
                for rid, pid in granted_perms
            ),
            return_exceptions=True,
        )

    try:
        _emit_progress(True)
        root_folder_tasks: list[asyncio.Task[None]] = []
        for root in resolved_roots:
            if root["is_folder"]:
                root_folder_tasks.append(_spawn_walk(_walk_folder(root["file_id"], root["name"], root["file_id"])))
            else:
                _schedule_file(
                    {
                        "file_id": root["file_id"],
                        "name": root["name"],
                        "mime_type": root["mime_type"],
                        "size": root["size"],
                        "rel_dir": "",
                        "root_item_id": root["file_id"],
                        "was_shortcut": False,
                    },
                    dst_folder_id,
                )
        if root_folder_tasks:
            walk_results = await asyncio.gather(*root_folder_tasks, return_exceptions=True)
            if quota_abort_exc is not None:
                raise quota_abort_exc
            for res in walk_results:
                if isinstance(res, BaseException) and not isinstance(res, asyncio.CancelledError):
                    raise res
            if any(isinstance(res, asyncio.CancelledError) for res in walk_results):
                raise asyncio.CancelledError()
        if transfer_tasks:
            results = await asyncio.gather(*transfer_tasks, return_exceptions=True)
            if quota_abort_exc is not None:
                raise quota_abort_exc
            for res in results:
                if isinstance(res, BaseException) and not isinstance(res, asyncio.CancelledError):
                    raise res
            if any(isinstance(res, asyncio.CancelledError) for res in results):
                raise asyncio.CancelledError()
        if quota_abort_exc is not None:
            raise quota_abort_exc
        _emit_progress(True)
    finally:
        pending_tasks = [t for t in (*list(walk_tasks), *transfer_tasks) if not t.done()]
        if pending_tasks:
            for t in pending_tasks:
                t.cancel()
            await asyncio.gather(*pending_tasks, return_exceptions=True)
        if granted_perms:
            cleanup_task = asyncio.ensure_future(_cleanup_permissions())
            cancelled_during_cleanup = False
            while not cleanup_task.done():
                try:
                    await asyncio.shield(cleanup_task)
                except asyncio.CancelledError:
                    cancelled_during_cleanup = True
                except BaseException:
                    break
            if cancelled_during_cleanup:
                raise asyncio.CancelledError()

    return {
        "files_done": files_done,
        "total_files": total_files,
        "files_failed": files_failed,
        "failed_files": failed_files,
        "transferred_bytes": completed_bytes,
        "skipped_bytes": skipped_bytes,
        "total_bytes": max(total_bytes, completed_bytes),
        "server_copied_files": server_copied_files,
        "streamed_files": streamed_files,
        "root_drive_folder_id": first_root_drive_id or dst_folder_id,
    }


def reencrypt_container_file(
    src_path: Path,
    source_password: str,
    dest_path: Path,
    target_key: bytes,
    target_salt_b64: str,
    target_iterations: int,
    target_epoch: Optional[str] = None,
    *,
    key_cache: Optional[dict[tuple[bytes, int], bytes]] = None,
    preserve_src: bool = False,
) -> bool:
    """Перешифровывает контейнер master-уровня с пароля источника на ключ целевого профиля.

    Возвращает True, если файл был перешифрован, или False (и просто переносит/копирует src -> dest),
    если у файла отдельный пароль (scope != 'master').
    """
    header = read_container_header(src_path)
    if (header.get("scope") or "master") != "master":
        _ensure_dir(dest_path.parent)
        if preserve_src:
            shutil.copyfile(str(src_path), str(dest_path))
        else:
            shutil.move(str(src_path), str(dest_path))
        return False

    src_salt = base64.b64decode(header["salt"], validate=True)
    src_iters = int(header.get("iterations") or 600_000)
    cache_key = (src_salt, src_iters)
    src_key = key_cache.get(cache_key) if key_cache is not None else None
    if src_key is None:
        src_key = hashlib.pbkdf2_hmac(
            "sha256",
            source_password.encode("utf-8"),
            src_salt,
            src_iters,
            dklen=32,
        )
        if key_cache is not None:
            key_cache[cache_key] = src_key

    temp_dir = dest_path.parent
    plain_path, header = stream_decrypt_container_to_temp(src_path, src_key, temp_dir)
    body_tmp = temp_dir / f".reenc_body_{secrets.token_hex(8)}.tmp"
    part_tmp = temp_dir / f".reenc_part_{secrets.token_hex(8)}.tmp"
    try:
        iv = secrets.token_bytes(12)
        orig_size = plain_path.stat().st_size
        use_v3 = orig_size > CHUNKED_THRESHOLD_BYTES
        if use_v3:
            aesgcm = AESGCM(target_key)
            chunk_idx = 0
            with open(plain_path, "rb", buffering=STREAM_CHUNK_SIZE) as pin, open(
                body_tmp, "wb", buffering=STREAM_CHUNK_SIZE
            ) as bout:
                pending_block = pin.read(V3_CHUNK_SIZE)
                if not pending_block:
                    _encrypt_v3_chunk_to_handle(aesgcm, iv, 0, b"", True, bout)
                else:
                    while True:
                        next_block = pin.read(V3_CHUNK_SIZE)
                        is_last = not next_block
                        _encrypt_v3_chunk_to_handle(aesgcm, iv, chunk_idx, pending_block, is_last, bout)
                        if is_last:
                            break
                        chunk_idx += 1
                        pending_block = next_block
        else:
            encryptor = Cipher(algorithms.AES(target_key), modes.GCM(iv)).encryptor()
            with open(plain_path, "rb", buffering=STREAM_CHUNK_SIZE) as pin, open(
                body_tmp, "wb", buffering=STREAM_CHUNK_SIZE
            ) as bout:
                while True:
                    chunk = pin.read(STREAM_CHUNK_SIZE)
                    if not chunk:
                        break
                    _encrypt_and_write_chunk(encryptor, bout, chunk)
                _finalize_cipher_to_handle(encryptor, bout)

        header_bytes = _build_container_header_bytes(
            iterations=target_iterations,
            salt_b64=target_salt_b64,
            iv=iv,
            original_name=str(header.get("originalName") or dest_path.stem),
            original_type=str(header.get("originalType") or "application/octet-stream"),
            original_size=orig_size,
            scope="master",
            epoch=target_epoch,
            version=3 if use_v3 else CONTAINER_VERSION,
        )
        _finalize_part_from_body(body_tmp, part_tmp, header_bytes)
        _ensure_dir(dest_path.parent)
        os.replace(part_tmp, dest_path)
        if not preserve_src:
            try:
                src_path.unlink(missing_ok=True)
            except OSError:
                pass
        return True
    finally:
        for tmp in (plain_path, body_tmp, part_tmp):
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
