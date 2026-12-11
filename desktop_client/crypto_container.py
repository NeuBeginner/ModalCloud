"""Криптография контейнеров ModalCloud (совместимость 1-в-1 с src/crypto.js).

Формат контейнера MODALCLOUD v2 (бинарный, без перерасхода Base64):
- KDF: PBKDF2-SHA-256 (600 000 итераций, соль 16 байт)
- Шифр: AES-256-GCM (IV 12 байт, тег аутентификации 128 бит в конце шифротекста)
- Структура: однострочный UTF-8 JSON-заголовок + байт '\n' (0x0A) + сырые байты шифротекста.
  Заголовок остаётся в первых байтах файла, чтобы сервер проверял его без чтения всего файла.

Формат MODALCLOUD v1 (устаревший JSON с base64-полем ciphertext) полностью поддерживается
при расшифровке для обратной совместимости с ранее загруженными файлами.
"""

from __future__ import annotations

import base64
import hashlib
import json
import mimetypes
import os
import re
import secrets
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = "MODALCLOUD"
VERSION = 2
SUPPORTED_VERSIONS = (1, 2, 3)
CIPHER = "AES-256-GCM"
KDF = "PBKDF2-SHA-256"
ITERATIONS = 600_000
MIN_ITERATIONS = 100_000
MAX_ITERATIONS = 2_000_000
SALT_BYTES = 16
IV_BYTES = 12

_WINDOWS_RESERVED = {
    "CON", "PRN", "AUX", "NUL",
    *{f"COM{i}" for i in range(1, 10)},
    *{f"LPT{i}" for i in range(1, 10)},
}


@dataclass(slots=True)
class DecryptedContainer:
    """Результат расшифровки контейнера MODALCLOUD."""

    data: bytes
    name: str
    original_name: str
    original_type: str
    original_size: int
    is_folder: bool
    folder_name: Optional[str]
    file_count: int
    scope: Optional[str]
    epoch: Optional[str]


def derive_encryption_key(password: str, salt: bytes, iterations: int = ITERATIONS) -> bytes:
    """Выводит 256-битный ключ AES-GCM из пароля через PBKDF2-SHA-256."""
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations, 32)


def safe_windows_filename(name: str, fallback: str = "decrypted-file") -> str:
    """Очищает имя файла от символов, недопустимых в Windows и путях."""
    cleaned = re.sub(r'[\\/:*?"<>|\x00-\x1f]', "_", str(name or ""))
    cleaned = cleaned.rstrip(". ").strip()
    if not cleaned or cleaned in {".", ".."}:
        return fallback
    stem = cleaned.split(".")[0].upper()
    if stem in _WINDOWS_RESERVED:
        cleaned = f"_{cleaned}"
    return cleaned[:240]


def normalize_rel_path(rel_path: str) -> str:
    """Приводит относительный путь к каноническому виду с прямыми слэшами."""
    raw = str(rel_path or "").replace("\\", "/")
    parts = [p.strip() for p in raw.split("/") if p.strip() and p.strip() not in {".", ".."}]
    return "/".join(parts)


def _truncate_utf8_bytes(text: str, max_bytes: int) -> str:
    """Обрезает строку так, чтобы её UTF-8 представление не превышало max_bytes байт."""
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    return encoded[:max_bytes].decode("utf-8", errors="ignore")


def sanitize_cloud_segment(name: str) -> str:
    """Повторяет правила sanitize_filename из modal_app.py (до 200 байт UTF-8)."""
    base = str(name or "").replace("\\", "/").split("/")[-1]
    clean = "".join(c for c in base if c.isalnum() or c in "._- ")
    clean = clean.strip(". ")
    suffix = ".modalcloud"
    if clean.lower().endswith(suffix) and len(clean) > len(suffix):
        stem = clean[: -len(suffix)].rstrip(". ")
        stem = _truncate_utf8_bytes(stem, 200 - len(suffix)).rstrip(". ") or "vault_file"
        return f"{stem}{clean[-len(suffix):]}"
    return _truncate_utf8_bytes(clean, 200).rstrip(". ")


def container_name_for(filename: str) -> str:
    """Формирует имя зашифрованного контейнера на сервере (.modalcloud, до 200 байт UTF-8)."""
    clean = sanitize_cloud_segment(filename) or "vault_file"
    suffix = ".modalcloud"
    max_stem_bytes = 200 - len(suffix.encode("utf-8"))
    if clean.lower().endswith(suffix) and len(clean) > len(suffix):
        stem = clean[: -len(suffix)].rstrip(". ")
        stem = _truncate_utf8_bytes(stem, max_stem_bytes).rstrip(". ") or "vault_file"
        return f"{stem}{suffix}"
    clean = _truncate_utf8_bytes(clean, max_stem_bytes).rstrip(". ") or "vault_file"
    return f"{clean}{suffix}"


def strip_container_suffix(cloud_name: str) -> str:
    """Убирает расширение .modalcloud, если оно есть."""
    if cloud_name.lower().endswith(".modalcloud") and len(cloud_name) > len(".modalcloud"):
        return cloud_name[: -len(".modalcloud")]
    return cloud_name


def predict_cloud_path(rel_path: str, cloud_base: str = "") -> str:
    """Предсказывает облачный путь контейнера для локального файла."""
    norm_rel = normalize_rel_path(rel_path)
    if not norm_rel:
        raise ValueError("Путь файла не может быть пустым.")
    parts = norm_rel.split("/")
    filename = parts.pop()
    dirs = [sanitize_cloud_segment(seg) for seg in parts]
    dirs = [seg for seg in dirs if seg]
    base = normalize_rel_path(cloud_base)
    prefix_parts = ([base] if base else []) + dirs
    prefix = "/".join(prefix_parts)
    cname = container_name_for(filename)
    return f"{prefix}/{cname}" if prefix else cname


def predict_cloud_folder_path(rel_path: str, cloud_base: str = "") -> str:
    """Предсказывает облачный путь папки для локальной папки."""
    norm_rel = normalize_rel_path(rel_path)
    base = normalize_rel_path(cloud_base)
    dirs = [sanitize_cloud_segment(seg) for seg in norm_rel.split("/") if seg]
    dirs = [seg for seg in dirs if seg]
    all_parts = ([base] if base else []) + dirs
    return "/".join(all_parts)


def encrypt_bytes(
    plaintext: bytes,
    password: str,
    *,
    original_name: str = "file",
    original_type: Optional[str] = None,
    scope: str = "master",
    epoch: Optional[str] = None,
    iterations: int = ITERATIONS,
) -> bytes:
    """Шифрует байты файла в бинарный контейнер MODALCLOUD v2 (без Base64-оверхеда)."""
    if not password or not isinstance(password, str):
        raise ValueError("Требуется мастер-пароль для шифрования.")

    mime = original_type or mimetypes.guess_type(original_name)[0] or "application/octet-stream"
    salt = secrets.token_bytes(SALT_BYTES)
    iv = secrets.token_bytes(IV_BYTES)
    key = derive_encryption_key(password, salt, iterations)
    ciphertext = AESGCM(key).encrypt(iv, plaintext, None)

    # Однострочный JSON-заголовок (без неэкранированных '\n') + '\n' + сырой шифротекст.
    # Сервер проверяет заголовок в первых 64 КБ файла, а Base64-перерасход +33% полностью устранён.
    header: dict[str, Any] = {
        "format": MAGIC,
        "version": VERSION,
        "cipher": CIPHER,
        "kdf": KDF,
        "iterations": iterations,
        "salt": base64.b64encode(salt).decode("ascii"),
        "iv": base64.b64encode(iv).decode("ascii"),
        "originalName": original_name,
        "originalType": mime,
        "originalSize": len(plaintext),
        "isFolder": False,
        "folderName": None,
        "fileCount": 1,
        "filesList": None,
        "scope": scope,
        "epoch": epoch,
    }
    header_bytes = json.dumps(header, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return header_bytes + b"\n" + ciphertext


def _split_container(raw_container: bytes) -> tuple[dict[str, Any], Optional[bytes]]:
    """Разбирает заголовок контейнера v2 (JSON + '\\n' + raw) или v1 (цельный JSON)."""
    nl = raw_container.find(b"\n")
    if nl > 1 and raw_container[nl - 1 : nl] == b"}":
        try:
            header = json.loads(raw_container[:nl].decode("utf-8"))
        except Exception:
            header = None
        if isinstance(header, dict) and header.get("version") in (2, 3):
            return header, raw_container[nl + 1 :]

    try:
        envelope = json.loads(raw_container.decode("utf-8"))
    except Exception as exc:
        raise ValueError("Файл не является корректным JSON-контейнером ModalCloud.") from exc

    if not isinstance(envelope, dict):
        raise ValueError("Некорректная структура контейнера.")
    return envelope, None


def decrypt_container(raw_container: bytes, password: str) -> DecryptedContainer:
    """Проверяет и расшифровывает контейнер MODALCLOUD v1 (JSON) или v2 (бинарный)."""
    if not password or not isinstance(password, str):
        raise ValueError("Требуется пароль для расшифровки.")

    envelope, raw_ciphertext = _split_container(raw_container)

    if envelope.get("format") != MAGIC:
        raise ValueError(f"Неизвестный формат файла: ожидался {MAGIC}.")
    version = envelope.get("version")
    if version not in SUPPORTED_VERSIONS:
        raise ValueError(f"Неподдерживаемая версия контейнера: v{version}.")
    if envelope.get("cipher") != CIPHER:
        raise ValueError(f"Неподдерживаемый алгоритм шифрования: {envelope.get('cipher')}.")
    if envelope.get("kdf") != KDF:
        raise ValueError(f"Неподдерживаемый KDF: {envelope.get('kdf')}.")

    iterations = envelope.get("iterations")
    if not isinstance(iterations, int) or isinstance(iterations, bool) or not (MIN_ITERATIONS <= iterations <= MAX_ITERATIONS):
        raise ValueError(f"Недопустимое число итераций PBKDF2: {iterations}.")

    try:
        salt = base64.b64decode(envelope.get("salt") or "", validate=True)
        iv = base64.b64decode(envelope.get("iv") or "", validate=True)
    except Exception as exc:
        raise ValueError("Контейнер содержит повреждённые base64-поля.") from exc

    if version in (2, 3):
        if raw_ciphertext is None or len(raw_ciphertext) < (20 if version == 3 else 16):
            raise ValueError(f"Контейнер v{version} не содержит корректный бинарный шифротекст.")
        ciphertext = raw_ciphertext
    else:
        try:
            ciphertext = base64.b64decode(envelope.get("ciphertext") or "", validate=True)
        except Exception as exc:
            raise ValueError("Контейнер содержит повреждённые base64-поля.") from exc

    if len(salt) != SALT_BYTES:
        raise ValueError(f"Некорректная длина соли: {len(salt)} байт.")
    if len(iv) != IV_BYTES:
        raise ValueError(f"Некорректная длина IV: {len(iv)} байт.")

    key = derive_encryption_key(password, salt, iterations)
    aesgcm = AESGCM(key)
    try:
        if version == 3:
            plain_parts: list[bytes] = []
            offset = 0
            total_len = len(ciphertext)
            chunk_idx = 0
            saw_last = False
            while offset < total_len:
                if total_len - offset < 4:
                    raise ValueError("Повреждённый заголовок сегмента в контейнере v3.")
                (ct_len,) = struct.unpack_from(">I", ciphertext, offset)
                offset += 4
                if ct_len < 16 or offset + ct_len > total_len:
                    raise ValueError("Повреждённый размер сегмента в контейнере v3.")
                seg_ct = ciphertext[offset : offset + ct_len]
                offset += ct_len
                is_last = offset == total_len
                tail = (int.from_bytes(iv[4:12], "big") ^ chunk_idx) & 0xFFFFFFFFFFFFFFFF
                seg_iv = iv[:4] + tail.to_bytes(8, "big")
                aad = struct.pack(">QB", chunk_idx, 1 if is_last else 0)
                plain_parts.append(aesgcm.decrypt(seg_iv, seg_ct, aad))
                if is_last:
                    saw_last = True
                chunk_idx += 1
            if not saw_last:
                raise ValueError("Контейнер v3 оборван до завершающего сегмента.")
            plaintext = b"".join(plain_parts)
        else:
            plaintext = aesgcm.decrypt(iv, ciphertext, None)
    except InvalidTag as exc:
        raise ValueError("Не удалось расшифровать контейнер: неверный пароль или повреждённые данные.") from exc

    original_name = str(envelope.get("originalName") or "file")
    return DecryptedContainer(
        data=plaintext,
        name=safe_windows_filename(original_name),
        original_name=original_name,
        original_type=str(envelope.get("originalType") or "application/octet-stream"),
        original_size=int(envelope.get("originalSize") if envelope.get("originalSize") is not None else len(plaintext)),
        is_folder=bool(envelope.get("isFolder")),
        folder_name=envelope.get("folderName"),
        file_count=int(envelope.get("fileCount") or 1),
        scope=envelope.get("scope"),
        epoch=envelope.get("epoch"),
    )


def compute_file_sha256(path: Path, chunk_size: int = 4 * 1024 * 1024) -> str:
    """Вычисляет SHA-256 локального файла в hex без загрузки всего файла в память."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def compute_bytes_sha256(data: bytes) -> str:
    """Вычисляет SHA-256 массива байт в hex."""
    return hashlib.sha256(data).hexdigest()
