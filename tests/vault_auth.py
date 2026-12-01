"""Вспомогательные функции для тестов ModalCloud: подпись запросов мастер-паролем.

Клиент в браузере выводит из мастер-пароля ключ PBKDF2-SHA-256 и подписывает
каждый запрос HMAC-SHA-256. Тесты повторяют ровно эту схему.

Протокол подписи v2 (метка "modalcloud-auth-v2"):

    подпись  = HMAC-SHA-256(ключ, "метка:время:nonce:МЕТОД:путь")
    заголовок = "ModalCloud v2:<время>:<nonce>:<подпись>"

- nonce одноразовый: сервер помнит использованные значения и отклоняет
  повтор перехваченной подписи (защита от replay);
- подпись привязана к HTTP-методу и пути (без query-строки);
- окно расхождения часов клиента и сервера — 60 секунд.
"""

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path
from urllib.parse import urlsplit

AUTH_LABEL = "modalcloud-auth-v2"
AUTH_VERSION = "v2"
AUTH_SCHEME = "ModalCloud"
AUTH_ITERATIONS = 600_000
AUTH_NONCE_BYTES = 16
TEST_PASSWORD = "test-master-password"


def derive_key(password: str, salt: bytes) -> bytes:
    """PBKDF2-SHA-256 → 32 байта ключа (как в браузере)."""
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, AUTH_ITERATIONS, 32)


def request_path(url: str) -> str:
    """Путь запроса без query-строки — именно он входит в подпись.

    Точки-сегменты («.», «..») убираются так же, как это делают браузер
    и HTTP-клиент: подписывается тот путь, который реально уйдёт в сеть.
    """
    parts = urlsplit(str(url or "/"))
    segments: list[str] = []
    for segment in (parts.path or "/").split("/"):
        if segment == ".":
            continue
        if segment == "..":
            if segments:
                segments.pop()
            continue
        segments.append(segment)
    normalized = "/".join(segments)
    if not normalized.startswith("/"):
        normalized = "/" + normalized
    return normalized or "/"


def new_nonce() -> str:
    """Случайный одноразовый nonce: 16 байт в hex."""
    return secrets.token_hex(AUTH_NONCE_BYTES)


def sign(key: bytes, timestamp: int, nonce: str, method: str = "GET", path: str = "/") -> str:
    """Подпись запроса: HMAC-SHA-256(key, метка:время:nonce:метод:путь)."""
    message = f"{AUTH_LABEL}:{timestamp}:{nonce}:{str(method).upper()}:{path}".encode("utf-8")
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def auth_header(
    key: bytes,
    timestamp: int,
    nonce: str,
    method: str = "GET",
    path: str = "/",
) -> str:
    """Значение заголовка Authorization для подписанного запроса."""
    signature = sign(key, timestamp, nonce, method, path)
    return f"{AUTH_SCHEME} {AUTH_VERSION}:{timestamp}:{nonce}:{signature}"


def read_setup_code(vault_dir: str) -> str:
    """Читает код первичной настройки из служебного каталога тома."""
    path = Path(vault_dir) / ".meta" / "setup.json"
    return str(json.loads(path.read_text(encoding="utf-8"))["code"])


def init_vault(client, vault_dir: str, password: str = TEST_PASSWORD) -> bytes:
    """Проходит первичную настройку хранилища и возвращает ключ подписи."""
    status = client.get("/api/auth/status")
    assert status.status_code == 200, status.text
    salt = os.urandom(16)
    key = derive_key(password, salt)
    response = client.post(
        "/api/auth/init",
        json={
            "salt": base64.b64encode(salt).decode(),
            "key": base64.b64encode(key).decode(),
            "setup_code": read_setup_code(vault_dir),
        },
    )
    assert response.status_code == 200, response.text
    return key


class SignedClient:
    """Обёртка над TestClient: подписывает каждый запрос мастер-паролем."""

    def __init__(self, client, key: bytes):
        self.client = client
        self.key = key

    def _request(self, method: str, url: str, **kwargs):
        headers = dict(kwargs.pop("headers", None) or {})
        return self.request_with(method, url, headers=headers, **kwargs)

    def request_with(
        self,
        method: str,
        url: str,
        headers=None,
        timestamp=None,
        nonce=None,
        key=None,
        **kwargs,
    ):
        """Подписанный запрос с возможностью подставить своё время и nonce.

        Нужен для проверок anti-replay: один и тот же nonce должен
        отклоняться при повторном использовании.
        """
        stamp = int(time.time()) if timestamp is None else int(timestamp)
        value = new_nonce() if nonce is None else nonce
        final = dict(headers or {})
        final["Authorization"] = auth_header(
            key if key is not None else self.key,
            stamp,
            value,
            method,
            request_path(url),
        )
        return self.client.request(method, url, headers=final, **kwargs)

    def get(self, url, **kwargs):
        return self._request("GET", url, **kwargs)

    def post(self, url, **kwargs):
        return self._request("POST", url, **kwargs)

    def put(self, url, **kwargs):
        return self._request("PUT", url, **kwargs)

    def delete(self, url, **kwargs):
        return self._request("DELETE", url, **kwargs)


def make_container(
    format_marker: str = "MODALCLOUD",
    version: int = 1,
    payload: bytes = b"",
    scope: str | None = None,
    epoch: str | None = None,
    original_name: str = "secret.txt",
) -> bytes:
    """Готовый зашифрованный контейнер MODALCLOUD для загрузки в хранилище.

    Поля scope/epoch помечают, в какой эпохе ключа создан контейнер:
    мастер-парольная миграция перешифровывает только scope="master".
    """
    body = {
        "format": format_marker,
        "version": version,
        "cipher": "AES-256-GCM",
        "kdf": "PBKDF2-SHA-256",
        "iterations": 600000,
        "salt": "c2FsdHNhbHRzYWx0c2FsdA==",
        "iv": "aXZpdml2aXZpdml2aXY=",
        "originalName": original_name,
        "originalType": "text/plain",
        "originalSize": 6,
    }
    if scope is not None:
        body["scope"] = scope
    if epoch is not None:
        body["epoch"] = epoch
    body["ciphertext"] = base64.b64encode(payload).decode()
    return json.dumps(body).encode("utf-8")
