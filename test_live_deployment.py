"""Живой smoke-тест развёрнутого приложения ModalCloud.

По умолчанию пропускается — тест ходит в публичное хранилище. Запуск:

    $env:MODALCLOUD_LIVE='1'
    $env:MODALCLOUD_TEST_PASSWORD='<мастер-пароль>'
    python -m pytest test_live_deployment.py -q

Если хранилище ещё не настроено, добавьте MODALCLOUD_SETUP_CODE из логов
приложения (`modal app logs <app_id>`) — тест выполнит первичную настройку.
"""

import base64
import json
import os
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent / "tests"))
from vault_auth import derive_key, make_container, sign  # noqa: E402

BASE_URL = os.environ.get(
    "MODALCLOUD_BASE_URL", "https://usgoogl20266--modalcloud-web.us-east.modal.run"
)
LIVE = os.environ.get("MODALCLOUD_LIVE") == "1"

pytestmark = pytest.mark.skipif(
    not LIVE, reason="Живой тест: задайте MODALCLOUD_LIVE=1 и MODALCLOUD_TEST_PASSWORD"
)


def call(method, path, body=None, headers=None, key=None):
    """HTTP-вызов к развёрнутому приложению с подписью мастер-пароля."""
    request_headers = dict(headers or {})
    if key is not None:
        timestamp = int(time.time())
        request_headers["Authorization"] = f"ModalCloud {timestamp}:{sign(key, timestamp)}"

    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        request_headers["Content-Type"] = "application/json"

    request = urllib.request.Request(
        f"{BASE_URL}{path}", data=data, headers=request_headers, method=method
    )
    with urllib.request.urlopen(request, timeout=120) as response:
        return response.status, response.read()


def upload_multipart(file_name: str, payload: bytes, key: bytes):
    """Загрузка контейнера через multipart/form-data."""
    timestamp = int(time.time())
    boundary = "----ModalCloudTest" + uuid.uuid4().hex
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{file_name}"\r\n'
        "Content-Type: application/vnd.modalcloud.encrypted+json\r\n\r\n"
    ).encode("utf-8") + payload + f"\r\n--{boundary}--\r\n".encode("utf-8")

    request = urllib.request.Request(
        f"{BASE_URL}/api/upload",
        data=body,
        headers={
            "Content-Type": f"multipart/form-data; boundary={boundary}",
            "Authorization": f"ModalCloud {timestamp}:{sign(key, timestamp)}",
        },
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=120) as response:
        return response.status, response.read()


@pytest.fixture(scope="module")
def live_key():
    """Ключ подписи для живого хранилища: вход по паролю или первичная настройка."""
    status, raw = call("GET", "/api/auth/status")
    assert status == 200, raw
    info = json.loads(raw)

    password = os.environ.get("MODALCLOUD_TEST_PASSWORD")
    setup_code = os.environ.get("MODALCLOUD_SETUP_CODE")

    if not info.get("initialized"):
        assert password, "Для первичной настройки задайте MODALCLOUD_TEST_PASSWORD"
        assert setup_code, "Для первичной настройки задайте MODALCLOUD_SETUP_CODE"
        salt = os.urandom(16)
        key = derive_key(password, salt)
        status, raw = call(
            "POST",
            "/api/auth/init",
            {
                "salt": base64.b64encode(salt).decode(),
                "key": base64.b64encode(key).decode(),
                "setup_code": setup_code,
            },
        )
        assert status == 200, raw
        return key

    assert password, "Задайте MODALCLOUD_TEST_PASSWORD для входа в живое хранилище"
    return derive_key(password, base64.b64decode(info["salt"]))


def test_live_health_is_public():
    status, raw = call("GET", "/api/health")
    assert status == 200
    assert json.loads(raw)["status"] == "ok"


def test_live_storage_requires_signature():
    request = urllib.request.Request(f"{BASE_URL}/api/files", method="GET")
    with pytest.raises(urllib.error.HTTPError) as error:
        urllib.request.urlopen(request, timeout=60)
    assert error.value.code == 401


def test_live_full_cycle(live_key):
    payload = make_container(payload=b"live smoke test payload")
    file_name = f"live_test_{uuid.uuid4().hex[:8]}.modalcloud"

    status, raw = upload_multipart(file_name, payload, live_key)
    assert status == 200, raw
    assert json.loads(raw)["name"] == file_name

    status, raw = call("GET", "/api/files", key=live_key)
    assert status == 200
    listing = json.loads(raw)
    assert any(item["name"] == file_name for item in listing["files"])

    status, raw = call("GET", f"/api/download/{file_name}", key=live_key)
    assert status == 200
    assert raw == payload

    status, raw = call("DELETE", f"/api/files/{file_name}", key=live_key)
    assert status == 200
    assert json.loads(raw)["ok"] is True

    request = urllib.request.Request(
        f"{BASE_URL}/api/download/{file_name}",
        headers={
            "Authorization": f"ModalCloud {int(time.time())}:{sign(live_key, int(time.time()))}"
        },
        method="GET",
    )
    with pytest.raises(urllib.error.HTTPError) as error:
        urllib.request.urlopen(request, timeout=60)
    assert error.value.code == 404
