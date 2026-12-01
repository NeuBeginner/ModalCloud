"""Живая проверка работы с папками в развёрнутом ModalCloud.

По умолчанию пропускается — тест ходит в боевое хранилище. Запуск:

    $env:MODALCLOUD_LIVE='1'
    $env:MODALCLOUD_TEST_PASSWORD='<мастер-пароль>'
    python -m pytest tests/test_live_folders.py -q

Тест намеренно НЕ выполняет первичную настройку: код настройки одноразовый,
и расходовать его тестовым паролем нельзя — мастер-пароль выбирает владелец.
Если хранилище ещё не настроено, тест пропускается с пояснением.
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

sys.path.insert(0, str(Path(__file__).resolve().parent))
from vault_auth import derive_key, make_container, sign  # noqa: E402

BASE_URL = os.environ.get(
    "MODALCLOUD_BASE_URL", "https://usgoogl20266--modalcloud-web.us-east.modal.run"
)
LIVE = os.environ.get("MODALCLOUD_LIVE") == "1"

pytestmark = pytest.mark.skipif(
    not LIVE, reason="Живой тест: задайте MODALCLOUD_LIVE=1 и MODALCLOUD_TEST_PASSWORD"
)


def call(method, path, body=None, key=None):
    """HTTP-вызов с подписью мастер-пароля (как это делает браузер)."""
    headers = {}
    if key is not None:
        timestamp = int(time.time())
        headers["Authorization"] = f"ModalCloud {timestamp}:{sign(key, timestamp)}"

    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"

    request = urllib.request.Request(
        f"{BASE_URL}{path}", data=data, headers=headers, method=method
    )
    with urllib.request.urlopen(request, timeout=120) as response:
        return response.status, response.read()


def upload_multipart(file_name, folder, payload, key):
    """Загрузка контейнера в папку через multipart/form-data."""
    timestamp = int(time.time())
    boundary = "----ModalCloudTest" + uuid.uuid4().hex
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="folder"\r\n\r\n{folder}\r\n'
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
    """Ключ подписи живого хранилища (без первичной настройки)."""
    status, raw = call("GET", "/api/auth/status")
    assert status == 200, raw
    info = json.loads(raw)
    if not info.get("initialized"):
        pytest.skip(
            "Живое хранилище ещё не настроено владельцем — тест не расходует "
            "одноразовый код настройки"
        )

    password = os.environ.get("MODALCLOUD_TEST_PASSWORD")
    assert password, "Задайте MODALCLOUD_TEST_PASSWORD для входа в живое хранилище"
    return derive_key(password, base64.b64decode(info["salt"]))


def test_live_index_is_public():
    request = urllib.request.Request(BASE_URL)
    with urllib.request.urlopen(request, timeout=60) as response:
        html = response.read().decode("utf-8")
    assert '<div id="root">' in html


def test_live_folders_require_signature():
    request = urllib.request.Request(f"{BASE_URL}/api/folders", method="GET")
    with pytest.raises(urllib.error.HTTPError) as error:
        urllib.request.urlopen(request, timeout=60)
    assert error.value.code == 401


def test_live_folder_flow(live_key):
    """Создание папок, загрузка контейнера, перенос и уборка."""
    parent = f"Folder_{uuid.uuid4().hex[:6]}"
    child = "Sub1"
    file_name = f"live_folder_{uuid.uuid4().hex[:6]}.modalcloud"

    status, raw = call("GET", "/api/folders", key=live_key)
    assert status == 200
    assert "folders" in json.loads(raw)

    status, raw = call(
        "POST", "/api/folders", {"name": parent, "path": ""}, key=live_key
    )
    assert status == 200, raw
    created = json.loads(raw)
    assert created["ok"] is True
    assert created["path"] == parent

    status, raw = call(
        "POST", "/api/folders", {"name": child, "path": parent}, key=live_key
    )
    assert status == 200, raw
    assert json.loads(raw)["path"] == f"{parent}/{child}"

    payload = make_container(payload=b"live folder flow payload")
    status, raw = upload_multipart(file_name, f"{parent}/{child}", payload, live_key)
    assert status == 200, raw
    uploaded = json.loads(raw)
    assert uploaded["path"] == f"{parent}/{child}/{file_name}"

    status, raw = call(
        "POST",
        "/api/move",
        {"source": f"{parent}/{child}/{file_name}", "destination": parent},
        key=live_key,
    )
    assert status == 200, raw
    assert json.loads(raw)["destination"] == f"{parent}/{file_name}"

    status, raw = call(
        "POST",
        "/api/move",
        {"source": f"{parent}/{child}", "destination": ""},
        key=live_key,
    )
    assert status == 200, raw
    assert json.loads(raw)["destination"] == child

    # Уборка: файл, родительская папка и перенесённая подпапка.
    status, _ = call(
        "DELETE", f"/api/files/{parent}/{file_name}", key=live_key
    )
    assert status == 200
    status, _ = call("DELETE", f"/api/folders/{parent}?recursive=true", key=live_key)
    assert status == 200
    status, _ = call("DELETE", f"/api/folders/{child}?recursive=true", key=live_key)
    assert status == 200
