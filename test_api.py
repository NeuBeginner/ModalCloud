"""Дымовой тест API ModalCloud (локальный, без сети).

Полный набор тестов бэкенда лежит в tests/test_api_backend.py.
"""

import sys
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parents[0]
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(PROJECT_ROOT / "tests"))

import modal_app  # noqa: E402
from vault_auth import SignedClient, init_vault, make_container  # noqa: E402


class FakeVolume:
    """Заглушка Modal Volume: вне контейнера коммитить нечего."""

    def commit(self) -> None:
        return None

    def reload(self) -> None:
        return None


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(modal_app, "VAULT_DIR", str(tmp_path / "vault"))
    monkeypatch.setattr(modal_app, "volume", FakeVolume())
    modal_app._auth_cache["data"] = None
    modal_app._auth_cache["ts"] = 0.0
    raw = TestClient(modal_app.api)
    return SignedClient(raw, init_vault(raw, str(tmp_path / "vault")))


def test_health(client):
    res = client.get("/api/health")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "ok"
    assert data["app"] == "ModalCloud Vault"


def test_empty_files_list(client):
    res = client.get("/api/files")
    assert res.status_code == 200
    assert isinstance(res.json().get("files"), list)


def test_upload_and_download_flow(client):
    payload = make_container(payload=b"test")

    res = client.post(
        "/api/upload",
        files={"file": ("my_vault_doc.modalcloud", payload, "application/vnd.modalcloud.encrypted+json")},
    )
    assert res.status_code == 200
    up_data = res.json()
    assert up_data["ok"] is True
    assert up_data["name"] == "my_vault_doc.modalcloud"
    assert up_data["size"] == len(payload)

    res = client.get("/api/files")
    assert res.status_code == 200
    assert any(f["name"] == "my_vault_doc.modalcloud" for f in res.json()["files"])

    res = client.get("/api/download/my_vault_doc.modalcloud")
    assert res.status_code == 200
    assert res.content == payload

    res = client.delete("/api/files/my_vault_doc.modalcloud")
    assert res.status_code == 200
    assert res.json()["ok"] is True

    assert client.get("/api/download/my_vault_doc.modalcloud").status_code == 404


def test_empty_upload_rejected(client):
    res = client.post(
        "/api/upload",
        files={"file": ("empty.modalcloud", b"", "application/octet-stream")},
    )
    assert res.status_code == 400


def test_path_traversal_sanitized(client):
    payload = make_container()
    res = client.post(
        "/api/upload",
        files={"file": ("../../etc/passwd", payload, "application/octet-stream")},
    )
    assert res.status_code == 200
    name = res.json()["name"]
    assert "/" not in name and "\\" not in name
    assert (Path(modal_app.VAULT_DIR) / name).is_file()


def test_oversized_upload_rejected(client, monkeypatch):
    monkeypatch.setattr(modal_app, "MAX_UPLOAD_SIZE", 1024)
    res = client.post(
        "/api/upload",
        files={"file": ("big.modalcloud", b"X" * 2048, "application/octet-stream")},
    )
    assert res.status_code == 413
