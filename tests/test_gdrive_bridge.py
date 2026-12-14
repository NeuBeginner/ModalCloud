import asyncio
import base64
import errno
import json
import os
import sys
import threading
import time
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(PROJECT_ROOT / "tests"))

import gdrive_bridge  # noqa: E402
import modal_app  # noqa: E402
from desktop_client.crypto_container import decrypt_container, encrypt_bytes  # noqa: E402
from vault_auth import SignedClient, TEST_PASSWORD, derive_key, init_vault  # noqa: E402


class FakeVolume:
    def commit(self) -> None:
        return None

    def reload(self) -> None:
        return None


@pytest.fixture()
def vault_env(tmp_path, monkeypatch):
    vault_dir = tmp_path / "vault"
    monkeypatch.setattr(modal_app, "VAULT_DIR", str(vault_dir))
    monkeypatch.setattr(modal_app, "volume", FakeVolume())
    modal_app._auth_cache["data"] = None
    modal_app._auth_cache["ts"] = 0.0
    modal_app.reset_replay_state()
    modal_app._legacy_state["loaded"] = False
    modal_app._legacy_state["items"] = {}
    modal_app._legacy_scan["ts"] = 0.0
    modal_app._metadata_state["dirty"] = False
    modal_app._volume_io_state["active"] = 0
    modal_app._volume_io_state["last_reload"] = 0.0
    modal_app._gdrive_jobs.clear()
    modal_app._gdrive_tasks.clear()

    with TestClient(modal_app.api) as raw_client:
        key = init_vault(raw_client, str(vault_dir))
        yield SignedClient(raw_client, key), vault_dir


def _wait_job(client: SignedClient, job_id: str, timeout: float = 5.0) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        resp = client.get(f"/api/gdrive/jobs/{job_id}")
        assert resp.status_code == 200, resp.text
        data = resp.json()
        if data["status"] in ("done", "error"):
            return data
        time.sleep(0.03)
    raise AssertionError(f"Задача {job_id} не завершилась за {timeout}с")


# ================= Юнит-тесты gdrive_bridge =================


def test_extract_gdrive_file_id_formats():
    fid = "1AbC_dEfGhIjKlMnOpQrStUvWxYz012345"
    assert gdrive_bridge.extract_gdrive_file_id(fid) == (fid, None)
    assert gdrive_bridge.extract_gdrive_file_id(
        f"https://drive.google.com/file/d/{fid}/view?usp=sharing"
    ) == (fid, None)
    assert gdrive_bridge.extract_gdrive_file_id(
        f"https://drive.google.com/open?id={fid}"
    ) == (fid, None)
    assert gdrive_bridge.extract_gdrive_file_id(
        f"https://drive.google.com/uc?id={fid}&export=download"
    ) == (fid, None)
    assert gdrive_bridge.extract_gdrive_file_id(
        f"https://docs.google.com/document/d/{fid}/edit"
    ) == (fid, "document")
    assert gdrive_bridge.extract_gdrive_file_id(
        f"https://docs.google.com/spreadsheets/u/0/d/{fid}/edit#gid=0"
    ) == (fid, "spreadsheets")

    with pytest.raises(ValueError):
        gdrive_bridge.extract_gdrive_file_id("https://example.com/file.zip")
    with pytest.raises(ValueError):
        gdrive_bridge.extract_gdrive_file_id("")


def test_parse_content_disposition_filename():
    assert gdrive_bridge.parse_content_disposition_filename(
        "attachment; filename*=UTF-8''%D0%BE%D1%82%D1%87%D1%91%D1%82%202026.pdf"
    ) == "отчёт 2026.pdf"
    assert gdrive_bridge.parse_content_disposition_filename(
        'attachment; filename="archive.zip"'
    ) == "archive.zip"
    assert gdrive_bridge.parse_content_disposition_filename(None) is None


def test_container_filename_for():
    name = gdrive_bridge.container_filename_for("photo.png", modal_app.sanitize_filename)
    assert name == "photo.png.modalcloud"
    already = gdrive_bridge.container_filename_for("photo.png.modalcloud", modal_app.sanitize_filename)
    assert already == "photo.png.modalcloud"
    long_name = "a" * 250 + ".bin"
    bounded = gdrive_bridge.container_filename_for(long_name, modal_app.sanitize_filename)
    assert len(bounded) <= 200
    assert bounded.endswith(".modalcloud")


def test_stream_encrypt_and_decrypt_compatibility(tmp_path):
    # > 2 МБ, чтобы проверить многочанковое потоковое шифрование и расшифровку
    plaintext = os.urandom(2 * 1024 * 1024 + 12345)
    salt = os.urandom(16)
    salt_b64 = base64.b64encode(salt).decode("ascii")
    key = derive_key(TEST_PASSWORD, salt)

    async def byte_gen():
        view = memoryview(plaintext)
        for offset in range(0, len(plaintext), 300_000):
            yield bytes(view[offset : offset + 300_000])

    dest = tmp_path / "big.bin.modalcloud"
    plain_size, container_size = asyncio.run(
        gdrive_bridge.stream_encrypt_to_container(
            byte_gen(),
            dest_path=dest,
            key=key,
            salt_b64=salt_b64,
            iterations=600_000,
            original_name="big.bin",
            original_type="application/octet-stream",
            epoch="ep-123",
            max_size=100 * 1024 * 1024,
            quota_check_fn=lambda _n: None,
        )
    )
    assert plain_size == len(plaintext)
    assert container_size == dest.stat().st_size

    # Проверяем совместимость с эталонным desktop_client.crypto_container.decrypt_container
    dec = decrypt_container(dest.read_bytes(), TEST_PASSWORD)
    assert dec.data == plaintext
    assert dec.original_name == "big.bin"
    assert dec.epoch == "ep-123"

    # Потоковая расшифровка во временный файл
    temp_dir = tmp_path / "tmp"
    plain_out, hdr = gdrive_bridge.stream_decrypt_container_to_temp(dest, key, temp_dir)
    try:
        assert plain_out.read_bytes() == plaintext
        assert hdr["originalName"] == "big.bin"
    finally:
        plain_out.unlink(missing_ok=True)

    # Неверный ключ должен отклоняться по GCM-тегу и не оставлять мусорных файлов
    wrong_key = b"\x00" * 32
    with pytest.raises(ValueError, match="Неверный пароль"):
        gdrive_bridge.stream_decrypt_container_to_temp(dest, wrong_key, temp_dir)
    assert list(temp_dir.iterdir()) == []


def test_stream_decrypt_legacy_v1_container(tmp_path):
    raw_v2 = encrypt_bytes(b"legacy v1 content", TEST_PASSWORD, original_name="old.txt")
    nl = raw_v2.index(b"\n")
    hdr = json.loads(raw_v2[:nl].decode("utf-8"))
    ct = raw_v2[nl + 1 :]
    v1_payload = {
        **hdr,
        "version": 1,
        "ciphertext": base64.b64encode(ct).decode("ascii"),
    }
    v1_path = tmp_path / "old.txt.modalcloud"
    v1_path.write_text(json.dumps(v1_payload), encoding="utf-8")

    salt = base64.b64decode(hdr["salt"])
    key = derive_key(TEST_PASSWORD, salt)
    plain_out, read_hdr = gdrive_bridge.stream_decrypt_container_to_temp(v1_path, key, tmp_path / "out")
    try:
        assert plain_out.read_bytes() == b"legacy v1 content"
        assert read_hdr["version"] == 1
    finally:
        plain_out.unlink(missing_ok=True)


# ================= Интеграционные тесты FastAPI /api/gdrive/* =================


def test_gdrive_config_endpoint(vault_env, monkeypatch):
    client, _ = vault_env
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "12345.apps.googleusercontent.com")
    resp = client.get("/api/gdrive/config")
    assert resp.status_code == 200
    assert resp.json() == {"client_id": "12345.apps.googleusercontent.com", "configured": True}


def test_gdrive_oauth_import_and_export_roundtrip(vault_env, monkeypatch):
    client, vault_dir = vault_env
    source_bytes = b"Direct server-to-server file bytes from Google Drive \x00\x01\x02!"
    uploaded_store: dict[str, bytes] = {}
    session_buffer = bytearray()

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if request.method == "GET" and url.startswith("https://www.googleapis.com/drive/v3/files/drive_fid_123"):
            if "alt=media" in url:
                assert request.headers.get("authorization") == "Bearer ya29.test_token"
                return httpx.Response(
                    200,
                    content=source_bytes,
                    headers={"Content-Length": str(len(source_bytes))},
                )
            return httpx.Response(
                200,
                json={
                    "id": "drive_fid_123",
                    "name": "report.pdf",
                    "mimeType": "application/pdf",
                    "size": str(len(source_bytes)),
                },
            )

        if request.method == "POST" and "upload/drive/v3/files" in url:
            assert request.headers.get("authorization") == "Bearer ya29.test_token"
            return httpx.Response(
                200,
                headers={"Location": "https://www.googleapis.com/upload/drive/v3/session/abc999"},
            )

        if request.method == "PUT" and url == "https://www.googleapis.com/upload/drive/v3/session/abc999":
            session_buffer.extend(request.content)
            uploaded_store["bytes"] = bytes(session_buffer)
            return httpx.Response(
                200,
                json={
                    "id": "new_drive_id_777",
                    "name": "report.pdf",
                    "webViewLink": "https://drive.google.com/file/d/new_drive_id_777/view",
                    "size": str(len(session_buffer)),
                },
            )

        return httpx.Response(404, json={"error": {"message": f"Unhandled {request.method} {url}"}})

    monkeypatch.setattr(
        modal_app,
        "_gdrive_http_client_factory",
        lambda: httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=True),
    )

    salt = os.urandom(16)
    file_key = derive_key(TEST_PASSWORD, salt)

    # 1. Прямой импорт OAuth -> Modal Volume
    imp_resp = client.post(
        "/api/gdrive/import",
        json={
            "mode": "oauth",
            "file_id": "drive_fid_123",
            "access_token": "ya29.test_token",
            "target_folder": "GoogleDocs",
            "key_b64": base64.b64encode(file_key).decode("ascii"),
            "salt_b64": base64.b64encode(salt).decode("ascii"),
            "iterations": 600_000,
        },
    )
    assert imp_resp.status_code == 200, imp_resp.text
    job_id = imp_resp.json()["job_id"]
    job = _wait_job(client, job_id)
    assert job["status"] == "done", job
    assert job["vault_path"] == "GoogleDocs/report.pdf.modalcloud"

    # В хранилище лежит валидный зашифрованный контейнер MODALCLOUD v2
    container_file = vault_dir / "GoogleDocs" / "report.pdf.modalcloud"
    assert container_file.is_file()
    dec = decrypt_container(container_file.read_bytes(), TEST_PASSWORD)
    assert dec.data == source_bytes

    # 2. Запрос заголовка контейнера (ciphertext не утекает)
    hdr_resp = client.get(f"/api/gdrive/container-header?path={job['vault_path']}")
    assert hdr_resp.status_code == 200, hdr_resp.text
    hdr = hdr_resp.json()
    assert hdr["originalName"] == "report.pdf"
    assert "ciphertext" not in hdr

    # 3. Прямой экспорт Modal Volume -> Google Drive
    exp_key = derive_key(TEST_PASSWORD, base64.b64decode(hdr["salt"]))
    exp_resp = client.post(
        "/api/gdrive/export",
        json={
            "path": job["vault_path"],
            "access_token": "ya29.test_token",
            "drive_folder_id": "folder_xyz",
            "key_b64": base64.b64encode(exp_key).decode("ascii"),
        },
    )
    assert exp_resp.status_code == 200, exp_resp.text
    exp_job = _wait_job(client, exp_resp.json()["job_id"])
    assert exp_job["status"] == "done", exp_job
    assert exp_job["drive_file_id"] == "new_drive_id_777"
    assert exp_job["web_view_link"] == "https://drive.google.com/file/d/new_drive_id_777/view"
    assert uploaded_store["bytes"] == source_bytes


def test_gdrive_public_import_with_interstitial_and_private_error(vault_env, monkeypatch):
    client, vault_dir = vault_env
    payload_bytes = b"Public archive payload 1234567890"

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "id=1PublicFileId123" in url and "uuid=confirm-uuid-1" not in url:
            html_page = (
                '<html><body><form id="download-form" action="https://drive.usercontent.google.com/download">'
                '<input type="hidden" name="id" value="1PublicFileId123">'
                '<input type="hidden" name="export" value="download">'
                '<input type="hidden" name="confirm" value="t">'
                '<input type="hidden" name="uuid" value="confirm-uuid-1">'
                "</form></body></html>"
            )
            return httpx.Response(200, text=html_page, headers={"Content-Type": "text/html; charset=utf-8"})

        if "uuid=confirm-uuid-1" in url:
            return httpx.Response(
                200,
                content=payload_bytes,
                headers={
                    "Content-Type": "application/zip",
                    "Content-Disposition": 'attachment; filename="dataset.zip"',
                    "Content-Length": str(len(payload_bytes)),
                },
            )

        if "id=1PrivateFileId999" in url:
            return httpx.Response(
                200,
                text="<html><title>Google Drive - Sign-in</title>accounts.google.com ServiceLogin</html>",
                headers={"Content-Type": "text/html"},
            )

        return httpx.Response(404)

    monkeypatch.setattr(
        modal_app,
        "_gdrive_http_client_factory",
        lambda: httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=True),
    )

    salt = os.urandom(16)
    key = derive_key(TEST_PASSWORD, salt)

    # Успешный импорт с прохождением HTML-формы подтверждения
    resp = client.post(
        "/api/gdrive/import",
        json={
            "mode": "public",
            "url": "https://drive.google.com/file/d/1PublicFileId123/view?usp=sharing",
            "key_b64": base64.b64encode(key).decode("ascii"),
            "salt_b64": base64.b64encode(salt).decode("ascii"),
            "iterations": 600_000,
        },
    )
    assert resp.status_code == 200
    job = _wait_job(client, resp.json()["job_id"])
    assert job["status"] == "done", job
    assert job["vault_path"] == "dataset.zip.modalcloud"
    dec = decrypt_container((vault_dir / "dataset.zip.modalcloud").read_bytes(), TEST_PASSWORD)
    assert dec.data == payload_bytes

    # Ошибка при попытке скачать приватный файл по публичной ссылке
    priv_resp = client.post(
        "/api/gdrive/import",
        json={
            "mode": "public",
            "url": "https://drive.google.com/file/d/1PrivateFileId999/view",
            "key_b64": base64.b64encode(key).decode("ascii"),
            "salt_b64": base64.b64encode(salt).decode("ascii"),
            "iterations": 600_000,
        },
    )
    assert priv_resp.status_code == 200
    priv_job = _wait_job(client, priv_resp.json()["job_id"])
    assert priv_job["status"] == "error"
    assert "приватн" in priv_job["error"].lower() or "oauth" in priv_job["error"].lower()


def test_gdrive_path_traversal_rejected(vault_env):
    client, _ = vault_env
    salt = os.urandom(16)
    key = derive_key(TEST_PASSWORD, salt)

    bad_import = client.post(
        "/api/gdrive/import",
        json={
            "mode": "public",
            "url": "https://drive.google.com/file/d/1PublicFileId123/view",
            "target_folder": "../outside",
            "key_b64": base64.b64encode(key).decode("ascii"),
            "salt_b64": base64.b64encode(salt).decode("ascii"),
            "iterations": 600_000,
        },
    )
    assert bad_import.status_code == 400

    bad_hdr = client.get("/api/gdrive/container-header?path=../.meta/auth.json")
    assert bad_hdr.status_code == 400


def test_gdrive_remote_volume_header_and_export(vault_env, tmp_path, monkeypatch):
    client, _ = vault_env
    plain_data = b"remote-volume-export-payload"
    container_bytes = encrypt_bytes(
        plain_data,
        TEST_PASSWORD,
        original_name="remote_doc.txt",
        original_type="text/plain",
    )
    first_nl = container_bytes.index(b"\n")
    parsed_hdr = gdrive_bridge.parse_container_header_first_line(container_bytes[: first_nl + 1])
    assert parsed_hdr is not None
    key = derive_key(TEST_PASSWORD, base64.b64decode(parsed_hdr["salt"]))

    remote_root = tmp_path / "remote_vault"
    remote_file = remote_root / "HDD" / "remote_doc.txt.modalcloud"
    remote_file.parent.mkdir(parents=True, exist_ok=True)
    remote_file.write_bytes(container_bytes)

    class _FakeReadFile:
        async def aio(self, path: str):
            rel = path.removeprefix("/vault/").lstrip("/")
            target = remote_root / rel
            if not target.is_file():
                raise FileNotFoundError(path)
            data = target.read_bytes()
            for i in range(0, len(data), 64):
                yield data[i : i + 64]

    class _FakeRemoteVolume:
        read_file = _FakeReadFile()

    async def _fake_open_remote_volume(remote_creds):
        return _FakeRemoteVolume()

    async def _fake_load_remote_auth(tid, tsec, vol_name="modalcloud-vault-volume", env_name=None):
        return modal_app.get_auth_state()

    uploaded_chunks: list[bytes] = []

    def _upload_handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and "upload/drive/v3/files" in str(request.url):
            return httpx.Response(
                200,
                headers={"Location": "https://www.googleapis.com/upload/drive/v3/files?upload_id=rem1"},
            )
        if request.method == "PUT" and "upload_id=rem1" in str(request.url):
            uploaded_chunks.append(request.content)
            return httpx.Response(
                200,
                json={"id": "drv_rem_1", "name": "remote_doc.txt", "size": str(len(plain_data))},
            )
        return httpx.Response(404)

    monkeypatch.setattr(modal_app, "_open_remote_volume", _fake_open_remote_volume)
    monkeypatch.setattr(modal_app, "_load_remote_volume_auth", _fake_load_remote_auth)
    monkeypatch.setattr(
        modal_app,
        "_gdrive_http_client_factory",
        lambda: httpx.AsyncClient(transport=httpx.MockTransport(_upload_handler)),
    )

    remote_headers = {
        "X-Modal-Target-Token-Id": "ak-test",
        "X-Modal-Target-Token-Secret": "as-test",
    }

    hdr_resp = client.get(
        "/api/gdrive/container-header?path=HDD/remote_doc.txt.modalcloud",
        headers=remote_headers,
    )
    assert hdr_resp.status_code == 200, hdr_resp.text
    assert hdr_resp.json()["originalName"] == "remote_doc.txt"

    miss_resp = client.get(
        "/api/gdrive/container-header?path=HDD/missing.modalcloud",
        headers=remote_headers,
    )
    assert miss_resp.status_code == 404

    exp_resp = client.post(
        "/api/gdrive/export",
        headers=remote_headers,
        json={
            "path": "HDD/remote_doc.txt.modalcloud",
            "key_b64": base64.b64encode(key).decode("ascii"),
            "access_token": "ya29.test_token",
        },
    )
    assert exp_resp.status_code == 200, exp_resp.text
    job = _wait_job(client, exp_resp.json()["job_id"])
    assert job["status"] == "done", job
    assert b"".join(uploaded_chunks) == plain_data


def _parse_multipart_related(request: httpx.Request) -> tuple[dict, bytes]:
    ct = request.headers.get("content-type", "")
    boundary = ct.split("boundary=", 1)[1].strip().encode("ascii")
    parts = request.content.split(b"--" + boundary)
    meta_part = parts[1].split(b"\r\n\r\n", 1)[1].rsplit(b"\r\n", 1)[0]
    body_part = parts[2].split(b"\r\n\r\n", 1)[1].rsplit(b"\r\n", 1)[0]
    return json.loads(meta_part.decode("utf-8")), body_part


def test_gdrive_export_batch_multipart_and_folders(vault_env, monkeypatch):
    client, vault_dir = vault_env
    files_spec = {
        "HDD/alpha.txt": b"alpha-content",
        "HDD/sub/beta.bin": os.urandom(128 * 1024),
        "HDD/sub/gamma.txt": b"gamma-content",
    }
    for rel, raw in files_spec.items():
        p = vault_dir / f"{rel}.modalcloud"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(encrypt_bytes(raw, TEST_PASSWORD, original_name=rel.rsplit("/", 1)[-1]))

    created_folders: dict[tuple[str, str], str] = {}
    uploaded_files: dict[tuple[str, str], bytes] = {}
    folder_seq = 0
    multipart_count = 0

    def _handler(request: httpx.Request) -> httpx.Response:
        nonlocal folder_seq, multipart_count
        url = str(request.url)
        if request.method == "GET" and "/drive/v3/files" in url:
            return httpx.Response(200, json={"files": []})
        if request.method == "POST" and "/drive/v3/files" in url and "/upload/" not in url:
            meta = json.loads(request.content.decode("utf-8"))
            parent = (meta.get("parents") or ["root"])[0]
            name = meta["name"]
            assert (parent, name) not in created_folders
            folder_seq += 1
            fid = f"fld_{folder_seq}"
            created_folders[(parent, name)] = fid
            return httpx.Response(200, json={"id": fid, "name": name})
        if request.method == "POST" and "uploadType=multipart" in url:
            multipart_count += 1
            meta, body = _parse_multipart_related(request)
            parent = (meta.get("parents") or ["root"])[0]
            uploaded_files[(parent, meta["name"])] = body
            return httpx.Response(
                200,
                json={"id": f"file_{multipart_count}", "name": meta["name"], "size": str(len(body))},
            )
        return httpx.Response(404)

    monkeypatch.setattr(
        modal_app,
        "_gdrive_http_client_factory",
        lambda: httpx.AsyncClient(transport=httpx.MockTransport(_handler)),
    )

    resp = client.post(
        "/api/gdrive/export-batch",
        json={
            "folders": ["HDD"],
            "password": TEST_PASSWORD,
            "access_token": "ya29.batch_tok",
        },
    )
    assert resp.status_code == 200, resp.text
    job = _wait_job(client, resp.json()["job_id"])
    assert job["status"] == "done", job
    assert job["files_done"] == 3
    assert job["files_total"] == 3
    assert job["files_failed"] == 0
    assert multipart_count == 3

    hdd_id = created_folders[("root", "HDD")]
    sub_id = created_folders[(hdd_id, "sub")]
    assert uploaded_files[(hdd_id, "alpha.txt")] == files_spec["HDD/alpha.txt"]
    assert uploaded_files[(sub_id, "beta.bin")] == files_spec["HDD/sub/beta.bin"]
    assert uploaded_files[(sub_id, "gamma.txt")] == files_spec["HDD/sub/gamma.txt"]


def test_gdrive_export_batch_remote_volume_and_large_file(vault_env, tmp_path, monkeypatch):
    client, _ = vault_env
    small_plain = b"small-remote-payload"
    large_plain = os.urandom(300 * 1024)

    remote_root = tmp_path / "remote_batch_vault"
    small_enc = remote_root / "HDD" / "small.txt.modalcloud"
    large_enc = remote_root / "HDD" / "sub" / "large.bin.modalcloud"
    small_enc.parent.mkdir(parents=True, exist_ok=True)
    large_enc.parent.mkdir(parents=True, exist_ok=True)
    small_enc.write_bytes(encrypt_bytes(small_plain, TEST_PASSWORD, original_name="small.txt"))
    large_enc.write_bytes(encrypt_bytes(large_plain, TEST_PASSWORD, original_name="large.bin"))

    class _FakeEntry:
        def __init__(self, path: str, etype: int, size: int) -> None:
            self.path = path
            self.type = etype
            self.size = size

    class _FakeReadFile:
        async def aio(self, path: str):
            rel = path.removeprefix("/vault/").lstrip("/")
            target = remote_root / rel
            if not target.is_file():
                raise FileNotFoundError(path)
            data = target.read_bytes()
            for i in range(0, len(data), 4096):
                yield data[i : i + 4096]

    class _FakeListdir:
        async def aio(self, path: str, recursive: bool = False):
            rel = path.removeprefix("/vault/").lstrip("/")
            base = remote_root / rel if rel else remote_root
            out = []
            for p in sorted(base.rglob("*")):
                rel_p = "/vault/" + str(p.relative_to(remote_root)).replace("\\", "/")
                if p.is_dir():
                    out.append(_FakeEntry(rel_p, 2, 0))
                else:
                    out.append(_FakeEntry(rel_p, 1, p.stat().st_size))
            return out

    class _FakeRemoteVolume:
        read_file = _FakeReadFile()
        listdir = _FakeListdir()

    async def _fake_open_remote_volume(remote_creds):
        return _FakeRemoteVolume()

    async def _fake_load_remote_auth(tid, tsec, vol_name="modalcloud-vault-volume", env_name=None):
        return modal_app.get_auth_state()

    folders_by_key: dict[tuple[str, str], str] = {}
    uploaded: dict[str, bytes] = {}
    resumable_sessions: dict[str, tuple[str, bytearray]] = {}
    seq = 0

    def _handler(request: httpx.Request) -> httpx.Response:
        nonlocal seq
        url = str(request.url)
        if request.method == "GET" and "/drive/v3/files" in url:
            return httpx.Response(200, json={"files": []})
        if request.method == "POST" and "/drive/v3/files" in url and "/upload/" not in url:
            meta = json.loads(request.content.decode("utf-8"))
            seq += 1
            fid = f"rfld_{seq}"
            parent = (meta.get("parents") or ["root"])[0]
            folders_by_key[(parent, meta["name"])] = fid
            return httpx.Response(200, json={"id": fid, "name": meta["name"]})
        if request.method == "POST" and "uploadType=multipart" in url:
            meta, body = _parse_multipart_related(request)
            uploaded[meta["name"]] = body
            return httpx.Response(200, json={"id": "f_mp", "name": meta["name"], "size": str(len(body))})
        if request.method == "POST" and "uploadType=resumable" in url:
            meta = json.loads(request.content.decode("utf-8"))
            seq += 1
            sid = f"sess_{seq}"
            resumable_sessions[sid] = (meta["name"], bytearray())
            return httpx.Response(200, headers={"Location": f"https://upload.example/{sid}"})
        if request.method == "PUT" and "https://upload.example/" in url:
            sid = url.rsplit("/", 1)[-1]
            fname, buf = resumable_sessions[sid]
            buf.extend(request.content)
            cr = request.headers.get("content-range", "")
            total_s = int(cr.split("/", 1)[1])
            if len(buf) < total_s:
                return httpx.Response(308, headers={"Range": f"bytes=0-{len(buf) - 1}"})
            uploaded[fname] = bytes(buf)
            return httpx.Response(200, json={"id": "f_res", "name": fname, "size": str(len(buf))})
        return httpx.Response(404)

    monkeypatch.setattr(modal_app, "_open_remote_volume", _fake_open_remote_volume)
    monkeypatch.setattr(modal_app, "_load_remote_volume_auth", _fake_load_remote_auth)
    monkeypatch.setattr(gdrive_bridge, "GDRIVE_IN_MEMORY_EXPORT_LIMIT", 64 * 1024)
    monkeypatch.setattr(gdrive_bridge, "UPLOAD_CHUNK_SIZE", 256 * 1024)
    monkeypatch.setattr(
        modal_app,
        "_gdrive_http_client_factory",
        lambda: httpx.AsyncClient(transport=httpx.MockTransport(_handler)),
    )

    resp = client.post(
        "/api/gdrive/export-batch",
        headers={
            "X-Modal-Target-Token-Id": "ak-test",
            "X-Modal-Target-Token-Secret": "as-test",
        },
        json={
            "folders": ["HDD"],
            "password": TEST_PASSWORD,
            "access_token": "ya29.remote_batch",
            "drive_folder_id": "dest_parent_1",
        },
    )
    assert resp.status_code == 200, resp.text
    job = _wait_job(client, resp.json()["job_id"])
    assert job["status"] == "done", job
    assert job["files_done"] == 2
    assert job["files_failed"] == 0
    assert ("dest_parent_1", "HDD") in folders_by_key
    assert uploaded["small.txt"] == small_plain
    assert uploaded["large.bin"] == large_plain


# ================= Тесты десктопного клиента Google Drive =================


def test_desktop_gdrive_oauth_pkce_and_list_files():
    import hashlib
    from desktop_client.gdrive_oauth import generate_pkce_pair, list_drive_files

    verifier, challenge = generate_pkce_pair()
    assert 43 <= len(verifier) <= 128
    expected = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
        .rstrip(b"=")
        .decode("ascii")
    )
    assert challenge == expected

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("authorization") == "Bearer ya29.desktop_tok"
        assert "trashed = false" in str(request.url.params.get("q"))
        return httpx.Response(
            200,
            json={
                "files": [
                    {"id": "f1", "name": "Docs", "mimeType": "application/vnd.google-apps.folder"},
                    {"id": "f2", "name": "video.mp4", "mimeType": "video/mp4", "size": "4096"},
                ],
                "nextPageToken": "tok2",
            },
        )

    mock_http = httpx.Client(transport=httpx.MockTransport(handler))
    try:
        res = list_drive_files("ya29.desktop_tok", folder_id="root", client=mock_http)
    finally:
        mock_http.close()

    assert len(res["files"]) == 2
    assert res["files"][1]["name"] == "video.mp4"
    assert res["next_page_token"] == "tok2"


def test_desktop_api_client_gdrive_methods():
    from desktop_client.api_client import ModalCloudClient

    calls: list[tuple[str, str, dict]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8")) if request.content else {}
        calls.append((request.method, request.url.path, body))
        if request.url.path == "/api/gdrive/config":
            return httpx.Response(200, json={"client_id": "cid-1", "configured": True})
        if request.url.path == "/api/gdrive/container-header":
            return httpx.Response(200, json={"format": "MODALCLOUD", "version": 2, "salt": "s", "iterations": 600000})
        if request.url.path == "/api/gdrive/import":
            return httpx.Response(200, json={"ok": True, "job_id": "job-imp-1"})
        if request.url.path == "/api/gdrive/export":
            return httpx.Response(200, json={"ok": True, "job_id": "job-exp-1"})
        if request.url.path == "/api/gdrive/jobs/job-imp-1":
            return httpx.Response(200, json={"id": "job-imp-1", "status": "done"})
        if request.url.path == "/api/gdrive/jobs":
            return httpx.Response(200, json={"jobs": [{"id": "job-imp-1", "status": "done"}]})
        return httpx.Response(404)

    api_client = ModalCloudClient("https://example.modal.run")
    api_client._auth_key = b"\x01" * 32
    api_client._client.close()
    api_client._client = httpx.Client(
        base_url="https://example.modal.run",
        transport=httpx.MockTransport(handler),
    )

    try:
        assert api_client.get_gdrive_config()["configured"] is True
        assert api_client.get_gdrive_container_header("a.modalcloud")["version"] == 2
        imp = api_client.start_gdrive_import("public", "k", "s", url="https://drive.google.com/file/d/1AbCdEfGhIjKl/view")
        assert imp["job_id"] == "job-imp-1"
        exp = api_client.start_gdrive_export("a.modalcloud", "k", "ya29.tok", drive_folder_id="fld1")
        assert exp["job_id"] == "job-exp-1"
        assert api_client.get_gdrive_job("job-imp-1")["status"] == "done"
        assert len(api_client.list_gdrive_jobs()) == 1
    finally:
        api_client.close()

    assert [c[1] for c in calls] == [
        "/api/gdrive/config",
        "/api/gdrive/container-header",
        "/api/gdrive/import",
        "/api/gdrive/export",
        "/api/gdrive/jobs/job-imp-1",
        "/api/gdrive/jobs",
    ]


def test_gdrive_oauth_recursive_folder_import(vault_env, monkeypatch):
    client, vault_dir = vault_env
    photo_bytes = b"\x89PNG\r\n\x1a\nfake-png"
    notes_bytes = b"Nested notes text"

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if request.method == "GET" and url.startswith("https://www.googleapis.com/drive/v3/files/root_fld"):
            return httpx.Response(
                200,
                json={"id": "root_fld", "name": "MyProject", "mimeType": "application/vnd.google-apps.folder"},
            )
        if request.method == "GET" and request.url.path == "/drive/v3/files":
            q = str(request.url.params.get("q") or "")
            if "'root_fld' in parents" in q:
                return httpx.Response(
                    200,
                    json={
                        "files": [
                            {"id": "sub_fld", "name": "Photos", "mimeType": "application/vnd.google-apps.folder"},
                            {"id": "empty_fld", "name": "EmptySub", "mimeType": "application/vnd.google-apps.folder"},
                            {"id": "f_notes", "name": "readme.md", "mimeType": "text/markdown", "size": str(len(notes_bytes))},
                        ]
                    },
                )
            if "'sub_fld' in parents" in q:
                return httpx.Response(
                    200,
                    json={
                        "files": [
                            {"id": "f_photo", "name": "cover.png", "mimeType": "image/png", "size": str(len(photo_bytes))},
                        ]
                    },
                )
            if "'empty_fld' in parents" in q:
                return httpx.Response(200, json={"files": []})
        if request.method == "GET" and "/files/f_notes" in url and "alt=media" in url:
            return httpx.Response(200, content=notes_bytes, headers={"Content-Length": str(len(notes_bytes))})
        if request.method == "GET" and "/files/f_photo" in url and "alt=media" in url:
            return httpx.Response(200, content=photo_bytes, headers={"Content-Length": str(len(photo_bytes))})
        return httpx.Response(404, json={"error": {"message": f"Unhandled {url}"}})

    monkeypatch.setattr(
        modal_app,
        "_gdrive_http_client_factory",
        lambda: httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=True),
    )

    salt = os.urandom(16)
    key = derive_key(TEST_PASSWORD, salt)
    resp = client.post(
        "/api/gdrive/import",
        json={
            "mode": "oauth",
            "file_id": "root_fld",
            "access_token": "ya29.folder_tok",
            "target_folder": "DriveBackup",
            "key_b64": base64.b64encode(key).decode("ascii"),
            "salt_b64": base64.b64encode(salt).decode("ascii"),
            "iterations": 600_000,
        },
    )
    assert resp.status_code == 200, resp.text
    job = _wait_job(client, resp.json()["job_id"])
    assert job["status"] == "done", job

    base = vault_dir / "DriveBackup" / "MyProject"
    assert (base / "EmptySub").is_dir()
    md_container = base / "readme.md.modalcloud"
    png_container = base / "Photos" / "cover.png.modalcloud"
    assert md_container.is_file()
    assert png_container.is_file()

    dec_md = decrypt_container(md_container.read_bytes(), TEST_PASSWORD)
    assert dec_md.data == notes_bytes
    assert dec_md.original_name == "readme.md"

    dec_png = decrypt_container(png_container.read_bytes(), TEST_PASSWORD)
    assert dec_png.data == photo_bytes
    assert dec_png.original_name == "cover.png"


def test_desktop_gdrive_multi_account_and_refresh(tmp_path, monkeypatch):
    from desktop_client import gdrive_oauth

    settings_file = tmp_path / "gdrive_settings.json"
    monkeypatch.setattr(gdrive_oauth, "gdrive_settings_path", lambda: settings_file)

    gdrive_oauth.save_gdrive_settings("cid-multi", "csec-multi")
    gdrive_oauth.upsert_gdrive_account(
        "first@gmail.com",
        display_name="First",
        refresh_token="ref-1",
        set_active=True,
    )
    cfg = gdrive_oauth.upsert_gdrive_account(
        "neubeginner360@gmail.com",
        display_name="Neu Beginner",
        refresh_token="ref-neu-360",
        set_active=True,
    )
    assert cfg["active_email"] == "neubeginner360@gmail.com"
    assert set(cfg["accounts"].keys()) == {"first@gmail.com", "neubeginner360@gmail.com"}
    assert cfg["accounts"]["neubeginner360@gmail.com"]["refresh_token"] == "ref-neu-360"

    def handler(request: httpx.Request) -> httpx.Response:
        if "drive/v3/about" in str(request.url):
            assert request.headers.get("authorization") == "Bearer ya29.new_tok"
            return httpx.Response(
                200,
                json={"user": {"emailAddress": "neubeginner360@gmail.com", "displayName": "Neu Beginner"}},
            )
        if "oauth2.googleapis.com/token" in str(request.url):
            return httpx.Response(200, json={"access_token": "ya29.new_tok", "expires_in": 3600})
        return httpx.Response(404)

    mock_http = httpx.Client(transport=httpx.MockTransport(handler))
    try:
        ref = gdrive_oauth.refresh_google_access_token(
            "cid-multi",
            cfg["accounts"]["neubeginner360@gmail.com"]["refresh_token"],
            "csec-multi",
            token_client=mock_http,
        )
        assert ref["access_token"] == "ya29.new_tok"
        info = gdrive_oauth.fetch_drive_account_info(ref["access_token"], client=mock_http)
        assert info["email"] == "neubeginner360@gmail.com"
    finally:
        mock_http.close()

    after_del = gdrive_oauth.remove_gdrive_account("first@gmail.com")
    assert set(after_del["accounts"].keys()) == {"neubeginner360@gmail.com"}
    assert after_del["active_email"] == "neubeginner360@gmail.com"


def test_api_client_list_and_create_folders_for_gdrive(vault_env, monkeypatch):
    from desktop_client.api_client import ModalCloudClient

    signed_client, vault_dir = vault_env

    # 1) Проверяем fallback list_all_folders() на /api/folders/tree при отсутствии /api/folders
    def mock_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/folders":
            return httpx.Response(404, json={"detail": "Not found"})
        if request.url.path == "/api/folders/tree":
            return httpx.Response(
                200,
                json={
                    "tree": [
                        {
                            "name": "Models",
                            "path": "Models",
                            "children": [
                                {"name": "LoRA", "path": "Models/LoRA", "children": []},
                            ],
                        },
                        {"name": "Backups", "path": "Backups", "children": []},
                    ]
                },
            )
        return httpx.Response(404)

    mock_api = ModalCloudClient("https://example.modal.run")
    mock_api._auth_key = b"\x02" * 32
    mock_api._client.close()
    mock_api._client = httpx.Client(
        base_url="https://example.modal.run",
        transport=httpx.MockTransport(mock_handler),
    )
    try:
        assert mock_api.list_all_folders() == ["Backups", "Models", "Models/LoRA"]
    finally:
        mock_api._client.close()

    # 2) Проверяем реальный серверный цикл: create_folder -> list_all_folders -> /api/gdrive/import
    payload = b"Direct folder destination test payload"
    fid = "1FolderTargetTestFileId999"

    def gdrive_handler(request: httpx.Request) -> httpx.Response:
        if f"id={fid}" in str(request.url):
            return httpx.Response(
                200,
                content=payload,
                headers={
                    "Content-Type": "application/octet-stream",
                    "Content-Disposition": 'attachment; filename="weights.bin"',
                    "Content-Length": str(len(payload)),
                },
            )
        return httpx.Response(404)

    monkeypatch.setattr(
        modal_app,
        "_gdrive_http_client_factory",
        lambda: httpx.AsyncClient(transport=httpx.MockTransport(gdrive_handler), follow_redirects=True),
    )

    live_api = ModalCloudClient("http://testserver")
    live_api._client.close()
    live_api._client = signed_client.client
    live_api.unlock(TEST_PASSWORD)

    created = live_api.create_folder("Imports/FromDrive")
    assert created["ok"] is True
    assert created["path"] == "Imports/FromDrive"

    folders = live_api.list_all_folders()
    assert "Imports" in folders
    assert "Imports/FromDrive" in folders

    salt = os.urandom(16)
    key = derive_key(TEST_PASSWORD, salt)
    job_res = live_api.start_gdrive_import(
        "public",
        base64.b64encode(key).decode("ascii"),
        base64.b64encode(salt).decode("ascii"),
        url=f"https://drive.google.com/file/d/{fid}/view",
        target_folder="Imports/FromDrive",
    )
    job = _wait_job(signed_client, job_res["job_id"])
    assert job["status"] == "done", job
    assert job["vault_path"] == "Imports/FromDrive/weights.bin.modalcloud"

    dest_file = vault_dir / "Imports" / "FromDrive" / "weights.bin.modalcloud"
    assert dest_file.is_file()
    dec = decrypt_container(dest_file.read_bytes(), TEST_PASSWORD)
    assert dec.data == payload


def test_parallel_gdrive_imports_do_not_overlap_volume_reload(vault_env, monkeypatch):
    signed_client, vault_dir = vault_env

    class TrackingVolume:
        def __init__(self):
            self._lock = threading.Lock()
            self.active_reloads = 0
            self.overlap_errors: list[str] = []
            self.reload_calls = 0

        def reload(self) -> None:
            with self._lock:
                self.reload_calls += 1
                if self.active_reloads > 0:
                    self.overlap_errors.append("concurrent reload")
                if modal_app._volume_io_state["active"] > 0:
                    self.overlap_errors.append("reload during active volume io")
                self.active_reloads += 1
            try:
                time.sleep(0.05)
            finally:
                with self._lock:
                    self.active_reloads -= 1

        def commit(self) -> None:
            with self._lock:
                if self.active_reloads > 0:
                    self.overlap_errors.append("commit during reload")

    tracker = TrackingVolume()
    monkeypatch.setattr(modal_app, "volume", tracker)
    modal_app._volume_io_state["last_reload"] = 0.0

    payload_a = b"First parallel payload " * 1024
    payload_b = b"Second parallel payload " * 1024

    class _SlowAsyncStream(httpx.AsyncByteStream):
        def __init__(self, payload: bytes) -> None:
            self._payload = payload

        async def __aiter__(self):
            mid = len(self._payload) // 2
            yield self._payload[:mid]
            await asyncio.sleep(0.06)
            yield self._payload[mid:]

    async def slow_stream_response(fid: str, payload: bytes) -> httpx.Response:
        return httpx.Response(
            200,
            stream=_SlowAsyncStream(payload),
            headers={
                "Content-Type": "application/octet-stream",
                "Content-Disposition": f'attachment; filename="{fid}.bin"',
                "Content-Length": str(len(payload)),
            },
        )

    class SlowMockTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if "id=file_alpha_11111" in url:
                return await slow_stream_response("file_alpha_11111", payload_a)
            if "id=file_beta_222222" in url:
                return await slow_stream_response("file_beta_222222", payload_b)
            return httpx.Response(404)

    monkeypatch.setattr(
        modal_app,
        "_gdrive_http_client_factory",
        lambda: httpx.AsyncClient(transport=SlowMockTransport(), follow_redirects=True),
    )

    salt = os.urandom(16)
    key = derive_key(TEST_PASSWORD, salt)
    req_a = {
        "mode": "public",
        "url": "https://drive.google.com/file/d/file_alpha_11111/view",
        "key_b64": base64.b64encode(key).decode("ascii"),
        "salt_b64": base64.b64encode(salt).decode("ascii"),
        "iterations": 600_000,
    }
    req_b = {
        "mode": "public",
        "url": "https://drive.google.com/file/d/file_beta_222222/view",
        "key_b64": base64.b64encode(key).decode("ascii"),
        "salt_b64": base64.b64encode(salt).decode("ascii"),
        "iterations": 600_000,
    }

    r1 = signed_client.post("/api/gdrive/import", json=req_a)
    r2 = signed_client.post("/api/gdrive/import", json=req_b)
    assert r1.status_code == 200, r1.text
    assert r2.status_code == 200, r2.text

    # Имитируем параллельный GET /api/auth/status во время выполнения импорта
    status_resp = signed_client.get("/api/auth/status")
    assert status_resp.status_code == 200

    job1 = _wait_job(signed_client, r1.json()["job_id"])
    job2 = _wait_job(signed_client, r2.json()["job_id"])
    assert job1["status"] == "done", job1
    assert job2["status"] == "done", job2
    assert tracker.overlap_errors == []
    assert modal_app._volume_io_state["active"] == 0

    f1 = vault_dir / "file_alpha_11111.bin.modalcloud"
    f2 = vault_dir / "file_beta_222222.bin.modalcloud"
    assert f1.is_file()
    assert f2.is_file()
    assert decrypt_container(f1.read_bytes(), TEST_PASSWORD).data == payload_a
    assert decrypt_container(f2.read_bytes(), TEST_PASSWORD).data == payload_b
    # Проверяем, что в каталоге назначения не осталось временных файлов .body.tmp / .part.tmp
    leftover_tmp = [p.name for p in vault_dir.iterdir() if p.name.endswith(".tmp")]
    assert leftover_tmp == []


def test_ensure_dir_skips_mkdir_for_existing_dir(tmp_path, monkeypatch):
    existing_dir = tmp_path / "vault"
    existing_dir.mkdir()

    def failing_mkdir(self, mode=0o777, parents=False, exist_ok=False):
        raise PermissionError(errno.EPERM, "Operation not permitted", str(self))

    monkeypatch.setattr(Path, "mkdir", failing_mkdir)

    modal_app.ensure_dir(existing_dir)
    gdrive_bridge._ensure_dir(existing_dir)


def test_gdrive_oauth_import_auto_refreshes_expired_token(vault_env, monkeypatch):
    signed_client, vault_dir = vault_env

    class RefreshMockTransport(httpx.AsyncBaseTransport):
        def __init__(self) -> None:
            self.token_refreshed = False

        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if url == "https://oauth2.googleapis.com/token":
                self.token_refreshed = True
                return httpx.Response(
                    200,
                    json={"access_token": "fresh_tok_456", "expires_in": 3600},
                )

            auth = request.headers.get("Authorization", "")
            # Метаданные папки работают со старым токеном, а первый файл уже получает 401
            if "/drive/v3/files/folder_123" in url and "alt=media" not in url:
                return httpx.Response(
                    200,
                    json={
                        "id": "folder_123",
                        "name": "1-2-3",
                        "mimeType": "application/vnd.google-apps.folder",
                    },
                )
            if "/drive/v3/files?" in url:
                return httpx.Response(
                    200,
                    json={
                        "files": [
                            {
                                "id": "child_file_1",
                                "name": "video.bin",
                                "mimeType": "application/octet-stream",
                                "size": "11",
                            }
                        ]
                    },
                )
            if "/drive/v3/files/child_file_1" in url and "alt=media" in url:
                if auth != "Bearer fresh_tok_456":
                    return httpx.Response(401, json={"error": {"code": 401, "message": "Invalid Credentials"}})
                return httpx.Response(200, content=b"hello-world")
            return httpx.Response(404)

    transport = RefreshMockTransport()
    monkeypatch.setattr(
        modal_app,
        "_gdrive_http_client_factory",
        lambda: httpx.AsyncClient(transport=transport, follow_redirects=True),
    )

    salt = os.urandom(16)
    key = derive_key(TEST_PASSWORD, salt)
    resp = signed_client.post(
        "/api/gdrive/import",
        json={
            "mode": "oauth",
            "file_id": "folder_123",
            "access_token": "expired_midway_tok",
            "refresh_token": "rt_secret_789",
            "client_id": "cid_123.apps.googleusercontent.com",
            "client_secret": "csec_abc",
            "key_b64": base64.b64encode(key).decode("ascii"),
            "salt_b64": base64.b64encode(salt).decode("ascii"),
            "iterations": 600_000,
        },
    )
    assert resp.status_code == 200, resp.text
    job = _wait_job(signed_client, resp.json()["job_id"])
    assert job["status"] == "done", job
    assert transport.token_refreshed is True

    imported_file = vault_dir / "1-2-3" / "video.bin.modalcloud"
    assert imported_file.is_file()
    assert decrypt_container(imported_file.read_bytes(), TEST_PASSWORD).data == b"hello-world"


def test_gdrive_oauth_import_401_without_refresh_token_reports_error(vault_env, monkeypatch):
    signed_client, _ = vault_env

    class ExpiredMockTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            return httpx.Response(401, json={"error": {"code": 401, "message": "Invalid Credentials"}})

    monkeypatch.setattr(
        modal_app,
        "_gdrive_http_client_factory",
        lambda: httpx.AsyncClient(transport=ExpiredMockTransport(), follow_redirects=True),
    )

    salt = os.urandom(16)
    key = derive_key(TEST_PASSWORD, salt)
    resp = signed_client.post(
        "/api/gdrive/import",
        json={
            "mode": "oauth",
            "file_id": "file_expired_1",
            "access_token": "expired_tok",
            "key_b64": base64.b64encode(key).decode("ascii"),
            "salt_b64": base64.b64encode(salt).decode("ascii"),
            "iterations": 600_000,
        },
    )
    assert resp.status_code == 200, resp.text
    job = _wait_job(signed_client, resp.json()["job_id"])
    assert job["status"] == "error"
    assert "Токен доступа Google Drive истёк" in (job.get("error") or "")


def test_gdrive_oauth_folder_import_skips_existing_files(vault_env, monkeypatch):
    signed_client, vault_dir = vault_env

    # Заранее создаём в Modal Volume один уже импортированный файл
    folder_dir = vault_dir / "1-2-3"
    folder_dir.mkdir(parents=True, exist_ok=True)
    existing_payload = b"already-copied-bytes"
    (folder_dir / "done.bin.modalcloud").write_bytes(
        encrypt_bytes(existing_payload, TEST_PASSWORD, original_name="done.bin")
    )

    downloaded_ids: list[str] = []

    class SkipMockTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if "/drive/v3/files/folder_skip" in url and "alt=media" not in url:
                return httpx.Response(
                    200,
                    json={
                        "id": "folder_skip",
                        "name": "1-2-3",
                        "mimeType": "application/vnd.google-apps.folder",
                    },
                )
            if "/drive/v3/files?" in url:
                return httpx.Response(
                    200,
                    json={
                        "files": [
                            {
                                "id": "file_done",
                                "name": "done.bin",
                                "mimeType": "application/octet-stream",
                                "size": str(len(existing_payload)),
                            },
                            {
                                "id": "file_new",
                                "name": "new.bin",
                                "mimeType": "application/octet-stream",
                                "size": "8",
                            },
                        ]
                    },
                )
            if "/drive/v3/files/file_done" in url and "alt=media" in url:
                downloaded_ids.append("file_done")
                return httpx.Response(200, content=existing_payload)
            if "/drive/v3/files/file_new" in url and "alt=media" in url:
                downloaded_ids.append("file_new")
                return httpx.Response(200, content=b"new-data")
            return httpx.Response(404)

    monkeypatch.setattr(
        modal_app,
        "_gdrive_http_client_factory",
        lambda: httpx.AsyncClient(transport=SkipMockTransport(), follow_redirects=True),
    )

    salt = os.urandom(16)
    key = derive_key(TEST_PASSWORD, salt)
    resp = signed_client.post(
        "/api/gdrive/import",
        json={
            "mode": "oauth",
            "file_id": "folder_skip",
            "access_token": "tok_ok",
            "key_b64": base64.b64encode(key).decode("ascii"),
            "salt_b64": base64.b64encode(salt).decode("ascii"),
            "iterations": 600_000,
        },
    )
    assert resp.status_code == 200, resp.text
    job = _wait_job(signed_client, resp.json()["job_id"])
    assert job["status"] == "done", job
    assert downloaded_ids == ["file_new"]
    assert decrypt_container((folder_dir / "done.bin.modalcloud").read_bytes(), TEST_PASSWORD).data == existing_payload
    assert decrypt_container((folder_dir / "new.bin.modalcloud").read_bytes(), TEST_PASSWORD).data == b"new-data"


def test_stream_encrypt_direct_mode_with_expected_size_and_mismatch(tmp_path):
    salt = os.urandom(16)
    salt_b64 = base64.b64encode(salt).decode("ascii")
    key = derive_key(TEST_PASSWORD, salt)
    payload = os.urandom(512 * 1024 + 777)

    async def _gen():
        for i in range(0, len(payload), 100_000):
            yield payload[i : i + 100_000]

    # 1. Точное совпадение expected_size -> прямая запись без пересборки заголовка
    dest_exact = tmp_path / "exact.bin.modalcloud"
    plain_size, container_size = asyncio.run(
        gdrive_bridge.stream_encrypt_to_container(
            _gen(),
            dest_path=dest_exact,
            key=key,
            salt_b64=salt_b64,
            iterations=600_000,
            original_name="exact.bin",
            original_type="application/octet-stream",
            epoch="ep-1",
            max_size=10 * 1024 * 1024,
            quota_check_fn=lambda _n: None,
            expected_size=len(payload),
        )
    )
    assert plain_size == len(payload)
    assert container_size == dest_exact.stat().st_size
    dec_exact = decrypt_container(dest_exact.read_bytes(), TEST_PASSWORD)
    assert dec_exact.data == payload
    assert dec_exact.original_size == len(payload)

    # 2. Несовпадение длины числа в expected_size -> корректная перезапись заголовка
    dest_mismatch = tmp_path / "mismatch.bin.modalcloud"
    plain_size2, container_size2 = asyncio.run(
        gdrive_bridge.stream_encrypt_to_container(
            _gen(),
            dest_path=dest_mismatch,
            key=key,
            salt_b64=salt_b64,
            iterations=600_000,
            original_name="mismatch.bin",
            original_type="application/octet-stream",
            epoch="ep-1",
            max_size=10 * 1024 * 1024,
            quota_check_fn=lambda _n: None,
            expected_size=1,
        )
    )
    assert plain_size2 == len(payload)
    assert container_size2 == dest_mismatch.stat().st_size
    dec_mismatch = decrypt_container(dest_mismatch.read_bytes(), TEST_PASSWORD)
    assert dec_mismatch.data == payload
    assert dec_mismatch.original_size == len(payload)
    # Не должно остаться временных файлов в целевой папке
    assert [p.name for p in tmp_path.iterdir()] == sorted(["exact.bin.modalcloud", "mismatch.bin.modalcloud"])


def test_gdrive_oauth_folder_import_runs_in_parallel(vault_env, monkeypatch):
    signed_client, vault_dir = vault_env
    files_payloads = {f"f{i}": f"parallel-content-{i}".encode("utf-8") * 512 for i in range(4)}
    in_flight = 0
    max_in_flight = 0

    class _SlowBody(httpx.AsyncByteStream):
        def __init__(self, data: bytes):
            self._data = data

        async def __aiter__(self):
            nonlocal in_flight, max_in_flight
            in_flight += 1
            if in_flight > max_in_flight:
                max_in_flight = in_flight
            try:
                await asyncio.sleep(0.08)
                yield self._data
            finally:
                in_flight -= 1

    class ParallelMockTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            path = request.url.path
            url = str(request.url)
            if path == "/drive/v3/files/folder_par":
                return httpx.Response(
                    200,
                    json={"id": "folder_par", "name": "ParallelDir", "mimeType": "application/vnd.google-apps.folder"},
                )
            if path == "/drive/v3/files" and "q=" in url:
                children = [
                    {
                        "id": fid,
                        "name": f"{fid}.bin",
                        "mimeType": "application/octet-stream",
                        "size": str(len(data)),
                    }
                    for fid, data in files_payloads.items()
                ]
                return httpx.Response(200, json={"files": children})
            for fid, data in files_payloads.items():
                if path == f"/drive/v3/files/{fid}" and "alt=media" in url:
                    return httpx.Response(
                        200,
                        stream=_SlowBody(data),
                        headers={"Content-Length": str(len(data))},
                    )
            return httpx.Response(404)

    monkeypatch.setattr(
        modal_app,
        "_gdrive_http_client_factory",
        lambda: httpx.AsyncClient(transport=ParallelMockTransport(), follow_redirects=True),
    )

    salt = os.urandom(16)
    key = derive_key(TEST_PASSWORD, salt)
    resp = signed_client.post(
        "/api/gdrive/import",
        json={
            "mode": "oauth",
            "file_id": "folder_par",
            "access_token": "tok_ok",
            "key_b64": base64.b64encode(key).decode("ascii"),
            "salt_b64": base64.b64encode(salt).decode("ascii"),
            "iterations": 600_000,
        },
    )
    assert resp.status_code == 200, resp.text
    job = _wait_job(signed_client, resp.json()["job_id"])
    assert job["status"] == "done", job
    assert max_in_flight >= 2, f"Expected parallel downloads, got max_in_flight={max_in_flight}"
    for fid, expected_data in files_payloads.items():
        container_path = vault_dir / "ParallelDir" / f"{fid}.bin.modalcloud"
        assert container_path.is_file()
        assert decrypt_container(container_path.read_bytes(), TEST_PASSWORD).data == expected_data


def test_gdrive_cancel_job_endpoint(vault_env, monkeypatch):
    signed_client, _ = vault_env

    class HangStream(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b"start"
            await asyncio.sleep(5.0)
            yield b"end"

    class HangTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                stream=HangStream(),
                headers={
                    "Content-Type": "application/octet-stream",
                    "Content-Disposition": 'attachment; filename="hang.bin"',
                    "Content-Length": "1024",
                },
            )

    monkeypatch.setattr(
        modal_app,
        "_gdrive_http_client_factory",
        lambda: httpx.AsyncClient(transport=HangTransport(), follow_redirects=True),
    )

    salt = os.urandom(16)
    key = derive_key(TEST_PASSWORD, salt)
    resp = signed_client.post(
        "/api/gdrive/import",
        json={
            "mode": "public",
            "url": "https://drive.google.com/file/d/hang_file_id_12345/view",
            "key_b64": base64.b64encode(key).decode("ascii"),
            "salt_b64": base64.b64encode(salt).decode("ascii"),
            "iterations": 600_000,
        },
    )
    assert resp.status_code == 200, resp.text
    job_id = resp.json()["job_id"]

    cancel_resp = signed_client.post(f"/api/gdrive/jobs/{job_id}/cancel")
    assert cancel_resp.status_code == 200, cancel_resp.text
    payload = cancel_resp.json()
    assert payload["ok"] is True
    assert payload["job"]["status"] == "cancelled"

    status_resp = signed_client.get(f"/api/gdrive/jobs/{job_id}")
    assert status_resp.status_code == 200
    assert status_resp.json()["status"] == "cancelled"

    missing_resp = signed_client.post("/api/gdrive/jobs/nonexistent_job_id/cancel")
    assert missing_resp.status_code == 404


def test_long_cyrillic_filename_utf8_byte_limit():
    long_cyrillic = (
        "Китайское облачное хранилище данных Yunpan 360. 36 Терабайт в облаке бесплатно "
        "Хотите Легко Блог RomWeb реальное использование технологий.html"
    )
    sanitized = modal_app.sanitize_filename(long_cyrillic)
    assert len(sanitized.encode("utf-8")) <= 200

    sanitized_with_suffix = modal_app.sanitize_filename(f"{long_cyrillic}.modalcloud")
    assert sanitized_with_suffix.endswith(".modalcloud")
    assert len(sanitized_with_suffix.encode("utf-8")) <= 200

    container_name = gdrive_bridge.container_filename_for(long_cyrillic, modal_app.sanitize_filename)
    assert container_name.endswith(".modalcloud")
    assert len(container_name.encode("utf-8")) <= 200
    # Включая запас под временные файлы .<name>.<token>.part2.tmp (лимит Linux = 255 байт)
    assert len(f".{container_name}.0123456789ab.part2.tmp".encode("utf-8")) <= 255


def test_gdrive_oauth_folder_import_retries_remote_protocol_error(vault_env, monkeypatch):
    signed_client, vault_dir = vault_env
    list_attempts = 0
    download_attempts = 0

    class FlakyTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            nonlocal list_attempts, download_attempts
            url = str(request.url)
            if "/drive/v3/files/folder_flaky" in url and "fields=" in url:
                return httpx.Response(
                    200,
                    json={
                        "id": "folder_flaky",
                        "name": "FlakyFolder",
                        "mimeType": "application/vnd.google-apps.folder",
                    },
                )
            if "/drive/v3/files?" in url and "q=" in url:
                list_attempts += 1
                if list_attempts == 1:
                    raise httpx.RemoteProtocolError("Server disconnected without sending a response.")
                return httpx.Response(
                    200,
                    json={
                        "files": [
                            {
                                "id": "file_ok_1",
                                "name": "data.bin",
                                "mimeType": "application/octet-stream",
                                "size": "11",
                            }
                        ]
                    },
                )
            if "/drive/v3/files/file_ok_1?" in url and "alt=media" in url:
                download_attempts += 1
                if download_attempts == 1:
                    raise httpx.RemoteProtocolError("Server disconnected mid-stream.")
                return httpx.Response(200, content=b"retry-works", headers={"content-length": "11"})
            return httpx.Response(404, json={"error": {"message": f"Unexpected URL: {url}"}})

    async def _no_sleep(_sec: float) -> None:
        return None

    monkeypatch.setattr(gdrive_bridge.asyncio, "sleep", _no_sleep)
    monkeypatch.setattr(
        modal_app,
        "_gdrive_http_client_factory",
        lambda: httpx.AsyncClient(transport=FlakyTransport(), follow_redirects=True),
    )

    salt = os.urandom(16)
    key = derive_key(TEST_PASSWORD, salt)
    resp = signed_client.post(
        "/api/gdrive/import",
        json={
            "mode": "oauth",
            "file_id": "folder_flaky",
            "access_token": "tok_ok",
            "key_b64": base64.b64encode(key).decode("ascii"),
            "salt_b64": base64.b64encode(salt).decode("ascii"),
            "iterations": 600_000,
        },
    )
    assert resp.status_code == 200, resp.text
    job = _wait_job(signed_client, resp.json()["job_id"])
    assert job["status"] == "done", job
    assert list_attempts == 2
    assert download_attempts == 2
    imported_file = vault_dir / "FlakyFolder" / "data.bin.modalcloud"
    assert imported_file.is_file()
    assert decrypt_container(imported_file.read_bytes(), TEST_PASSWORD).data == b"retry-works"


def test_oauth_parallel_range_download_with_chunk_retry(vault_env, monkeypatch):
    signed_client, vault_dir = vault_env
    payload = os.urandom(1200 * 1024)  # 1.2 МБ -> 5 чанков по 256 КБ
    chunk_requests = []
    flaky_chunk_failed = False

    class RangeTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            nonlocal flaky_chunk_failed
            url = str(request.url)
            if url.startswith("https://www.googleapis.com/drive/v3/files/big_file_1?fields="):
                return httpx.Response(
                    200,
                    json={
                        "id": "big_file_1",
                        "name": "big_video.bin",
                        "mimeType": "application/octet-stream",
                        "size": str(len(payload)),
                    },
                )
            if "/drive/v3/files/big_file_1?" in url and "alt=media" in url:
                range_hdr = request.headers.get("range")
                assert range_hdr and range_hdr.startswith("bytes="), range_hdr
                start_s, end_s = range_hdr[6:].split("-", 1)
                start, end = int(start_s), int(end_s)
                chunk_requests.append((start, end))
                if start == 256 * 1024 and not flaky_chunk_failed:
                    flaky_chunk_failed = True
                    raise httpx.ReadTimeout("Chunk read timeout")
                part = payload[start : end + 1]
                return httpx.Response(
                    206,
                    content=part,
                    headers={"Content-Range": f"bytes {start}-{end}/{len(payload)}"},
                )
            return httpx.Response(404, json={"error": {"message": f"Unexpected URL: {url}"}})

    async def _no_sleep(_sec: float) -> None:
        return None

    monkeypatch.setattr(gdrive_bridge.asyncio, "sleep", _no_sleep)
    monkeypatch.setattr(gdrive_bridge, "RANGE_CHUNK_SIZE", 256 * 1024)
    monkeypatch.setattr(gdrive_bridge, "RANGE_MIN_SIZE", 512 * 1024)
    monkeypatch.setattr(
        modal_app,
        "_gdrive_http_client_factory",
        lambda: httpx.AsyncClient(transport=RangeTransport(), follow_redirects=True),
    )

    salt = os.urandom(16)
    key = derive_key(TEST_PASSWORD, salt)
    resp = signed_client.post(
        "/api/gdrive/import",
        json={
            "mode": "oauth",
            "file_id": "big_file_1",
            "access_token": "tok_ok",
            "key_b64": base64.b64encode(key).decode("ascii"),
            "salt_b64": base64.b64encode(salt).decode("ascii"),
            "iterations": 600_000,
        },
    )
    assert resp.status_code == 200, resp.text
    job = _wait_job(signed_client, resp.json()["job_id"])
    assert job["status"] == "done", job
    assert flaky_chunk_failed is True
    assert len(chunk_requests) == 6  # 5 чанков + 1 ретрай упавшего чанка

    imported_file = vault_dir / "big_video.bin.modalcloud"
    assert imported_file.is_file()
    assert decrypt_container(imported_file.read_bytes(), TEST_PASSWORD).data == payload


def test_resumable_upload_recovers_after_transient_error(tmp_path, monkeypatch):
    payload = os.urandom(600 * 1024)
    plain_file = tmp_path / "export.bin"
    plain_file.write_bytes(payload)

    received = bytearray()
    chunk_puts = 0
    status_queries = 0

    class UploadFlakyTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            nonlocal chunk_puts, status_queries
            url = str(request.url)
            if request.method == "POST" and "uploadType=resumable" in url:
                return httpx.Response(
                    200,
                    headers={"Location": "https://upload.example/session/abc"},
                )
            if request.method == "PUT" and url == "https://upload.example/session/abc":
                cr = request.headers.get("content-range", "")
                if cr.startswith("bytes */"):
                    status_queries += 1
                    if len(received) == 0:
                        return httpx.Response(308)
                    return httpx.Response(308, headers={"Range": f"bytes=0-{len(received) - 1}"})

                chunk_puts += 1
                if chunk_puts == 2:
                    raise httpx.RemoteProtocolError("Socket dropped mid-upload")

                range_part = cr.split(" ", 1)[1].split("/", 1)[0]
                start_s, end_s = range_part.split("-", 1)
                start, end = int(start_s), int(end_s)
                assert start == len(received)
                body = request.content
                assert len(body) == (end - start + 1)
                received.extend(body)
                if len(received) < len(payload):
                    return httpx.Response(308, headers={"Range": f"bytes=0-{len(received) - 1}"})
                return httpx.Response(
                    200,
                    json={"id": "drv_123", "name": "export.bin", "size": str(len(payload))},
                )
            return httpx.Response(404)

    async def _no_sleep(_sec: float) -> None:
        return None

    monkeypatch.setattr(gdrive_bridge.asyncio, "sleep", _no_sleep)
    monkeypatch.setattr(gdrive_bridge, "UPLOAD_CHUNK_SIZE", 256 * 1024)

    async def _run():
        async with httpx.AsyncClient(transport=UploadFlakyTransport()) as client:
            return await gdrive_bridge.upload_to_gdrive_resumable(
                client=client,
                plain_path=plain_file,
                file_name="export.bin",
                mime_type="application/octet-stream",
                access_token="tok_ok",
            )

    res = asyncio.run(_run())
    assert res["drive_file_id"] == "drv_123"
    assert status_queries == 1
    assert bytes(received) == payload


def test_import_oauth_range_retries_transient_403_and_abuse_ack(tmp_path, monkeypatch):
    payload = os.urandom(300 * 1024)
    salt = os.urandom(16)
    key = derive_key(TEST_PASSWORD, salt)
    salt_b64 = base64.b64encode(salt).decode("ascii")
    saw_rate_limit = False
    saw_abuse_ack = False

    class Drive403Transport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            nonlocal saw_rate_limit, saw_abuse_ack
            url = str(request.url)
            if "/files/f_403" in url and "alt=media" not in url:
                return httpx.Response(
                    200,
                    json={
                        "id": "f_403",
                        "name": "big_video.mp4",
                        "mimeType": "video/mp4",
                        "size": str(len(payload)),
                    },
                )
            if "/files/f_403" in url and "alt=media" in url:
                range_hdr = request.headers.get("range", "")
                if not saw_rate_limit:
                    saw_rate_limit = True
                    return httpx.Response(
                        403,
                        json={
                            "error": {
                                "code": 403,
                                "message": "User rate limit exceeded.",
                                "errors": [{"reason": "userRateLimitExceeded", "message": "User rate limit exceeded."}],
                            }
                        },
                    )
                if "acknowledgeAbuse=true" not in url:
                    return httpx.Response(
                        403,
                        json={
                            "error": {
                                "code": 403,
                                "message": "Abusive file",
                                "errors": [{"reason": "cannotDownloadAbusiveFile", "message": "Abusive file"}],
                            }
                        },
                    )
                saw_abuse_ack = True
                spec = range_hdr.split("=", 1)[1]
                start_s, end_s = spec.split("-", 1)
                start, end = int(start_s), int(end_s)
                chunk = payload[start : end + 1]
                return httpx.Response(
                    206,
                    content=chunk,
                    headers={"Content-Range": f"bytes {start}-{end}/{len(payload)}"},
                )
            return httpx.Response(404)

    async def _no_sleep(_sec: float) -> None:
        return None

    monkeypatch.setattr(gdrive_bridge.asyncio, "sleep", _no_sleep)
    monkeypatch.setattr(gdrive_bridge, "RANGE_MIN_SIZE", 64 * 1024)
    monkeypatch.setattr(gdrive_bridge, "RANGE_CHUNK_SIZE", 128 * 1024)

    async def _run():
        async with httpx.AsyncClient(transport=Drive403Transport()) as client:
            return await gdrive_bridge.import_from_gdrive_oauth(
                client=client,
                file_id="f_403",
                access_token="tok_ok",
                dest_dir=tmp_path,
                sanitize_fn=lambda n: n or "file",
                key=key,
                salt_b64=salt_b64,
                iterations=600_000,
                epoch="1",
                max_size=10 * 1024 * 1024,
                quota_check_fn=lambda _sz: None,
            )

    res = asyncio.run(_run())
    assert saw_rate_limit
    assert saw_abuse_ack
    dec = decrypt_container(res["dest_path"].read_bytes(), TEST_PASSWORD)
    assert dec.data == payload


def test_raise_drive_http_error_includes_filename_and_reason():
    body = json.dumps({
        "error": {
            "code": 403,
            "message": "The user does not have sufficient permissions for this file.",
            "errors": [{"reason": "cannotDownloadFile", "message": "Download disabled"}],
        }
    })
    with pytest.raises(ValueError) as exc_info:
        gdrive_bridge._raise_drive_http_error(403, body, file_name="secret_part.zip")
    msg = str(exc_info.value)
    assert "secret_part.zip" in msg
    assert "запретил скачивание" in msg


def test_import_public_range_refreshes_expired_signed_url(tmp_path, monkeypatch):
    payload = os.urandom(300 * 1024)
    salt = os.urandom(16)
    key = derive_key(TEST_PASSWORD, salt)
    salt_b64 = base64.b64encode(salt).decode("ascii")
    token_gen = 0

    class PublicExpiringTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            nonlocal token_gen
            url = str(request.url)
            if "drive.usercontent.google.com/download" in url and "range" not in request.headers:
                token_gen += 1
                return httpx.Response(
                    302,
                    headers={"Location": f"https://cdn.example.com/signed_v{token_gen}"},
                )
            if url.startswith("https://cdn.example.com/signed_v"):
                range_hdr = request.headers.get("range", "")
                if not range_hdr:
                    return httpx.Response(
                        200,
                        content=payload[:64],
                        headers={
                            "Content-Length": str(len(payload)),
                            "Content-Disposition": 'attachment; filename="archive_030325.bin"',
                            "Content-Type": "application/octet-stream",
                        },
                    )
                spec = range_hdr.split("=", 1)[1]
                start_s, end_s = spec.split("-", 1)
                start, end = int(start_s), int(end_s)
                if url.endswith("signed_v1") and start > 0:
                    return httpx.Response(403, content="<html>Signed URL expired</html>")
                chunk = payload[start : end + 1]
                return httpx.Response(
                    206,
                    content=chunk,
                    headers={"Content-Range": f"bytes {start}-{end}/{len(payload)}"},
                )
            return httpx.Response(404)

    monkeypatch.setattr(gdrive_bridge, "RANGE_MIN_SIZE", 64 * 1024)
    monkeypatch.setattr(gdrive_bridge, "RANGE_CHUNK_SIZE", 128 * 1024)
    monkeypatch.setattr(gdrive_bridge, "RANGE_DOWNLOAD_CONCURRENCY", 1)

    async def _run():
        async with httpx.AsyncClient(transport=PublicExpiringTransport()) as client:
            return await gdrive_bridge.import_from_gdrive_public(
                client=client,
                url_or_id="1AbC_dEfGhIjKlMnOpQrStUvWxYz012345",
                dest_dir=tmp_path,
                sanitize_fn=lambda n: n or "file",
                key=key,
                salt_b64=salt_b64,
                iterations=600_000,
                epoch="1",
                max_size=10 * 1024 * 1024,
                quota_check_fn=lambda _sz: None,
            )

    res = asyncio.run(_run())
    assert token_gen >= 2
    dec = decrypt_container(res["dest_path"].read_bytes(), TEST_PASSWORD)
    assert dec.data == payload


def test_retry_delay_respects_retry_after_and_logs(caplog):
    resp = httpx.Response(429, headers={"Retry-After": "7"})
    with caplog.at_level("WARNING", logger="modalcloud.gdrive"):
        delay = gdrive_bridge._retry_delay_for_response(resp, 0, base_delay=0.5, context="big.bin")
    assert delay == 7.0
    assert "429" in caplog.text
    assert "big.bin" in caplog.text


def test_retry_delay_403_rate_limit_backoff_jitter_and_cap():
    resp = httpx.Response(403)
    d0 = gdrive_bridge._retry_delay_for_response(resp, 0, base_delay=0.5, context="chunk")
    assert 1.5 * 0.75 <= d0 <= 1.5 * 1.25
    d_high = gdrive_bridge._retry_delay_for_response(resp, 6, base_delay=0.5, context="chunk")
    assert 30.0 * 0.75 <= d_high <= 30.0 * 1.25
    resp_ra = httpx.Response(403, headers={"Retry-After": "12"})
    assert gdrive_bridge._retry_delay_for_response(resp_ra, 0, base_delay=0.5) == 12.0


def test_range_download_survives_six_transient_403_rate_limits(tmp_path, monkeypatch):
    payload = os.urandom(200 * 1024)
    salt = os.urandom(16)
    key = derive_key(TEST_PASSWORD, salt)
    salt_b64 = base64.b64encode(salt).decode("ascii")
    failures_left = 6
    sleeps: list[float] = []

    class Heavy403Transport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            nonlocal failures_left
            url = str(request.url)
            if "/files/f_heavy403" in url and "alt=media" not in url:
                return httpx.Response(
                    200,
                    json={
                        "id": "f_heavy403",
                        "name": "heavy.bin",
                        "mimeType": "application/octet-stream",
                        "size": str(len(payload)),
                    },
                )
            if "/files/f_heavy403" in url and "alt=media" in url:
                if failures_left > 0:
                    failures_left -= 1
                    return httpx.Response(
                        403,
                        json={
                            "error": {
                                "code": 403,
                                "message": "User rate limit exceeded.",
                                "errors": [{"reason": "userRateLimitExceeded", "message": "User rate limit exceeded."}],
                            }
                        },
                    )
                range_hdr = request.headers.get("range", "")
                spec = range_hdr.split("=", 1)[1]
                start_s, end_s = spec.split("-", 1)
                start, end = int(start_s), int(end_s)
                return httpx.Response(
                    206,
                    content=payload[start : end + 1],
                    headers={"Content-Range": f"bytes {start}-{end}/{len(payload)}"},
                )
            return httpx.Response(404)

    async def _record_sleep(sec: float) -> None:
        sleeps.append(sec)

    monkeypatch.setattr(gdrive_bridge.asyncio, "sleep", _record_sleep)
    monkeypatch.setattr(gdrive_bridge, "RANGE_MIN_SIZE", 64 * 1024)
    monkeypatch.setattr(gdrive_bridge, "RANGE_CHUNK_SIZE", 128 * 1024)
    monkeypatch.setattr(gdrive_bridge, "RANGE_DOWNLOAD_CONCURRENCY", 1)

    async def _run():
        async with httpx.AsyncClient(transport=Heavy403Transport()) as client:
            return await gdrive_bridge.import_from_gdrive_oauth(
                client=client,
                file_id="f_heavy403",
                access_token="tok_ok",
                dest_dir=tmp_path,
                sanitize_fn=lambda n: n or "file",
                key=key,
                salt_b64=salt_b64,
                iterations=600_000,
                epoch="1",
                max_size=10 * 1024 * 1024,
                quota_check_fn=lambda _sz: None,
            )

    res = asyncio.run(_run())
    assert failures_left == 0
    assert len(sleeps) == 6
    assert sum(sleeps) >= 45.0
    dec = decrypt_container(res["dest_path"].read_bytes(), TEST_PASSWORD)
    assert dec.data == payload


def test_storage_used_cache_incremental_adjust_and_http_client(vault_env):
    _signed_client, vault_dir = vault_env
    sample = vault_dir / "sample.bin"
    sample.write_bytes(b"1234567890")
    modal_app._storage_used_cache["root"] = None

    initial = modal_app.storage_used_bytes()
    assert initial >= 10

    modal_app.adjust_storage_used_cache(500)
    assert modal_app.storage_used_bytes() == initial + 500

    async def _check_client():
        async with modal_app._gdrive_http_client_factory() as client:
            assert isinstance(client, httpx.AsyncClient)

    asyncio.run(_check_client())


def test_pipelined_write_encrypted_stream_propagates_quota_error(tmp_path, monkeypatch):
    salt = os.urandom(16)
    salt_b64 = base64.b64encode(salt).decode("ascii")
    key = derive_key(TEST_PASSWORD, salt)
    monkeypatch.setattr(gdrive_bridge, "STREAM_CHUNK_SIZE", 64 * 1024)

    async def _gen():
        for _ in range(8):
            yield b"a" * (64 * 1024)

    def _fail_quota(_incoming: int) -> None:
        raise RuntimeError("quota exceeded")

    async def _run():
        await gdrive_bridge.stream_encrypt_to_container(
            _gen(),
            dest_path=tmp_path / "fail.modalcloud",
            key=key,
            salt_b64=salt_b64,
            iterations=600_000,
            original_name="fail.bin",
            original_type="application/octet-stream",
            epoch="1",
            max_size=10 * 1024 * 1024,
            quota_check_fn=_fail_quota,
            expected_size=8 * 64 * 1024,
        )

    with pytest.raises(RuntimeError, match="quota exceeded"):
        asyncio.run(_run())


def test_compute_drive_folder_size_recursive_and_paginated():
    from desktop_client.gdrive_oauth import compute_drive_folder_size

    class MockFolderTransport(httpx.BaseTransport):
        def handle_request(self, request: httpx.Request) -> httpx.Response:
            q = request.url.params.get("q", "")
            page_token = request.url.params.get("pageToken", "")
            if "'root_folder' in parents" in q and not page_token:
                return httpx.Response(
                    200,
                    json={
                        "files": [
                            {"id": "f1", "mimeType": "application/octet-stream", "size": "1000"},
                            {"id": "sub1", "mimeType": "application/vnd.google-apps.folder"},
                            {"id": "short1", "mimeType": "application/vnd.google-apps.shortcut"},
                        ],
                        "nextPageToken": "page2",
                    },
                )
            if "'root_folder' in parents" in q and page_token == "page2":
                return httpx.Response(
                    200,
                    json={
                        "files": [
                            {"id": "doc1", "mimeType": "application/vnd.google-apps.document"},
                        ],
                    },
                )
            if "'sub1' in parents" in q:
                return httpx.Response(
                    200,
                    json={
                        "files": [
                            {"id": "f2", "mimeType": "application/octet-stream", "size": "2500"},
                        ],
                    },
                )
            return httpx.Response(200, json={"files": []})

    with httpx.Client(transport=MockFolderTransport()) as client:
        stats = compute_drive_folder_size("tok", "root_folder", client=client)

    assert stats == {"total_bytes": 3500, "file_count": 3, "folder_count": 1}


def test_import_folder_reports_total_bytes_with_google_doc_present(tmp_path):
    payload = b"Folder file payload"
    salt = os.urandom(16)
    salt_b64 = base64.b64encode(salt).decode("ascii")
    key = derive_key(TEST_PASSWORD, salt)
    seen_totals: list[Optional[int]] = []

    class FolderWithDocTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if "/drive/v3/files/fold_doc" in url and "alt=media" not in url:
                return httpx.Response(
                    200,
                    json={"id": "fold_doc", "name": "MyFolder", "mimeType": "application/vnd.google-apps.folder"},
                )
            if "/drive/v3/files?" in url:
                return httpx.Response(
                    200,
                    json={
                        "files": [
                            {
                                "id": "bin1",
                                "name": "data.bin",
                                "mimeType": "application/octet-stream",
                                "size": str(len(payload)),
                            },
                            {
                                "id": "doc1",
                                "name": "Notes",
                                "mimeType": "application/vnd.google-apps.document",
                            },
                        ]
                    },
                )
            if "/drive/v3/files/bin1" in url and "alt=media" in url:
                return httpx.Response(200, content=payload, headers={"Content-Length": str(len(payload))})
            if "/drive/v3/files/doc1/export" in url:
                return httpx.Response(200, content=b"PDFBYTES")
            return httpx.Response(404)

    async def _run():
        async with httpx.AsyncClient(transport=FolderWithDocTransport()) as client:
            return await gdrive_bridge.import_from_gdrive_oauth(
                client=client,
                file_id="fold_doc",
                access_token="tok",
                dest_dir=tmp_path,
                sanitize_fn=modal_app.sanitize_filename,
                key=key,
                salt_b64=salt_b64,
                iterations=600_000,
                epoch="1",
                max_size=10 * 1024 * 1024,
                quota_check_fn=lambda _sz: None,
                progress_cb=lambda _tr, tot: seen_totals.append(tot),
            )

    res = asyncio.run(_run())
    assert res["is_folder"] is True
    assert any(t is not None and t >= len(payload) for t in seen_totals)


def test_start_gdrive_import_accepts_expected_total_bytes(vault_env, monkeypatch):
    signed_client, _vault_dir = vault_env

    async def _fake_import(**_kwargs):
        await asyncio.sleep(0.05)
        return {
            "dest_path": _vault_dir / "item.modalcloud",
            "original_name": "item",
            "original_size": 1234,
            "container_size": 1300,
        }

    monkeypatch.setattr(gdrive_bridge, "import_from_gdrive_oauth", _fake_import)
    salt = os.urandom(16)
    key = derive_key(TEST_PASSWORD, salt)
    resp = signed_client.post(
        "/api/gdrive/import",
        json={
            "mode": "oauth",
            "file_id": "fold_123",
            "access_token": "tok",
            "expected_total_bytes": 987654,
            "key_b64": base64.b64encode(key).decode("ascii"),
            "salt_b64": base64.b64encode(salt).decode("ascii"),
        },
    )
    assert resp.status_code == 200
    job_id = resp.json()["job_id"]
    jobs_resp = signed_client.get("/api/gdrive/jobs")
    assert jobs_resp.status_code == 200
    job = next(j for j in jobs_resp.json()["jobs"] if j["id"] == job_id)
    assert job["total_bytes"] == 987654
    _wait_job(signed_client, job_id)


def test_import_oauth_retries_non_json_html_403_and_download_quota(tmp_path, monkeypatch):
    payload = b"Recovered after HTML 403 and downloadQuotaExceeded!"
    salt = os.urandom(16)
    key = derive_key(TEST_PASSWORD, salt)
    salt_b64 = base64.b64encode(salt).decode("ascii")
    attempts = 0

    class HtmlAndQuota403Transport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            nonlocal attempts
            url = str(request.url)
            if "/files/f_html_quota" in url and "alt=media" not in url:
                return httpx.Response(
                    200,
                    json={
                        "id": "f_html_quota",
                        "name": "weights.bin",
                        "mimeType": "application/octet-stream",
                        "size": str(len(payload)),
                    },
                )
            if "/files/f_html_quota" in url and "alt=media" in url:
                attempts += 1
                if attempts == 1:
                    return httpx.Response(
                        403,
                        content="<html><body>403 Forbidden from Google edge</body></html>",
                        headers={"Content-Type": "text/html"},
                    )
                if attempts == 2:
                    return httpx.Response(
                        403,
                        json={
                            "error": {
                                "code": 403,
                                "message": "The download quota for this file has been exceeded.",
                                "errors": [
                                    {
                                        "reason": "downloadQuotaExceeded",
                                        "message": "The download quota for this file has been exceeded.",
                                    }
                                ],
                            }
                        },
                    )
                return httpx.Response(
                    200,
                    content=payload,
                    headers={"Content-Length": str(len(payload))},
                )
            return httpx.Response(404)

    async def _no_sleep(_sec: float) -> None:
        return None

    monkeypatch.setattr(gdrive_bridge.asyncio, "sleep", _no_sleep)

    async def _run():
        async with httpx.AsyncClient(transport=HtmlAndQuota403Transport()) as client:
            return await gdrive_bridge.import_from_gdrive_oauth(
                client=client,
                file_id="f_html_quota",
                access_token="tok_ok",
                dest_dir=tmp_path,
                sanitize_fn=lambda n: n or "file",
                key=key,
                salt_b64=salt_b64,
                iterations=600_000,
                epoch="1",
                max_size=10 * 1024 * 1024,
                quota_check_fn=lambda _sz: None,
            )

    res = asyncio.run(_run())
    assert attempts == 3
    assert decrypt_container(res["dest_path"].read_bytes(), TEST_PASSWORD).data == payload


def test_folder_import_recovers_failed_file_on_cooldown_retry_pass(vault_env, monkeypatch):
    signed_client, vault_dir = vault_env
    ok_payload = b"Healthy file payload"
    flaky_payload = b"Flaky file recovered on cooldown pass"
    flaky_attempts = 0
    cooldown_sleeps: list[float] = []

    class CooldownPassTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            nonlocal flaky_attempts
            url = str(request.url)
            if "/files/fold_cd" in url and "alt=media" not in url:
                return httpx.Response(
                    200,
                    json={
                        "id": "fold_cd",
                        "name": "030325",
                        "mimeType": "application/vnd.google-apps.folder",
                    },
                )
            if "/drive/v3/files?" in url:
                return httpx.Response(
                    200,
                    json={
                        "files": [
                            {
                                "id": "f_ok",
                                "name": "ok.bin",
                                "mimeType": "application/octet-stream",
                                "size": str(len(ok_payload)),
                            },
                            {
                                "id": "f_flaky",
                                "name": "flaky.bin",
                                "mimeType": "application/octet-stream",
                                "size": str(len(flaky_payload)),
                            },
                        ]
                    },
                )
            if "/files/f_ok" in url and "alt=media" in url:
                return httpx.Response(
                    200, content=ok_payload, headers={"Content-Length": str(len(ok_payload))}
                )
            if "/files/f_flaky" in url and "alt=media" in url:
                flaky_attempts += 1
                # Исчерпываем все _MAX_DRIVE_RETRIES в первом проходе, чтобы сработал cooldown-повтор
                if flaky_attempts <= gdrive_bridge._MAX_DRIVE_RETRIES:
                    return httpx.Response(
                        403,
                        json={
                            "error": {
                                "code": 403,
                                "message": "User rate limit exceeded.",
                                "errors": [
                                    {"reason": "userRateLimitExceeded", "message": "User rate limit exceeded."}
                                ],
                            }
                        },
                    )
                return httpx.Response(
                    200, content=flaky_payload, headers={"Content-Length": str(len(flaky_payload))}
                )
            return httpx.Response(404)

    async def _fast_sleep(sec: float) -> None:
        cooldown_sleeps.append(sec)

    monkeypatch.setattr(gdrive_bridge.asyncio, "sleep", _fast_sleep)
    monkeypatch.setattr(
        modal_app,
        "_gdrive_http_client_factory",
        lambda: httpx.AsyncClient(transport=CooldownPassTransport(), follow_redirects=True),
    )

    salt = os.urandom(16)
    key = derive_key(TEST_PASSWORD, salt)
    resp = signed_client.post(
        "/api/gdrive/import",
        json={
            "mode": "oauth",
            "file_id": "fold_cd",
            "access_token": "tok_ok",
            "key_b64": base64.b64encode(key).decode("ascii"),
            "salt_b64": base64.b64encode(salt).decode("ascii"),
            "iterations": 600_000,
        },
    )
    assert resp.status_code == 200, resp.text
    job = _wait_job(signed_client, resp.json()["job_id"])
    assert job["status"] == "done", job
    assert job.get("files_failed", 0) == 0
    assert job.get("warning") is None
    assert gdrive_bridge._FOLDER_RETRY_COOLDOWNS[0] in cooldown_sleeps

    base = vault_dir / "030325"
    assert decrypt_container((base / "ok.bin.modalcloud").read_bytes(), TEST_PASSWORD).data == ok_payload
    assert decrypt_container((base / "flaky.bin.modalcloud").read_bytes(), TEST_PASSWORD).data == flaky_payload


def test_folder_import_skips_permanently_blocked_file_without_aborting_folder(vault_env, monkeypatch):
    signed_client, vault_dir = vault_env
    ok_payload = b"Allowed file stays intact"

    class PartialBlockedTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if "/files/fold_partial" in url and "alt=media" not in url:
                return httpx.Response(
                    200,
                    json={
                        "id": "fold_partial",
                        "name": "MixedFolder",
                        "mimeType": "application/vnd.google-apps.folder",
                    },
                )
            if "/drive/v3/files?" in url:
                return httpx.Response(
                    200,
                    json={
                        "files": [
                            {
                                "id": "f_good",
                                "name": "good.bin",
                                "mimeType": "application/octet-stream",
                                "size": str(len(ok_payload)),
                            },
                            {
                                "id": "f_locked",
                                "name": "locked.bin",
                                "mimeType": "application/octet-stream",
                                "size": "128",
                            },
                        ]
                    },
                )
            if "/files/f_good" in url and "alt=media" in url:
                return httpx.Response(
                    200, content=ok_payload, headers={"Content-Length": str(len(ok_payload))}
                )
            if "/files/f_locked" in url and "alt=media" in url:
                return httpx.Response(
                    403,
                    json={
                        "error": {
                            "code": 403,
                            "message": "The user does not have sufficient permissions for this file.",
                            "errors": [{"reason": "cannotDownloadFile", "message": "Download disabled"}],
                        }
                    },
                )
            return httpx.Response(404)

    monkeypatch.setattr(
        modal_app,
        "_gdrive_http_client_factory",
        lambda: httpx.AsyncClient(transport=PartialBlockedTransport(), follow_redirects=True),
    )

    salt = os.urandom(16)
    key = derive_key(TEST_PASSWORD, salt)
    resp = signed_client.post(
        "/api/gdrive/import",
        json={
            "mode": "oauth",
            "file_id": "fold_partial",
            "access_token": "tok_ok",
            "key_b64": base64.b64encode(key).decode("ascii"),
            "salt_b64": base64.b64encode(salt).decode("ascii"),
            "iterations": 600_000,
        },
    )
    assert resp.status_code == 200, resp.text
    job = _wait_job(signed_client, resp.json()["job_id"])
    assert job["status"] == "done", job
    assert job["files_failed"] == 1
    assert len(job["failed_files"]) == 1
    assert job["failed_files"][0]["name"] == "locked.bin"
    assert "locked.bin" in (job.get("warning") or "")

    good_container = vault_dir / "MixedFolder" / "good.bin.modalcloud"
    assert good_container.is_file()
    assert decrypt_container(good_container.read_bytes(), TEST_PASSWORD).data == ok_payload
    assert not (vault_dir / "MixedFolder" / "locked.bin.modalcloud").exists()


def test_folder_import_aborts_immediately_on_fatal_quota_or_auth_error(vault_env, monkeypatch):
    from fastapi import HTTPException

    signed_client, _vault_dir = vault_env

    # 1) 401 без refresh_token должен немедленно завершить импорт папки ошибкой
    class Auth401Transport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if "/files/fold_fatal_auth" in url and "alt=media" not in url:
                return httpx.Response(
                    200,
                    json={
                        "id": "fold_fatal_auth",
                        "name": "AuthFail",
                        "mimeType": "application/vnd.google-apps.folder",
                    },
                )
            if "/drive/v3/files?" in url:
                return httpx.Response(
                    200,
                    json={
                        "files": [
                            {
                                "id": "f_1",
                                "name": "a.bin",
                                "mimeType": "application/octet-stream",
                                "size": "16",
                            },
                        ]
                    },
                )
            if "/files/f_1" in url and "alt=media" in url:
                return httpx.Response(401, json={"error": {"code": 401, "message": "Invalid Credentials"}})
            return httpx.Response(404)

    monkeypatch.setattr(
        modal_app,
        "_gdrive_http_client_factory",
        lambda: httpx.AsyncClient(transport=Auth401Transport(), follow_redirects=True),
    )

    salt = os.urandom(16)
    key = derive_key(TEST_PASSWORD, salt)
    r_auth = signed_client.post(
        "/api/gdrive/import",
        json={
            "mode": "oauth",
            "file_id": "fold_fatal_auth",
            "access_token": "expired_tok",
            "key_b64": base64.b64encode(key).decode("ascii"),
            "salt_b64": base64.b64encode(salt).decode("ascii"),
        },
    )
    assert r_auth.status_code == 200
    job_auth = _wait_job(signed_client, r_auth.json()["job_id"])
    assert job_auth["status"] == "error"
    assert "Токен доступа Google Drive истёк" in (job_auth.get("error") or "")

    # 2) Ошибка квоты хранилища Modal (HTTPException 413) должна немедленно остановить импорт папки
    class OkFileTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if "/files/fold_quota" in url and "alt=media" not in url:
                return httpx.Response(
                    200,
                    json={
                        "id": "fold_quota",
                        "name": "QuotaFail",
                        "mimeType": "application/vnd.google-apps.folder",
                    },
                )
            if "/drive/v3/files?" in url:
                return httpx.Response(
                    200,
                    json={
                        "files": [
                            {
                                "id": "f_q",
                                "name": "huge.bin",
                                "mimeType": "application/octet-stream",
                                "size": "1024",
                            },
                        ]
                    },
                )
            return httpx.Response(200, content=b"x" * 1024)

    def _fail_quota(_incoming: int) -> None:
        raise HTTPException(status_code=413, detail="Превышена квота хранилища (1 ТБ).")

    monkeypatch.setattr(modal_app, "check_quota", _fail_quota)
    monkeypatch.setattr(
        modal_app,
        "_gdrive_http_client_factory",
        lambda: httpx.AsyncClient(transport=OkFileTransport(), follow_redirects=True),
    )

    r_quota = signed_client.post(
        "/api/gdrive/import",
        json={
            "mode": "oauth",
            "file_id": "fold_quota",
            "access_token": "ok_tok",
            "key_b64": base64.b64encode(key).decode("ascii"),
            "salt_b64": base64.b64encode(salt).decode("ascii"),
        },
    )
    assert r_quota.status_code == 200
    job_quota = _wait_job(signed_client, r_quota.json()["job_id"])
    assert job_quota["status"] == "error"
    assert "квота хранилища" in (job_quota.get("error") or "").lower()


def test_token_manager_refresh_retries_transient_error(monkeypatch):
    calls = 0

    class FlakyTokenTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise httpx.ConnectError("Temporary DNS glitch")
            if calls == 2:
                return httpx.Response(503, json={"error": "temporarily_unavailable"})
            return httpx.Response(200, json={"access_token": "refreshed_ok_tok", "expires_in": 3600})

    async def _no_sleep(_sec: float) -> None:
        return None

    monkeypatch.setattr(gdrive_bridge.asyncio, "sleep", _no_sleep)
    tm = gdrive_bridge.GDriveTokenManager(
        access_token="old_tok",
        refresh_token="ref_tok",
        client_id="cid_1",
        client_secret="csec_1",
    )

    async def _run():
        async with httpx.AsyncClient(transport=FlakyTokenTransport()) as client:
            return await tm.refresh(client, "old_tok")

    new_tok = asyncio.run(_run())
    assert new_tok == "refreshed_ok_tok"
    assert tm.access_token == "refreshed_ok_tok"
    assert calls == 3


def test_resumable_upload_retries_transient_403(tmp_path, monkeypatch):
    payload = os.urandom(300 * 1024)
    plain_file = tmp_path / "export_403.bin"
    plain_file.write_bytes(payload)

    received = bytearray()
    saw_403 = False

    class Upload403Transport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            nonlocal saw_403
            url = str(request.url)
            if request.method == "POST" and "uploadType=resumable" in url:
                return httpx.Response(
                    200,
                    headers={"Location": "https://upload.example/session/403test"},
                )
            if request.method == "PUT" and url == "https://upload.example/session/403test":
                cr = request.headers.get("content-range", "")
                if cr.startswith("bytes */"):
                    if len(received) == 0:
                        return httpx.Response(308)
                    return httpx.Response(308, headers={"Range": f"bytes=0-{len(received) - 1}"})
                if not saw_403:
                    saw_403 = True
                    return httpx.Response(
                        403,
                        json={
                            "error": {
                                "code": 403,
                                "message": "User rate limit exceeded.",
                                "errors": [
                                    {"reason": "userRateLimitExceeded", "message": "User rate limit exceeded."}
                                ],
                            }
                        },
                    )
                range_part = cr.split(" ", 1)[1].split("/", 1)[0]
                start_s, end_s = range_part.split("-", 1)
                start, end = int(start_s), int(end_s)
                body = request.content
                assert len(body) == (end - start + 1)
                received.extend(body)
                if len(received) < len(payload):
                    return httpx.Response(308, headers={"Range": f"bytes=0-{len(received) - 1}"})
                return httpx.Response(
                    200,
                    json={"id": "drv_403_ok", "name": "export_403.bin", "size": str(len(payload))},
                )
            return httpx.Response(404)

    async def _no_sleep(_sec: float) -> None:
        return None

    monkeypatch.setattr(gdrive_bridge.asyncio, "sleep", _no_sleep)
    monkeypatch.setattr(gdrive_bridge, "UPLOAD_CHUNK_SIZE", 256 * 1024)

    async def _run():
        async with httpx.AsyncClient(transport=Upload403Transport()) as client:
            return await gdrive_bridge.upload_to_gdrive_resumable(
                client=client,
                plain_path=plain_file,
                file_name="export_403.bin",
                mime_type="application/octet-stream",
                access_token="tok_ok",
            )

    res = asyncio.run(_run())
    assert saw_403 is True
    assert res["drive_file_id"] == "drv_403_ok"
    assert bytes(received) == payload


def test_range_download_streams_progress_before_first_chunk_completes(tmp_path, monkeypatch):
    """Проверяет, что прогресс Range-скачивания обновляется потоково внутри чанка, а не только после его завершения."""
    payload = os.urandom(3 * 1024 * 1024)

    class _ChunkedAsyncStream(httpx.AsyncByteStream):
        def __init__(self, data: bytes, piece_size: int = 512 * 1024) -> None:
            self._data = data
            self._piece_size = piece_size

        async def __aiter__(self):
            for offset in range(0, len(self._data), self._piece_size):
                yield self._data[offset : offset + self._piece_size]

    class StreamRangeTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if "/files/stream_file" in url and "fields=" in url:
                return httpx.Response(
                    200,
                    json={
                        "id": "stream_file",
                        "name": "big_stream.bin",
                        "mimeType": "application/octet-stream",
                        "size": str(len(payload)),
                    },
                )
            if "/files/stream_file" in url:
                range_hdr = request.headers.get("range", "")
                assert range_hdr.startswith("bytes=")
                start_s, end_s = range_hdr[6:].split("-", 1)
                start, end = int(start_s), int(end_s)
                return httpx.Response(
                    206,
                    headers={"Content-Range": f"bytes {start}-{end}/{len(payload)}"},
                    stream=_ChunkedAsyncStream(payload[start : end + 1]),
                )
            return httpx.Response(404)

    monkeypatch.setattr(gdrive_bridge, "RANGE_MIN_SIZE", 1024 * 1024)
    monkeypatch.setattr(gdrive_bridge, "RANGE_CHUNK_SIZE", 2 * 1024 * 1024)
    monkeypatch.setattr(gdrive_bridge, "RANGE_DOWNLOAD_CONCURRENCY", 2)

    events: list[tuple[int, Optional[int]]] = []
    salt = os.urandom(16)
    key = os.urandom(32)

    async def _run():
        async with httpx.AsyncClient(transport=StreamRangeTransport()) as client:
            return await gdrive_bridge.import_from_gdrive_oauth(
                client=client,
                file_id="stream_file",
                access_token="tok_ok",
                dest_dir=tmp_path,
                sanitize_fn=lambda name: str(name or "file"),
                key=key,
                salt_b64=base64.b64encode(salt).decode("ascii"),
                iterations=100_000,
                epoch="e1",
                max_size=100 * 1024 * 1024,
                quota_check_fn=lambda _: None,
                progress_cb=lambda transferred, total: events.append((transferred, total)),
            )

    res = asyncio.run(_run())
    assert res["original_size"] == len(payload)
    transferred_values = [t for t, _ in events]
    assert any(0 < t < 2 * 1024 * 1024 for t in transferred_values), transferred_values
    assert transferred_values == sorted(transferred_values)
    assert transferred_values[-1] == len(payload)


def test_folder_import_remote_existing_check_and_progress_detail(tmp_path):
    done_payload = b"already-on-remote-volume" * 10
    todo_payload = b"needs-download-now" * 15
    downloaded_ids: list[str] = []

    class RemoteMockTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if "/drive/v3/files/fold_rem" in url and "alt=media" not in url:
                return httpx.Response(
                    200,
                    json={
                        "id": "fold_rem",
                        "name": "RemoteFold",
                        "mimeType": "application/vnd.google-apps.folder",
                    },
                )
            if "/drive/v3/files?" in url:
                return httpx.Response(
                    200,
                    json={
                        "files": [
                            {
                                "id": "f_done",
                                "name": "done.bin",
                                "mimeType": "application/octet-stream",
                                "size": str(len(done_payload)),
                            },
                            {
                                "id": "f_todo",
                                "name": "todo.bin",
                                "mimeType": "application/octet-stream",
                                "size": str(len(todo_payload)),
                            },
                        ]
                    },
                )
            if "/drive/v3/files/f_done" in url and "alt=media" in url:
                downloaded_ids.append("f_done")
                return httpx.Response(200, content=done_payload)
            if "/drive/v3/files/f_todo" in url and "alt=media" in url:
                downloaded_ids.append("f_todo")
                return httpx.Response(200, content=todo_payload)
            return httpx.Response(404)

    staging = tmp_path / "empty_staging"
    staging.mkdir()
    remote_index = {
        "RemoteFold/done.bin.modalcloud": len(done_payload) + 256,
    }

    def _remote_check(dest_path: Path, total_expected: int):
        rel = dest_path.relative_to(staging).as_posix()
        sz = remote_index.get(rel)
        return sz if (sz is not None and sz > total_expected) else None

    detail_events: list[tuple[int, int | None, int]] = []
    salt = os.urandom(16)
    key = os.urandom(32)

    async def _run():
        async with httpx.AsyncClient(transport=RemoteMockTransport()) as client:
            return await gdrive_bridge.import_from_gdrive_oauth(
                client=client,
                file_id="fold_rem",
                access_token="tok_ok",
                dest_dir=staging,
                sanitize_fn=lambda name: str(name or "file"),
                key=key,
                salt_b64=base64.b64encode(salt).decode("ascii"),
                iterations=100_000,
                epoch="e1",
                max_size=100 * 1024 * 1024,
                quota_check_fn=lambda _: None,
                existing_check_fn=_remote_check,
                progress_detail_cb=lambda tr, tot, sk: detail_events.append((tr, tot, sk)),
            )

    res = asyncio.run(_run())
    assert downloaded_ids == ["f_todo"]
    assert res["skipped_bytes"] == len(done_payload)
    assert res["original_size"] == len(done_payload) + len(todo_payload)
    assert detail_events
    last_tr, last_tot, last_sk = detail_events[-1]
    assert last_sk == len(done_payload)
    assert last_tr == len(done_payload) + len(todo_payload)
    assert last_tot == len(done_payload) + len(todo_payload)


def test_gdrive_import_job_tracks_skipped_downloaded_remaining(vault_env, monkeypatch):
    signed_client, vault_dir = vault_env
    folder_dir = vault_dir / "ResumeFold"
    folder_dir.mkdir(parents=True, exist_ok=True)
    done_payload = b"existing-part-bytes" * 8
    todo_payload = b"new-part-bytes" * 12
    (folder_dir / "done.bin.modalcloud").write_bytes(
        encrypt_bytes(done_payload, TEST_PASSWORD, original_name="done.bin")
    )

    class ResumeTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if "/drive/v3/files/fold_res" in url and "alt=media" not in url:
                return httpx.Response(
                    200,
                    json={
                        "id": "fold_res",
                        "name": "ResumeFold",
                        "mimeType": "application/vnd.google-apps.folder",
                    },
                )
            if "/drive/v3/files?" in url:
                return httpx.Response(
                    200,
                    json={
                        "files": [
                            {
                                "id": "f_done",
                                "name": "done.bin",
                                "mimeType": "application/octet-stream",
                                "size": str(len(done_payload)),
                            },
                            {
                                "id": "f_todo",
                                "name": "todo.bin",
                                "mimeType": "application/octet-stream",
                                "size": str(len(todo_payload)),
                            },
                        ]
                    },
                )
            if "/drive/v3/files/f_todo" in url and "alt=media" in url:
                return httpx.Response(200, content=todo_payload)
            return httpx.Response(404)

    monkeypatch.setattr(
        modal_app,
        "_gdrive_http_client_factory",
        lambda: httpx.AsyncClient(transport=ResumeTransport(), follow_redirects=True),
    )

    salt = os.urandom(16)
    key = derive_key(TEST_PASSWORD, salt)
    resp = signed_client.post(
        "/api/gdrive/import",
        json={
            "mode": "oauth",
            "file_id": "fold_res",
            "access_token": "tok_ok",
            "key_b64": base64.b64encode(key).decode("ascii"),
            "salt_b64": base64.b64encode(salt).decode("ascii"),
            "iterations": 600_000,
        },
    )
    assert resp.status_code == 200, resp.text
    job = _wait_job(signed_client, resp.json()["job_id"])
    assert job["status"] == "done", job
    assert job["skipped_bytes"] == len(done_payload)
    assert job["downloaded_bytes"] == len(todo_payload)
    assert job["transferred_bytes"] == len(done_payload) + len(todo_payload)
    assert job["remaining_bytes"] == 0
    assert job["total_bytes"] == len(done_payload) + len(todo_payload)


def test_folder_import_file_done_cb_does_not_block_download_semaphore(tmp_path, monkeypatch):
    monkeypatch.setattr(gdrive_bridge, "GDRIVE_IMPORT_CONCURRENCY", 2)

    file_specs = {
        "f1": ("one.bin", b"payload-one-1111"),
        "f2": ("two.bin", b"payload-two-2222"),
        "f3": ("three.bin", b"payload-three-3333"),
    }

    async def _run():
        cb_entered = asyncio.Event()
        cb_release = asyncio.Event()
        f3_downloaded = asyncio.Event()
        cb_calls = 0

        class SemTestTransport(httpx.AsyncBaseTransport):
            async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
                url = str(request.url)
                if "/drive/v3/files/fold_sem" in url and "alt=media" not in url:
                    return httpx.Response(
                        200,
                        json={
                            "id": "fold_sem",
                            "name": "SemFold",
                            "mimeType": "application/vnd.google-apps.folder",
                        },
                    )
                if "/drive/v3/files?" in url:
                    return httpx.Response(
                        200,
                        json={
                            "files": [
                                {
                                    "id": fid,
                                    "name": name,
                                    "mimeType": "application/octet-stream",
                                    "size": str(len(data)),
                                }
                                for fid, (name, data) in file_specs.items()
                            ]
                        },
                    )
                for fid, (_name, data) in file_specs.items():
                    if f"/drive/v3/files/{fid}" in url and "alt=media" in url:
                        if fid == "f3":
                            f3_downloaded.set()
                        return httpx.Response(200, content=data)
                return httpx.Response(404)

        async def _slow_file_done(_res: dict) -> None:
            nonlocal cb_calls
            cb_calls += 1
            if cb_calls == 1:
                cb_entered.set()
                await cb_release.wait()

        async def _release_after_f3() -> None:
            await asyncio.wait_for(cb_entered.wait(), timeout=2.0)
            await asyncio.wait_for(f3_downloaded.wait(), timeout=2.0)
            cb_release.set()

        salt = os.urandom(16)
        key = os.urandom(32)
        releaser = asyncio.create_task(_release_after_f3())
        try:
            async with httpx.AsyncClient(transport=SemTestTransport()) as client:
                res = await gdrive_bridge.import_from_gdrive_oauth(
                    client=client,
                    file_id="fold_sem",
                    access_token="tok_ok",
                    dest_dir=tmp_path,
                    sanitize_fn=lambda name: str(name or "file"),
                    key=key,
                    salt_b64=base64.b64encode(salt).decode("ascii"),
                    iterations=100_000,
                    epoch="e1",
                    max_size=100 * 1024 * 1024,
                    quota_check_fn=lambda _: None,
                    file_done_cb=_slow_file_done,
                )
            await releaser
            return res, cb_calls
        finally:
            if not releaser.done():
                releaser.cancel()
                await asyncio.gather(releaser, return_exceptions=True)

    res, cb_calls = asyncio.run(_run())
    assert cb_calls == 3
    assert res["files_imported"] == 3


def test_remote_import_background_flush_does_not_stall_downloads(vault_env, monkeypatch):
    signed_client, vault_dir = vault_env
    monkeypatch.setattr(modal_app, "REMOTE_FLUSH_FILES", 2)
    modal_app._remote_auth_cache.clear()

    file_specs = {
        f"rf{i}": (f"file_{i}.bin", f"remote-data-{i}-".encode("ascii") * 10)
        for i in range(1, 5)
    }

    remote_uploaded: dict[str, bytes] = {}
    auth_bytes = (vault_dir / ".meta" / "auth.json").read_bytes()
    from_creds_aio_calls: list[tuple[str, str]] = []
    batch_upload_counts: list[int] = []
    all_four_downloaded = threading.Event()
    first_batch_entered = threading.Event()
    downloaded_ids: set[str] = set()
    downloaded_lock = threading.Lock()
    staging_paths_seen: list[Path] = []

    class FakeAsyncCreds:
        async def aio(self, token_id: str, token_secret: str):
            from_creds_aio_calls.append((token_id, token_secret))
            return object()

    class FakeBatch:
        def __init__(self):
            self._items: list[tuple[Path, str]] = []

        def put_file(self, local_path: Path, remote_path: str) -> None:
            self._items.append((Path(local_path), remote_path))
            for p in Path(local_path).parents:
                if p.name.startswith("gdrive_remote_"):
                    staging_paths_seen.append(p)
                    break

        async def __aenter__(self):
            first_batch_entered.set()
            return self

        async def __aexit__(self, exc_type, exc, tb):
            if exc_type is not None:
                return False
            batch_upload_counts.append(len(self._items))
            if len(batch_upload_counts) == 1:
                deadline = time.monotonic() + 3.0
                while not all_four_downloaded.is_set() and time.monotonic() < deadline:
                    await asyncio.sleep(0.02)
                assert all_four_downloaded.is_set(), "Скачивание заблокировалось на время фонового flush"
            for local_path, remote_path in self._items:
                remote_uploaded[remote_path] = local_path.read_bytes()
            return False

    class FakeRemoteVolume:
        class _ReadFile:
            async def aio(self, path: str):
                if path == "/vault/.meta/auth.json":
                    yield auth_bytes
                    return
                raise FileNotFoundError(path)

        class _ListDir:
            async def aio(self, _path: str, recursive: bool = False):
                return []

        class _BatchUpload:
            def aio(self, force: bool = True):
                return FakeBatch()

        read_file = _ReadFile()
        listdir = _ListDir()
        batch_upload = _BatchUpload()

    monkeypatch.setattr(modal_app.modal.Client, "from_credentials", FakeAsyncCreds())
    monkeypatch.setattr(modal_app.modal.Volume, "from_name", lambda *args, **kwargs: FakeRemoteVolume())

    class RemoteFlushTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if "/drive/v3/files/fold_remote_bg" in url and "alt=media" not in url:
                return httpx.Response(
                    200,
                    json={
                        "id": "fold_remote_bg",
                        "name": "BgFlushFold",
                        "mimeType": "application/vnd.google-apps.folder",
                    },
                )
            if "/drive/v3/files?" in url:
                return httpx.Response(
                    200,
                    json={
                        "files": [
                            {
                                "id": fid,
                                "name": name,
                                "mimeType": "application/octet-stream",
                                "size": str(len(data)),
                            }
                            for fid, (name, data) in file_specs.items()
                        ]
                    },
                )
            for fid, (_name, data) in file_specs.items():
                if f"/drive/v3/files/{fid}" in url and "alt=media" in url:
                    if fid in ("rf3", "rf4"):
                        deadline = time.monotonic() + 3.0
                        while not first_batch_entered.is_set() and time.monotonic() < deadline:
                            await asyncio.sleep(0.005)
                    with downloaded_lock:
                        downloaded_ids.add(fid)
                        if len(downloaded_ids) == len(file_specs):
                            all_four_downloaded.set()
                    return httpx.Response(200, content=data)
            return httpx.Response(404)

    monkeypatch.setattr(
        modal_app,
        "_gdrive_http_client_factory",
        lambda: httpx.AsyncClient(transport=RemoteFlushTransport(), follow_redirects=True),
    )

    salt = os.urandom(16)
    key = derive_key(TEST_PASSWORD, salt)
    resp = signed_client.post(
        "/api/gdrive/import",
        json={
            "mode": "oauth",
            "file_id": "fold_remote_bg",
            "access_token": "tok_ok",
            "key_b64": base64.b64encode(key).decode("ascii"),
            "salt_b64": base64.b64encode(salt).decode("ascii"),
            "iterations": 600_000,
            "target_modal_token_id": "ak-remote",
            "target_modal_token_secret": "as-remote",
            "target_modal_volume_name": "modalcloud-vault-volume",
        },
    )
    assert resp.status_code == 200, resp.text
    job = _wait_job(signed_client, resp.json()["job_id"], timeout=8.0)
    assert job["status"] == "done", job
    assert len(from_creds_aio_calls) >= 2
    assert all(tid == "ak-remote" and tsec == "as-remote" for tid, tsec in from_creds_aio_calls)
    assert len(batch_upload_counts) >= 2
    assert len(remote_uploaded) == 4
    for _fid, (name, _data) in file_specs.items():
        assert f"/vault/BgFlushFold/{name}.modalcloud" in remote_uploaded
    assert staging_paths_seen
    for sroot in set(staging_paths_seen):
        assert not sroot.exists()


def test_gdrive_http_client_uses_http1_multiconnection_pool():
    async def _check():
        async with modal_app._gdrive_http_client_factory() as client:
            pool = client._transport._pool
            assert pool._http2 is False
            assert pool._max_connections >= 96

    asyncio.run(_check())


def test_folder_import_separates_large_and_small_semaphores(tmp_path, monkeypatch):
    monkeypatch.setattr(gdrive_bridge, "RANGE_MIN_SIZE", 1024)
    monkeypatch.setattr(gdrive_bridge, "RANGE_CHUNK_SIZE", 512)
    monkeypatch.setattr(gdrive_bridge, "GDRIVE_LARGE_IMPORT_CONCURRENCY", 1)
    monkeypatch.setattr(gdrive_bridge, "GDRIVE_IMPORT_CONCURRENCY", 2)

    large1 = b"L1" * 1024  # 2048 bytes
    large2 = b"L2" * 1024  # 2048 bytes
    small1 = b"S1" * 50    # 100 bytes
    file_specs = {
        "lg1": ("large1.bin", large1),
        "lg2": ("large2.bin", large2),
        "sm1": ("small1.bin", small1),
    }

    async def _run():
        lg1_started = asyncio.Event()
        lg1_release = asyncio.Event()
        sm1_done = asyncio.Event()
        active_large = 0
        max_active_large = 0

        class SplitSemTransport(httpx.AsyncBaseTransport):
            async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
                nonlocal active_large, max_active_large
                url = str(request.url)
                if "/drive/v3/files/fold_split" in url and "alt=media" not in url:
                    return httpx.Response(
                        200,
                        json={
                            "id": "fold_split",
                            "name": "SplitFold",
                            "mimeType": "application/vnd.google-apps.folder",
                        },
                    )
                if "/drive/v3/files?" in url:
                    return httpx.Response(
                        200,
                        json={
                            "files": [
                                {
                                    "id": fid,
                                    "name": name,
                                    "mimeType": "application/octet-stream",
                                    "size": str(len(data)),
                                }
                                for fid, (name, data) in file_specs.items()
                            ]
                        },
                    )
                for fid, (_name, data) in file_specs.items():
                    if f"/drive/v3/files/{fid}" in url and "alt=media" in url:
                        rng = request.headers.get("Range")
                        if fid in ("lg1", "lg2") and rng == "bytes=0-511":
                            active_large += 1
                            max_active_large = max(max_active_large, active_large)
                        if fid == "lg1" and rng == "bytes=0-511":
                            lg1_started.set()
                            await lg1_release.wait()
                        if rng and rng.startswith("bytes="):
                            s_str, e_str = rng[6:].split("-", 1)
                            s, e = int(s_str), min(len(data) - 1, int(e_str))
                            slice_data = data[s : e + 1]
                            if fid in ("lg1", "lg2") and e == len(data) - 1:
                                active_large = max(0, active_large - 1)
                            return httpx.Response(
                                206,
                                content=slice_data,
                                headers={"Content-Range": f"bytes {s}-{e}/{len(data)}"},
                            )
                        return httpx.Response(200, content=data)
                return httpx.Response(404)

        async def _on_done(res: dict) -> None:
            if res["original_name"] == "small1.bin":
                sm1_done.set()

        async def _coordinator() -> None:
            await asyncio.wait_for(lg1_started.wait(), timeout=2.0)
            await asyncio.wait_for(sm1_done.wait(), timeout=2.0)
            assert max_active_large == 1
            lg1_release.set()

        salt = os.urandom(16)
        key = os.urandom(32)
        coord = asyncio.create_task(_coordinator())
        try:
            async with httpx.AsyncClient(transport=SplitSemTransport()) as client:
                res = await gdrive_bridge.import_from_gdrive_oauth(
                    client=client,
                    file_id="fold_split",
                    access_token="tok_ok",
                    dest_dir=tmp_path,
                    sanitize_fn=lambda name: str(name or "file"),
                    key=key,
                    salt_b64=base64.b64encode(salt).decode("ascii"),
                    iterations=100_000,
                    epoch="e1",
                    max_size=100 * 1024 * 1024,
                    quota_check_fn=lambda _: None,
                    file_done_cb=_on_done,
                )
            await coord
            return res, max_active_large
        finally:
            if not coord.done():
                coord.cancel()
                await asyncio.gather(coord, return_exceptions=True)

    res, max_active_large = asyncio.run(_run())
    assert res["files_imported"] == 3
    assert max_active_large == 1


def test_gdrive_modal_container_spawns_worker_and_syncs_dict(vault_env, monkeypatch):
    """В облачном контейнере Modal импорт запускается через .spawn(), а статус/отмена синхронизируются через modal.Dict."""
    signed_client, _vault_dir = vault_env
    fake_dict_store = {}
    spawned_calls = []
    cancelled_call_ids = []

    class _FakeDictMethod:
        def __init__(self, fn):
            self.aio = fn

    class _FakeModalDict:
        def __init__(self):
            self.put = _FakeDictMethod(self._put)
            self.get = _FakeDictMethod(self._get)
            self.pop = _FakeDictMethod(self._pop)
            self.items = _FakeDictMethod(self._items)

        async def _put(self, key, val):
            fake_dict_store[key] = val

        async def _get(self, key, default=None):
            return fake_dict_store.get(key, default)

        async def _pop(self, key, default=None):
            return fake_dict_store.pop(key, default)

        async def _items(self):
            for k, v in list(fake_dict_store.items()):
                yield k, v

    class _FakeSpawnMethod:
        async def aio(self, payload):
            spawned_calls.append(payload)

            class _Call:
                object_id = "fc-test-spawn-123"

            return _Call()

    class _FakeWorker:
        spawn = _FakeSpawnMethod()

    class _FakeFunctionCall:
        def __init__(self, cid):
            self.cid = cid
            self.cancel = _FakeDictMethod(self._cancel)

        async def _cancel(self):
            cancelled_call_ids.append(self.cid)

    monkeypatch.setattr(modal_app, "_is_modal_container", lambda: True)
    monkeypatch.setattr(modal_app, "gdrive_jobs_dict", _FakeModalDict())
    monkeypatch.setattr(modal_app, "gdrive_import_worker", _FakeWorker())
    monkeypatch.setattr(modal_app.modal.FunctionCall, "from_id", staticmethod(lambda cid: _FakeFunctionCall(cid)))

    salt = os.urandom(16)
    key = derive_key(TEST_PASSWORD, salt)
    resp = signed_client.post(
        "/api/gdrive/import",
        json={
            "mode": "oauth",
            "file_id": "file_spawn_1",
            "access_token": "tok_ok",
            "key_b64": base64.b64encode(key).decode("ascii"),
            "salt_b64": base64.b64encode(salt).decode("ascii"),
            "iterations": 600_000,
        },
    )
    assert resp.status_code == 200, resp.text
    job_id = resp.json()["job_id"]
    assert len(spawned_calls) == 1
    assert spawned_calls[0]["file_id"] == "file_spawn_1"
    assert fake_dict_store[job_id]["call_id"] == "fc-test-spawn-123"

    # Очистим локальный кэш, чтобы убедиться, что GET /jobs и GET /jobs/{id} читают из modal.Dict
    modal_app._gdrive_jobs.clear()
    jobs_resp = signed_client.get("/api/gdrive/jobs")
    assert jobs_resp.status_code == 200
    assert any(j["id"] == job_id for j in jobs_resp.json()["jobs"])

    job_resp = signed_client.get(f"/api/gdrive/jobs/{job_id}")
    assert job_resp.status_code == 200
    assert job_resp.json()["call_id"] == "fc-test-spawn-123"

    cancel_resp = signed_client.post(f"/api/gdrive/jobs/{job_id}/cancel")
    assert cancel_resp.status_code == 200
    assert cancel_resp.json()["job"]["status"] == "cancelled"
    assert fake_dict_store[f"cancel:{job_id}"] is True
    assert cancelled_call_ids == ["fc-test-spawn-123"]


def test_gdrive_shortcut_helpers_and_folder_size_with_cycle_guard():
    from desktop_client.gdrive_oauth import (
        GDRIVE_FOLDER_MIME,
        GDRIVE_SHORTCUT_MIME,
        compute_drive_folder_size,
        effective_drive_id,
        effective_drive_mime,
        is_drive_folder,
        is_drive_shortcut,
    )

    folder_shortcut = {
        "id": "sc_folder",
        "name": "! ! ! Move2cloud",
        "mimeType": GDRIVE_SHORTCUT_MIME,
        "shortcutDetails": {
            "targetId": "real_folder_1",
            "targetMimeType": GDRIVE_FOLDER_MIME,
        },
    }
    file_shortcut = {
        "id": "sc_file",
        "name": "model_link.bin",
        "mimeType": GDRIVE_SHORTCUT_MIME,
        "shortcutDetails": {
            "targetId": "real_file_1",
            "targetMimeType": "application/octet-stream",
        },
    }
    broken_shortcut = {"id": "sc_broken", "mimeType": GDRIVE_SHORTCUT_MIME}

    assert is_drive_shortcut(folder_shortcut) is True
    assert is_drive_folder(folder_shortcut) is True
    assert effective_drive_id(folder_shortcut) == "real_folder_1"
    assert effective_drive_mime(folder_shortcut) == GDRIVE_FOLDER_MIME

    assert is_drive_shortcut(file_shortcut) is True
    assert is_drive_folder(file_shortcut) is False
    assert effective_drive_id(file_shortcut) == "real_file_1"
    assert effective_drive_mime(file_shortcut) == "application/octet-stream"

    assert is_drive_shortcut(broken_shortcut) is True
    assert is_drive_folder(broken_shortcut) is False
    assert effective_drive_id(broken_shortcut) == "sc_broken"

    class ShortcutFolderTransport(httpx.BaseTransport):
        def handle_request(self, request: httpx.Request) -> httpx.Response:
            q = request.url.params.get("q", "")
            if "'real_folder_1' in parents" in q:
                return httpx.Response(
                    200,
                    json={
                        "files": [
                            {"id": "f1", "mimeType": "application/octet-stream", "size": "400"},
                            {
                                "id": "sc_sub",
                                "mimeType": GDRIVE_SHORTCUT_MIME,
                                "shortcutDetails": {
                                    "targetId": "sub_target",
                                    "targetMimeType": GDRIVE_FOLDER_MIME,
                                },
                            },
                            {
                                "id": "sc_cycle",
                                "mimeType": GDRIVE_SHORTCUT_MIME,
                                "shortcutDetails": {
                                    "targetId": "real_folder_1",
                                    "targetMimeType": GDRIVE_FOLDER_MIME,
                                },
                            },
                        ]
                    },
                )
            if "'sub_target' in parents" in q:
                return httpx.Response(
                    200,
                    json={
                        "files": [
                            {"id": "f2", "mimeType": "application/octet-stream", "size": "600"},
                        ]
                    },
                )
            return httpx.Response(200, json={"files": []})

    with httpx.Client(transport=ShortcutFolderTransport()) as client:
        stats = compute_drive_folder_size("tok", "real_folder_1", client=client)

    assert stats == {"total_bytes": 1000, "file_count": 2, "folder_count": 1}


def test_compute_drive_folder_size_resolves_file_and_chained_shortcuts():
    from desktop_client.gdrive_oauth import (
        GDRIVE_FOLDER_MIME,
        GDRIVE_SHORTCUT_MIME,
        compute_drive_folder_size,
    )

    get_calls: dict[str, int] = {}

    class FileShortcutTransport(httpx.BaseTransport):
        def handle_request(self, request: httpx.Request) -> httpx.Response:
            path = request.url.path
            if path.endswith("/files"):
                q = request.url.params.get("q", "")
                if "'root_sc' in parents" in q:
                    return httpx.Response(
                        200,
                        json={
                            "files": [
                                {"id": "f_direct", "mimeType": "application/octet-stream", "size": "500"},
                                {
                                    "id": "sc_file_1",
                                    "mimeType": GDRIVE_SHORTCUT_MIME,
                                    "shortcutDetails": {
                                        "targetId": "target_bin",
                                        "targetMimeType": "application/octet-stream",
                                    },
                                },
                                {
                                    "id": "sc_file_dup",
                                    "mimeType": GDRIVE_SHORTCUT_MIME,
                                    "shortcutDetails": {
                                        "targetId": "target_bin",
                                        "targetMimeType": "application/octet-stream",
                                    },
                                },
                                {
                                    "id": "sc_chain",
                                    "mimeType": GDRIVE_SHORTCUT_MIME,
                                    "shortcutDetails": {"targetId": "hop_1"},
                                },
                                {
                                    "id": "sc_unknown_folder",
                                    "mimeType": GDRIVE_SHORTCUT_MIME,
                                    "shortcutDetails": {"targetId": "hidden_folder"},
                                },
                                {
                                    "id": "sc_missing",
                                    "mimeType": GDRIVE_SHORTCUT_MIME,
                                    "shortcutDetails": {
                                        "targetId": "missing_file",
                                        "targetMimeType": "application/octet-stream",
                                    },
                                },
                            ]
                        },
                    )
                if "'hidden_folder' in parents" in q:
                    return httpx.Response(
                        200,
                        json={"files": [{"id": "f_in_folder", "mimeType": "application/octet-stream", "size": "300"}]},
                    )
                return httpx.Response(200, json={"files": []})

            file_id = path.rsplit("/", 1)[-1]
            get_calls[file_id] = get_calls.get(file_id, 0) + 1
            if file_id == "target_bin":
                return httpx.Response(200, json={"id": "target_bin", "mimeType": "application/octet-stream", "size": "2000"})
            if file_id == "hop_1":
                return httpx.Response(
                    200,
                    json={
                        "id": "hop_1",
                        "mimeType": GDRIVE_SHORTCUT_MIME,
                        "shortcutDetails": {"targetId": "hop_2"},
                    },
                )
            if file_id == "hop_2":
                return httpx.Response(200, json={"id": "hop_2", "mimeType": "video/mp4", "size": "7000"})
            if file_id == "hidden_folder":
                return httpx.Response(200, json={"id": "hidden_folder", "mimeType": GDRIVE_FOLDER_MIME})
            if file_id == "missing_file":
                return httpx.Response(404, json={"error": {"message": "File not found"}})
            return httpx.Response(404, json={"error": {"message": "Not found"}})

    with httpx.Client(transport=FileShortcutTransport()) as client:
        stats = compute_drive_folder_size("tok", "root_sc", client=client)

    # f_direct(500) + sc_file_1(2000) + sc_file_dup(2000) + sc_chain(7000) + f_in_folder(300) = 11800, 5 files, 1 folder
    assert stats == {"total_bytes": 11800, "file_count": 5, "folder_count": 1}
    # Повторный ярлык на тот же target_bin должен брать метаданные из кэша, а не делать второй GET
    assert get_calls["target_bin"] == 1


def test_import_from_gdrive_oauth_top_level_shortcuts(tmp_path):
    folder_payload = b"Inside shortcut folder"
    file_payload = b"Target file via shortcut"
    salt = os.urandom(16)
    salt_b64 = base64.b64encode(salt).decode("ascii")
    key = derive_key(TEST_PASSWORD, salt)

    class TopLevelShortcutTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if "/drive/v3/files/sc_folder" in url:
                return httpx.Response(
                    200,
                    json={
                        "id": "sc_folder",
                        "name": "! ! ! Move2cloud",
                        "mimeType": "application/vnd.google-apps.shortcut",
                        "shortcutDetails": {
                            "targetId": "real_folder_99",
                            "targetMimeType": "application/vnd.google-apps.folder",
                        },
                    },
                )
            if "/drive/v3/files/real_folder_99" in url and "alt=media" not in url:
                return httpx.Response(
                    200,
                    json={
                        "id": "real_folder_99",
                        "name": "Move2cloud_Real",
                        "mimeType": "application/vnd.google-apps.folder",
                    },
                )
            if "/drive/v3/files?" in url and "real_folder_99" in url:
                return httpx.Response(
                    200,
                    json={
                        "files": [
                            {
                                "id": "inside_1",
                                "name": "note.txt",
                                "mimeType": "text/plain",
                                "size": str(len(folder_payload)),
                            }
                        ]
                    },
                )
            if "/drive/v3/files/inside_1" in url and "alt=media" in url:
                return httpx.Response(200, content=folder_payload)

            if "/drive/v3/files/sc_file" in url:
                return httpx.Response(
                    200,
                    json={
                        "id": "sc_file",
                        "name": "shortcut_report.bin",
                        "mimeType": "application/vnd.google-apps.shortcut",
                        "shortcutDetails": {
                            "targetId": "real_file_99",
                            "targetMimeType": "application/octet-stream",
                        },
                    },
                )
            if "/drive/v3/files/real_file_99" in url and "alt=media" not in url:
                return httpx.Response(
                    200,
                    json={
                        "id": "real_file_99",
                        "name": "original_report.bin",
                        "mimeType": "application/octet-stream",
                        "size": str(len(file_payload)),
                    },
                )
            if "/drive/v3/files/real_file_99" in url and "alt=media" in url:
                return httpx.Response(200, content=file_payload)

            return httpx.Response(404, json={"error": {"message": "Not found"}})

    async def _run():
        async with httpx.AsyncClient(transport=TopLevelShortcutTransport()) as client:
            folder_res = await gdrive_bridge.import_from_gdrive_oauth(
                client=client,
                file_id="sc_folder",
                access_token="tok_ok",
                dest_dir=tmp_path,
                sanitize_fn=modal_app.sanitize_filename,
                key=key,
                salt_b64=salt_b64,
                iterations=600_000,
                epoch=None,
                max_size=1024 * 1024,
                quota_check_fn=lambda _n: None,
            )
            file_res = await gdrive_bridge.import_from_gdrive_oauth(
                client=client,
                file_id="sc_file",
                access_token="tok_ok",
                dest_dir=tmp_path,
                sanitize_fn=modal_app.sanitize_filename,
                key=key,
                salt_b64=salt_b64,
                iterations=600_000,
                epoch=None,
                max_size=1024 * 1024,
                quota_check_fn=lambda _n: None,
            )

        assert folder_res["is_folder"] is True
        assert folder_res["files_imported"] == 1
        assert folder_res["original_name"] == "! ! ! Move2cloud"
        nested_container = folder_res["dest_path"] / "note.txt.modalcloud"
        assert nested_container.is_file()
        assert decrypt_container(nested_container.read_bytes(), TEST_PASSWORD).data == folder_payload

        assert file_res["original_name"] == "shortcut_report.bin"
        file_container = file_res["dest_path"]
        assert file_container.is_file()
        assert decrypt_container(file_container.read_bytes(), TEST_PASSWORD).data == file_payload

    asyncio.run(_run())


def test_import_from_gdrive_oauth_nested_shortcuts_and_cycle_guard(tmp_path):
    sub_payload = b"Nested folder shortcut data"
    link_payload = b"Nested file shortcut data"
    salt = os.urandom(16)
    salt_b64 = base64.b64encode(salt).decode("ascii")
    key = derive_key(TEST_PASSWORD, salt)

    class NestedShortcutTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if "/drive/v3/files/root_fold" in url and "alt=media" not in url:
                return httpx.Response(
                    200,
                    json={
                        "id": "root_fold",
                        "name": "Root",
                        "mimeType": "application/vnd.google-apps.folder",
                    },
                )
            if "/drive/v3/files?" in url and "root_fold" in url:
                return httpx.Response(
                    200,
                    json={
                        "files": [
                            {
                                "id": "sc_sub",
                                "name": "LinkedSub",
                                "mimeType": "application/vnd.google-apps.shortcut",
                                "shortcutDetails": {
                                    "targetId": "sub_real",
                                    "targetMimeType": "application/vnd.google-apps.folder",
                                },
                            },
                            {
                                "id": "sc_cycle",
                                "name": "CycleToRoot",
                                "mimeType": "application/vnd.google-apps.shortcut",
                                "shortcutDetails": {
                                    "targetId": "root_fold",
                                    "targetMimeType": "application/vnd.google-apps.folder",
                                },
                            },
                            {
                                "id": "sc_nested_file",
                                "name": "alias.dat",
                                "mimeType": "application/vnd.google-apps.shortcut",
                                "shortcutDetails": {
                                    "targetId": "real_nested_file",
                                    "targetMimeType": "application/octet-stream",
                                },
                            },
                        ]
                    },
                )
            if "/drive/v3/files?" in url and "sub_real" in url:
                return httpx.Response(
                    200,
                    json={
                        "files": [
                            {
                                "id": "sub_file",
                                "name": "inner.txt",
                                "mimeType": "text/plain",
                                "size": str(len(sub_payload)),
                            }
                        ]
                    },
                )
            if "/drive/v3/files/sub_file" in url and "alt=media" in url:
                return httpx.Response(200, content=sub_payload)
            if "/drive/v3/files/real_nested_file" in url and "alt=media" not in url:
                return httpx.Response(
                    200,
                    json={
                        "id": "real_nested_file",
                        "name": "origin.dat",
                        "mimeType": "application/octet-stream",
                        "size": str(len(link_payload)),
                    },
                )
            if "/drive/v3/files/real_nested_file" in url and "alt=media" in url:
                return httpx.Response(200, content=link_payload)
            return httpx.Response(404, json={"error": {"message": "Not found"}})

    async def _run():
        async with httpx.AsyncClient(transport=NestedShortcutTransport()) as client:
            res = await gdrive_bridge.import_from_gdrive_oauth(
                client=client,
                file_id="root_fold",
                access_token="tok_ok",
                dest_dir=tmp_path,
                sanitize_fn=modal_app.sanitize_filename,
                key=key,
                salt_b64=salt_b64,
                iterations=600_000,
                epoch=None,
                max_size=1024 * 1024,
                quota_check_fn=lambda _n: None,
            )

        assert res["is_folder"] is True
        assert res["files_imported"] == 2
        assert decrypt_container((tmp_path / "Root" / "LinkedSub" / "inner.txt.modalcloud").read_bytes(), TEST_PASSWORD).data == sub_payload
        assert decrypt_container((tmp_path / "Root" / "alias.dat.modalcloud").read_bytes(), TEST_PASSWORD).data == link_payload

    asyncio.run(_run())


def test_gdrive_jobs_delete_and_clear_history(vault_env, monkeypatch):
    signed_client, _vault_dir = vault_env
    fake_dict_store = {
        "job_done": {"id": "job_done", "status": "done", "name": "Done task", "created_at": 100},
        "job_err": {"id": "job_err", "status": "error", "name": "Err task", "created_at": 101},
        "job_cancel": {"id": "job_cancel", "status": "cancelled", "name": "Cancel task", "created_at": 102},
        "cancel:job_cancel": True,
        "job_run": {"id": "job_run", "status": "running", "name": "Running task", "created_at": 103},
    }

    class FakeAioItems:
        async def __call__(self):
            for k, v in list(fake_dict_store.items()):
                yield k, v

    class FakeAioPut:
        async def __call__(self, key, val):
            fake_dict_store[key] = val

    class FakeAioGet:
        async def __call__(self, key):
            return fake_dict_store.get(key)

    class FakeAioPop:
        async def __call__(self, key, default=None):
            return fake_dict_store.pop(key, default)

    fake_dict = type(
        "FakeDict",
        (),
        {
            "put": type("Put", (), {"aio": FakeAioPut()})(),
            "get": type("Get", (), {"aio": FakeAioGet()})(),
            "pop": type("Pop", (), {"aio": FakeAioPop()})(),
            "items": type("Items", (), {"aio": FakeAioItems()})(),
        },
    )()

    monkeypatch.setattr(modal_app, "_is_modal_container", lambda: True)
    monkeypatch.setattr(modal_app, "gdrive_jobs_dict", fake_dict)
    modal_app._gdrive_jobs.clear()

    # Активную задачу нельзя удалить напрямую
    resp_run = signed_client.delete("/api/gdrive/jobs/job_run")
    assert resp_run.status_code == 409

    # Несуществующая задача -> 404
    resp_missing = signed_client.delete("/api/gdrive/jobs/no_such_job")
    assert resp_missing.status_code == 404

    # Удаляем одну ошибочную задачу
    resp_del = signed_client.delete("/api/gdrive/jobs/job_err")
    assert resp_del.status_code == 200
    assert resp_del.json() == {"ok": True, "deleted": "job_err"}
    assert "job_err" not in fake_dict_store

    # Очищаем оставшиеся завершённые (done, cancelled), но running должна остаться
    resp_clear = signed_client.post("/api/gdrive/jobs/clear", json={"statuses": ["done", "error", "cancelled"]})
    assert resp_clear.status_code == 200
    assert resp_clear.json()["ok"] is True
    assert resp_clear.json()["deleted_count"] == 2
    assert "job_done" not in fake_dict_store
    assert "job_cancel" not in fake_dict_store
    assert "cancel:job_cancel" not in fake_dict_store
    assert "job_run" in fake_dict_store
