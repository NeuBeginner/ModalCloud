"""Тесты гибридного прямого переноса папок и файлов Google Drive -> Google Drive."""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
if str(PROJECT_ROOT / "tests") not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT / "tests"))

import gdrive_bridge  # noqa: E402
import modal_app  # noqa: E402
from vault_auth import SignedClient, init_vault  # noqa: E402


class _FakeVolume:
    def commit(self) -> None:
        return None

    def reload(self) -> None:
        return None


@pytest.fixture()
def vault_env(tmp_path, monkeypatch):
    vault_dir = tmp_path / "vault"
    monkeypatch.setattr(modal_app, "VAULT_DIR", str(vault_dir))
    monkeypatch.setattr(modal_app, "volume", _FakeVolume())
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


def _parse_multipart_payload(content_type: str, body: bytes) -> tuple[dict, bytes]:
    boundary = content_type.split("boundary=", 1)[1].strip().encode("ascii")
    parts = body.split(b"--" + boundary)
    meta_raw = parts[1].split(b"\r\n\r\n", 1)[1].rstrip(b"\r\n")
    file_raw = parts[2].split(b"\r\n\r\n", 1)[1].rstrip(b"\r\n")
    return json.loads(meta_raw.decode("utf-8")), file_raw


def test_hybrid_transfer_folder_server_copy_and_revoke():
    src_tok = "tok_src"
    dst_tok = "tok_dst"
    created_folders: list[dict] = []
    granted_perms: list[tuple[str, dict]] = []
    revoked_perms: list[tuple[str, str]] = []
    copied_calls: list[tuple[str, dict]] = []
    next_id = 100

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal next_id
        auth = request.headers.get("Authorization", "")
        path = request.url.path

        if request.method == "GET" and path.startswith("/drive/v3/files/"):
            fid = path.rsplit("/", 1)[-1]
            assert auth == f"Bearer {src_tok}"
            if fid == "root_fld":
                return httpx.Response(
                    200,
                    json={"id": "root_fld", "name": "Projects", "mimeType": gdrive_bridge._DRIVE_FOLDER_MIME},
                )
            return httpx.Response(404)

        if request.method == "GET" and path == "/drive/v3/files":
            q = request.url.params.get("q", "")
            if auth == f"Bearer {src_tok}":
                if "'root_fld' in parents" in q:
                    return httpx.Response(
                        200,
                        json={
                            "files": [
                                {"id": "f1", "name": "readme.txt", "mimeType": "text/plain", "size": "12"},
                                {"id": "sub_fld", "name": "Sub", "mimeType": gdrive_bridge._DRIVE_FOLDER_MIME},
                                {"id": "empty_fld", "name": "Empty", "mimeType": gdrive_bridge._DRIVE_FOLDER_MIME},
                            ]
                        },
                    )
                if "'sub_fld' in parents" in q:
                    return httpx.Response(
                        200,
                        json={
                            "files": [
                                {"id": "f2", "name": "video.mp4", "mimeType": "video/mp4", "size": "5000"},
                            ]
                        },
                    )
                if "'empty_fld' in parents" in q:
                    return httpx.Response(200, json={"files": []})
            return httpx.Response(200, json={"files": []})

        if request.method == "POST" and path.endswith("/permissions"):
            assert auth == f"Bearer {src_tok}"
            fid = path.split("/")[-2]
            payload = json.loads(request.content.decode("utf-8"))
            granted_perms.append((fid, payload))
            return httpx.Response(201, json={"id": "perm_temp_1"})

        if request.method == "DELETE" and "/permissions/" in path:
            assert auth == f"Bearer {src_tok}"
            parts = path.split("/")
            revoked_perms.append((parts[-3], parts[-1]))
            return httpx.Response(204)

        if request.method == "POST" and path == "/drive/v3/files":
            assert auth == f"Bearer {dst_tok}"
            meta = json.loads(request.content.decode("utf-8"))
            next_id += 1
            fid = f"dst_fld_{next_id}"
            created_folders.append({"id": fid, **meta})
            return httpx.Response(201, json={"id": fid, "name": meta["name"]})

        if request.method == "POST" and path.endswith("/copy"):
            assert auth == f"Bearer {dst_tok}"
            src_id = path.split("/")[-2]
            meta = json.loads(request.content.decode("utf-8"))
            copied_calls.append((src_id, meta))
            size_val = 12 if src_id == "f1" else 5000
            return httpx.Response(
                200,
                json={"id": f"copy_{src_id}", "name": meta["name"], "size": str(size_val)},
            )

        return httpx.Response(404)

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await gdrive_bridge.transfer_gdrive_to_gdrive(
                client=client,
                items=[{"file_id": "root_fld", "name": "Projects", "is_folder": True}],
                src_access_token=src_tok,
                dst_access_token=dst_tok,
                src_email="src@gmail.com",
                dst_email="dst@gmail.com",
                dst_folder_id="dst_parent",
            )

    summary = asyncio.run(run())
    assert summary["files_done"] == 2
    assert summary["files_failed"] == 0
    assert summary["server_copied_files"] == 2
    assert summary["streamed_files"] == 0
    assert summary["transferred_bytes"] == 5012
    assert granted_perms == [
        ("root_fld", {"type": "user", "role": "reader", "emailAddress": "dst@gmail.com"})
    ]
    assert revoked_perms == [("root_fld", "perm_temp_1")]
    assert created_folders[0]["name"] == "Projects"
    assert {f["name"] for f in created_folders} == {"Projects", "Empty", "Sub"}
    assert all("parents" in f for f in created_folders)
    assert len(copied_calls) == 2


def test_hybrid_fallback_to_ram_stream_small_and_chunked(monkeypatch):
    monkeypatch.setattr(gdrive_bridge, "UPLOAD_CHUNK_SIZE", 256 * 1024)
    monkeypatch.setattr(gdrive_bridge, "RANGE_MIN_SIZE", 128 * 1024)
    monkeypatch.setattr(gdrive_bridge, "RANGE_CHUNK_SIZE", 128 * 1024)

    src_tok = "tok_src"
    dst_tok = "tok_dst"
    small_data = b"hello-small-file"
    big_data = os.urandom(600 * 1024 + 321)  # > 2 * UPLOAD_CHUNK_SIZE (256 KB)
    uploaded_files: dict[str, bytes] = {}
    resumable_sessions: dict[str, dict] = {}
    copy_attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal copy_attempts
        auth = request.headers.get("Authorization", "")
        path = request.url.path

        if request.method == "POST" and path.endswith("/permissions"):
            # Запрещаем шаринг (403 domainPolicy) -> весь перенос должен идти через RAM
            return httpx.Response(
                403,
                json={"error": {"errors": [{"reason": "domainPolicy", "message": "Sharing disabled"}]}},
            )

        if request.method == "POST" and path.endswith("/copy"):
            copy_attempts += 1
            return httpx.Response(403)

        if request.method == "GET" and path.startswith("/drive/v3/files/"):
            assert auth == f"Bearer {src_tok}"
            fid = path.rsplit("/", 1)[-1]
            data = small_data if fid == "small_id" else big_data
            rng = request.headers.get("Range")
            if rng and rng.startswith("bytes="):
                start_s, end_s = rng[6:].split("-", 1)
                start = int(start_s)
                end = int(end_s) if end_s else len(data) - 1
                chunk = data[start : end + 1]
                return httpx.Response(
                    206,
                    headers={"Content-Range": f"bytes {start}-{start + len(chunk) - 1}/{len(data)}"},
                    content=chunk,
                )
            return httpx.Response(200, content=data)

        if request.method == "POST" and path == "/upload/drive/v3/files":
            assert auth == f"Bearer {dst_tok}"
            up_type = request.url.params.get("uploadType")
            if up_type == "multipart":
                meta, payload = _parse_multipart_payload(request.headers["Content-Type"], request.content)
                uploaded_files[meta["name"]] = payload
                return httpx.Response(201, json={"id": "up_small", "name": meta["name"], "size": str(len(payload))})
            if up_type == "resumable":
                meta = json.loads(request.content.decode("utf-8"))
                sess_id = f"sess_{len(resumable_sessions) + 1}"
                resumable_sessions[sess_id] = {
                    "name": meta["name"],
                    "total": int(request.headers["X-Upload-Content-Length"]),
                    "buf": bytearray(),
                }
                return httpx.Response(
                    200,
                    headers={"Location": f"https://upload.example.test/resumable/{sess_id}"},
                )

        if request.method == "PUT" and str(request.url).startswith("https://upload.example.test/resumable/"):
            assert auth == f"Bearer {dst_tok}"
            sess_id = path.rsplit("/", 1)[-1]
            sess = resumable_sessions[sess_id]
            cr = request.headers["Content-Range"]
            range_part, total_part = cr[6:].split("/", 1)
            start_b, end_b = (int(x) for x in range_part.split("-", 1))
            assert start_b == len(sess["buf"])
            assert len(request.content) == end_b - start_b + 1
            sess["buf"].extend(request.content)
            if len(sess["buf"]) >= int(total_part):
                raw = bytes(sess["buf"])
                uploaded_files[sess["name"]] = raw
                return httpx.Response(
                    200,
                    json={"id": "up_big", "name": sess["name"], "size": str(len(raw))},
                )
            return httpx.Response(308, headers={"Range": f"bytes=0-{len(sess['buf']) - 1}"})

        return httpx.Response(404)

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await gdrive_bridge.transfer_gdrive_to_gdrive(
                client=client,
                items=[
                    {"file_id": "small_id", "name": "small.txt", "mime_type": "text/plain", "size": len(small_data)},
                    {"file_id": "big_id", "name": "big.bin", "mime_type": "application/octet-stream", "size": len(big_data)},
                ],
                src_access_token=src_tok,
                dst_access_token=dst_tok,
                src_email="src@corp.com",
                dst_email="dst@gmail.com",
            )

    summary = asyncio.run(run())
    assert copy_attempts == 0
    assert summary["files_done"] == 2
    assert summary["files_failed"] == 0
    assert summary["server_copied_files"] == 0
    assert summary["streamed_files"] == 2
    assert uploaded_files["small.txt"] == small_data
    assert uploaded_files["big.bin"] == big_data


def test_hybrid_partial_fallback_when_files_copy_forbidden():
    src_tok = "tok_src"
    dst_tok = "tok_dst"
    revoked_perms: list[tuple[str, str]] = []
    uploaded_files: dict[str, bytes] = {}
    stream_payload = b"fallback-stream-payload"

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.method == "POST" and path.endswith("/permissions"):
            return httpx.Response(201, json={"id": "p_1"})
        if request.method == "DELETE" and "/permissions/" in path:
            parts = path.split("/")
            revoked_perms.append((parts[-3], parts[-1]))
            return httpx.Response(204)
        if request.method == "POST" and path == "/drive/v3/files/f_ok/copy":
            return httpx.Response(200, json={"id": "copy_ok", "name": "ok.txt", "size": "5"})
        if request.method == "POST" and path == "/drive/v3/files/f_blocked/copy":
            return httpx.Response(
                403,
                json={"error": {"errors": [{"reason": "cannotCopyFile", "message": "Copy not allowed"}]}},
            )
        if request.method == "GET" and path == "/drive/v3/files/f_blocked":
            return httpx.Response(200, content=stream_payload)
        if request.method == "POST" and path == "/upload/drive/v3/files":
            meta, payload = _parse_multipart_payload(request.headers["Content-Type"], request.content)
            uploaded_files[meta["name"]] = payload
            return httpx.Response(201, json={"id": "up_1", "name": meta["name"], "size": str(len(payload))})
        return httpx.Response(404)

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await gdrive_bridge.transfer_gdrive_to_gdrive(
                client=client,
                items=[
                    {"file_id": "f_ok", "name": "ok.txt", "mime_type": "text/plain", "size": 5},
                    {"file_id": "f_blocked", "name": "blocked.bin", "mime_type": "application/octet-stream", "size": len(stream_payload)},
                ],
                src_access_token=src_tok,
                dst_access_token=dst_tok,
                src_email="a@gmail.com",
                dst_email="b@gmail.com",
            )

    summary = asyncio.run(run())
    assert summary["files_done"] == 2
    assert summary["server_copied_files"] == 1
    assert summary["streamed_files"] == 1
    assert uploaded_files["blocked.bin"] == stream_payload
    assert set(revoked_perms) == {("f_ok", "p_1"), ("f_blocked", "p_1")}


def test_hybrid_revokes_permission_on_cancel():
    revoked_perms: list[tuple[str, str]] = []
    copy_started = asyncio.Event()

    async def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.method == "POST" and path.endswith("/permissions"):
            return httpx.Response(201, json={"id": "perm_cancel"})
        if request.method == "DELETE" and "/permissions/" in path:
            parts = path.split("/")
            revoked_perms.append((parts[-3], parts[-1]))
            return httpx.Response(204)
        if request.method == "POST" and path.endswith("/copy"):
            copy_started.set()
            await asyncio.sleep(5)
            return httpx.Response(200, json={"id": "c1", "name": "slow.bin", "size": "10"})
        return httpx.Response(404)

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            task = asyncio.create_task(
                gdrive_bridge.transfer_gdrive_to_gdrive(
                    client=client,
                    items=[{"file_id": "slow_f", "name": "slow.bin", "mime_type": "application/octet-stream", "size": 10}],
                    src_access_token="s",
                    dst_access_token="d",
                    src_email="a@gmail.com",
                    dst_email="b@gmail.com",
                )
            )
            await copy_started.wait()
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task

    asyncio.run(run())
    assert revoked_perms == [("slow_f", "perm_cancel")]


def test_api_gdrive_transfer_endpoint(vault_env, monkeypatch):
    client, _ = vault_env
    revoked: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        auth = request.headers.get("Authorization", "")
        if request.method == "POST" and path.endswith("/permissions"):
            return httpx.Response(201, json={"id": "perm_api"})
        if request.method == "DELETE" and "/permissions/" in path:
            revoked.append(path.rsplit("/", 1)[-1])
            return httpx.Response(204)
        if request.method == "POST" and path == "/drive/v3/files":
            meta = json.loads(request.content.decode("utf-8"))
            return httpx.Response(201, json={"id": "dst_root_1", "name": meta["name"]})
        if request.method == "GET" and path == "/drive/v3/files":
            if auth == "Bearer tok_b":
                return httpx.Response(200, json={"files": []})
            return httpx.Response(
                200,
                json={"files": [{"id": "f_inside", "name": "doc.pdf", "mimeType": "application/pdf", "size": "42"}]},
            )
        if request.method == "POST" and path == "/drive/v3/files/f_inside/copy":
            return httpx.Response(200, json={"id": "copied_doc", "name": "doc.pdf", "size": "42"})
        return httpx.Response(404)

    monkeypatch.setattr(
        modal_app,
        "_gdrive_http_client_factory",
        lambda: httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    )

    resp = client.post(
        "/api/gdrive/transfer",
        json={
            "items": [{"file_id": "src_fld_1", "name": "FolderA", "is_folder": True}],
            "src_access_token": "tok_a",
            "dst_access_token": "tok_b",
            "src_email": "a@gmail.com",
            "dst_email": "b@gmail.com",
        },
    )
    assert resp.status_code == 200, resp.text
    job_id = resp.json()["job_id"]

    deadline = time.monotonic() + 5.0
    job_data = None
    while time.monotonic() < deadline:
        r = client.get(f"/api/gdrive/jobs/{job_id}")
        assert r.status_code == 200
        job_data = r.json()
        if job_data["status"] in ("done", "error"):
            break
        time.sleep(0.03)

    assert job_data is not None
    assert job_data["status"] == "done", job_data
    assert job_data["direction"] == "drive_to_drive"
    assert job_data["files_done"] == 1
    assert job_data["server_copied_files"] == 1
    assert job_data["streamed_files"] == 0
    assert job_data["drive_file_id"] == "dst_root_1"
    assert revoked == ["perm_api"]


def test_hybrid_streaming_progress_and_dedup():
    """Проверяет потоковый прогресс по мере переноса и пропуск дубликатов в существующей папке."""
    src_tok = "tok_src"
    dst_tok = "tok_dst"
    copied_ids: list[str] = []
    progress_events: list[tuple[int, int, int, int, int]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("Authorization", "")
        path = request.url.path

        if request.method == "POST" and path.endswith("/permissions"):
            return httpx.Response(201, json={"id": "p_stream"})
        if request.method == "DELETE" and "/permissions/" in path:
            return httpx.Response(204)

        if request.method == "GET" and path == "/drive/v3/files":
            q = request.url.params.get("q", "")
            if auth == f"Bearer {src_tok}":
                if "'src_root' in parents" in q:
                    return httpx.Response(
                        200,
                        json={
                            "files": [
                                {"id": "f_already", "name": "already.bin", "mimeType": "application/octet-stream", "size": "100"},
                                {"id": "f_fresh", "name": "fresh.bin", "mimeType": "application/octet-stream", "size": "250"},
                                {"id": "src_sub", "name": "Sub", "mimeType": gdrive_bridge._DRIVE_FOLDER_MIME},
                            ]
                        },
                    )
                if "'src_sub' in parents" in q:
                    return httpx.Response(
                        200,
                        json={"files": [{"id": "f_sub", "name": "sub.txt", "mimeType": "text/plain", "size": "50"}]},
                    )
                return httpx.Response(200, json={"files": []})

            if auth == f"Bearer {dst_tok}":
                if "name = 'HDD'" in q:
                    # Папка HDD уже существует на целевом диске
                    return httpx.Response(200, json={"files": [{"id": "dst_existing_hdd", "name": "HDD"}]})
                if "name = 'Sub'" in q:
                    return httpx.Response(200, json={"files": []})
                if "'dst_existing_hdd' in parents" in q:
                    return httpx.Response(
                        200,
                        json={
                            "files": [
                                {"id": "dup_1", "name": "already.bin", "mimeType": "application/octet-stream", "size": "100"},
                            ]
                        },
                    )
                return httpx.Response(200, json={"files": []})

        if request.method == "POST" and path == "/drive/v3/files":
            meta = json.loads(request.content.decode("utf-8"))
            return httpx.Response(201, json={"id": f"dst_new_{meta['name']}", "name": meta["name"]})

        if request.method == "POST" and path.endswith("/copy"):
            src_id = path.split("/")[-2]
            copied_ids.append(src_id)
            return httpx.Response(200, json={"id": f"copy_{src_id}", "name": src_id, "size": "250"})

        return httpx.Response(404)

    def on_prog(transferred: int, total: int, done: int, total_files: int, failed: int) -> None:
        progress_events.append((transferred, total, done, total_files, failed))

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await gdrive_bridge.transfer_gdrive_to_gdrive(
                client=client,
                items=[{"file_id": "src_root", "name": "HDD", "is_folder": True}],
                src_access_token=src_tok,
                dst_access_token=dst_tok,
                src_email="a@gmail.com",
                dst_email="b@gmail.com",
                progress_detail_cb=on_prog,
            )

    summary = asyncio.run(run())
    assert summary["files_done"] == 3
    assert summary["files_failed"] == 0
    assert summary["transferred_bytes"] == 400
    assert "f_already" not in copied_ids
    assert set(copied_ids) == {"f_fresh", "f_sub"}
    # Прогресс должен поступать потоково (включая промежуточные total_files < 3 или done < total_files)
    assert len(progress_events) >= 2
    assert progress_events[-1] == (400, 400, 3, 3, 0)


def test_transfer_folder_skips_broken_shortcut_and_continues():
    src_tok = "tok_src"
    dst_tok = "tok_dst"

    def handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("Authorization", "")
        path = request.url.path

        if request.method == "GET" and path.startswith("/drive/v3/files/"):
            fid = path.rsplit("/", 1)[-1]
            if fid == "old_fld":
                return httpx.Response(
                    200,
                    json={"id": "old_fld", "name": "OLD", "mimeType": gdrive_bridge._DRIVE_FOLDER_MIME},
                )
            # Целевой файл ярлыка удалён / недоступен (404)
            return httpx.Response(404, json={"error": {"message": "File not found"}})

        if request.method == "GET" and path == "/drive/v3/files":
            q = request.url.params.get("q", "")
            if auth == f"Bearer {src_tok}" and "'old_fld' in parents" in q:
                return httpx.Response(
                    200,
                    json={
                        "files": [
                            {"id": "ok_file", "name": "notes.txt", "mimeType": "text/plain", "size": "1024"},
                            {
                                "id": "bad_sc",
                                "name": "Models Colab",
                                "mimeType": gdrive_bridge.GDRIVE_SHORTCUT_MIME,
                                "shortcutDetails": {"targetId": "missing_target"},
                            },
                        ]
                    },
                )
            return httpx.Response(200, json={"files": []})

        if request.method == "POST" and path.endswith("/permissions"):
            return httpx.Response(200, json={"id": "perm_1"})

        if request.method == "DELETE" and "/permissions/" in path:
            return httpx.Response(204)

        if request.method == "POST" and path == "/drive/v3/files":
            meta = json.loads(request.content.decode("utf-8"))
            return httpx.Response(201, json={"id": f"dst_{meta['name']}", "name": meta["name"]})

        if request.method == "POST" and path.endswith("/copy"):
            return httpx.Response(200, json={"id": "copy_ok", "name": "notes.txt", "size": "1024"})

        return httpx.Response(404)

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await gdrive_bridge.transfer_gdrive_to_gdrive(
                client=client,
                items=[{"file_id": "old_fld", "name": "OLD", "is_folder": True}],
                src_access_token=src_tok,
                dst_access_token=dst_tok,
                src_email="a@gmail.com",
                dst_email="b@gmail.com",
            )

    summary = asyncio.run(run())
    assert summary["files_done"] == 1
    assert summary["files_failed"] == 1
    assert summary["total_files"] == 2
    assert summary["transferred_bytes"] == 1024
    assert len(summary["failed_files"]) == 1
    assert "OLD/Models Colab" in summary["failed_files"][0]
    assert "не найден в Google Drive" in summary["failed_files"][0]


def test_rate_limiter_staggers_workers_and_recovers(monkeypatch):
    sleeps: list[float] = []
    fake_now = [100.0]

    monkeypatch.setattr(gdrive_bridge.time, "monotonic", lambda: fake_now[0])

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)
        fake_now[0] += delay

    monkeypatch.setattr(gdrive_bridge.asyncio, "sleep", fake_sleep)

    async def run():
        limiter = gdrive_bridge._DriveRateLimiter(min_write_interval=0.05)
        await limiter.sleep_and_cooldown(1.0)
        assert limiter._adaptive_interval > 0.0
        # Запускаем 3 конкурентных write-запроса: слоты должны быть разнесены, а не в одну миллисекунду
        await asyncio.gather(
            limiter.wait_if_needed(is_write=True),
            limiter.wait_if_needed(is_write=True),
            limiter.wait_if_needed(is_write=True),
        )
        prev_interval = limiter._adaptive_interval
        limiter.on_success()
        assert limiter._adaptive_interval < prev_interval

    asyncio.run(run())
    # Первый sleep — cooldown (1.0s), последующие wait_if_needed должны иметь staggered задержки > 0
    assert sleeps[0] == pytest.approx(1.0)
    assert len(sleeps) >= 2


def test_server_copy_quota_403_does_not_double_retry_or_fallback(monkeypatch):
    monkeypatch.setattr(gdrive_bridge, "_MAX_DRIVE_RETRIES", 2)

    async def fast_sleep(_delay: float) -> None:
        return None

    monkeypatch.setattr(gdrive_bridge.asyncio, "sleep", fast_sleep)

    copy_calls = 0
    upload_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal copy_calls, upload_calls
        if request.method == "POST" and request.url.path.endswith("/copy"):
            copy_calls += 1
            return httpx.Response(
                403,
                json={"error": {"errors": [{"reason": "userRateLimitExceeded", "message": "User rate limit exceeded."}]}},
            )
        if request.method == "POST" and "/upload/drive/v3/files" in request.url.path:
            upload_calls += 1
            return httpx.Response(500)
        return httpx.Response(404)

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            with pytest.raises(gdrive_bridge._DriveQuotaError):
                await gdrive_bridge._try_server_copy_file(
                    client=client,
                    src_file_id="f1",
                    file_name="big.bin",
                    target_parent_id=None,
                    dst_tm=gdrive_bridge.GDriveTokenManager(access_token="dst"),
                    retry_consistency=True,
                )

    asyncio.run(run())
    # Без двойного ретрая ровно _MAX_DRIVE_RETRIES (2), а не 2 * 2 = 4, и 0 upload-попыток
    assert copy_calls == 2
    assert upload_calls == 0


def test_shortcut_folder_gets_temp_permission_and_revokes():
    src_tok = "tok_src"
    dst_tok = "tok_dst"
    granted_ids: list[str] = []
    revoked: list[tuple[str, str]] = []
    copied: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("Authorization", "")
        path = request.url.path

        if request.method == "GET" and path.startswith("/drive/v3/files/"):
            fid = path.rsplit("/", 1)[-1]
            if fid == "root_fld":
                return httpx.Response(200, json={"id": "root_fld", "name": "Root", "mimeType": gdrive_bridge._DRIVE_FOLDER_MIME})
            if fid == "sc_target_fld":
                return httpx.Response(200, json={"id": "sc_target_fld", "name": "TargetSub", "mimeType": gdrive_bridge._DRIVE_FOLDER_MIME})
            return httpx.Response(404)

        if request.method == "GET" and path == "/drive/v3/files":
            q = request.url.params.get("q", "")
            if auth == f"Bearer {src_tok}":
                if "'root_fld' in parents" in q:
                    return httpx.Response(
                        200,
                        json={
                            "files": [
                                {
                                    "id": "sc_fld",
                                    "name": "ShortcutSub",
                                    "mimeType": gdrive_bridge.GDRIVE_SHORTCUT_MIME,
                                    "shortcutDetails": {"targetId": "sc_target_fld", "targetMimeType": gdrive_bridge._DRIVE_FOLDER_MIME},
                                }
                            ]
                        },
                    )
                if "'sc_target_fld' in parents" in q:
                    return httpx.Response(
                        200,
                        json={"files": [{"id": "inside_sc_file", "name": "model.bin", "mimeType": "application/octet-stream", "size": "777"}]},
                    )
            return httpx.Response(200, json={"files": []})

        if request.method == "POST" and path.endswith("/permissions"):
            fid = path.split("/")[-2]
            granted_ids.append(fid)
            return httpx.Response(201, json={"id": f"perm_{fid}"})

        if request.method == "DELETE" and "/permissions/" in path:
            parts = path.split("/")
            revoked.append((parts[-3], parts[-1]))
            return httpx.Response(204)

        if request.method == "POST" and path == "/drive/v3/files":
            meta = json.loads(request.content.decode("utf-8"))
            return httpx.Response(201, json={"id": f"dst_{meta['name']}", "name": meta["name"]})

        if request.method == "POST" and path.endswith("/copy"):
            fid = path.split("/")[-2]
            copied.append(fid)
            return httpx.Response(200, json={"id": f"copy_{fid}", "name": "model.bin", "size": "777"})

        return httpx.Response(404)

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await gdrive_bridge.transfer_gdrive_to_gdrive(
                client=client,
                items=[{"file_id": "root_fld", "name": "Root", "is_folder": True}],
                src_access_token=src_tok,
                dst_access_token=dst_tok,
                src_email="a@gmail.com",
                dst_email="b@gmail.com",
            )

    summary = asyncio.run(run())
    assert summary["files_done"] == 1
    assert summary["server_copied_files"] == 1
    assert copied == ["inside_sc_file"]
    assert set(granted_ids) == {"root_fld", "sc_target_fld"}
    assert set(revoked) == {("root_fld", "perm_root_fld"), ("sc_target_fld", "perm_sc_target_fld")}


def test_quota_circuit_breaker_stops_early_and_revokes(monkeypatch):
    monkeypatch.setattr(gdrive_bridge, "_MAX_DRIVE_RETRIES", 1)
    monkeypatch.setattr(gdrive_bridge, "_QUOTA_CIRCUIT_MIN_ERRORS", 3)
    monkeypatch.setattr(gdrive_bridge, "_QUOTA_CIRCUIT_MIN_ELAPSED_SEC", 0.0)

    revoked: list[tuple[str, str]] = []
    copy_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal copy_calls
        path = request.url.path
        if request.method == "POST" and path.endswith("/permissions"):
            return httpx.Response(201, json={"id": "p_root"})
        if request.method == "DELETE" and "/permissions/" in path:
            parts = path.split("/")
            revoked.append((parts[-3], parts[-1]))
            return httpx.Response(204)
        if request.method == "GET" and path == "/drive/v3/files":
            auth = request.headers.get("Authorization", "")
            if auth == "Bearer tok_dst":
                return httpx.Response(200, json={"files": []})
            return httpx.Response(
                200,
                json={
                    "files": [
                        {"id": f"f_{i}", "name": f"f_{i}.bin", "mimeType": "application/octet-stream", "size": "100"}
                        for i in range(10)
                    ]
                },
            )
        if request.method == "POST" and path == "/drive/v3/files":
            meta = json.loads(request.content.decode("utf-8"))
            return httpx.Response(201, json={"id": f"dst_{meta['name']}", "name": meta["name"]})
        if request.method == "POST" and path.endswith("/copy"):
            copy_calls += 1
            return httpx.Response(
                403,
                json={"error": {"errors": [{"reason": "userRateLimitExceeded", "message": "User rate limit exceeded."}]}},
            )
        return httpx.Response(404)

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            with pytest.raises(gdrive_bridge._DriveQuotaError) as exc_info:
                await gdrive_bridge.transfer_gdrive_to_gdrive(
                    client=client,
                    items=[{"file_id": "root_q", "name": "QFolder", "is_folder": True}],
                    src_access_token="tok_src",
                    dst_access_token="tok_dst",
                    src_email="a@gmail.com",
                    dst_email="b@gmail.com",
                    concurrency=2,
                )
            assert "750 ГБ" in str(exc_info.value)

    asyncio.run(run())
    assert copy_calls < 10
    assert revoked == [("root_q", "p_root")]


def test_speed_tracker_decays_to_zero_when_idle(monkeypatch):
    fake_now = [10.0]
    monkeypatch.setattr(modal_app.time, "monotonic", lambda: fake_now[0])
    tracker = modal_app._make_gdrive_speed_tracker()

    fake_now[0] = 11.0
    bps1 = tracker(1024 * 1024)
    assert bps1 > 0

    # Имитируем простой 5 секунд без передачи байтов -> скорость должна затухнуть до 0
    for _ in range(5):
        fake_now[0] += 2.1
        bps = tracker(1024 * 1024)
    assert bps == 0


def test_folder_creation_concurrency_is_bounded():
    in_flight = 0
    max_in_flight = 0

    class BoundedFolderTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            nonlocal in_flight, max_in_flight
            path = request.url.path
            auth = request.headers.get("Authorization", "")
            if request.method == "POST" and path.endswith("/permissions"):
                return httpx.Response(201, json={"id": "p_root"})
            if request.method == "DELETE" and "/permissions/" in path:
                return httpx.Response(204)
            if request.method == "GET" and path == "/drive/v3/files":
                q = request.url.params.get("q", "")
                if auth == "Bearer tok_dst":
                    return httpx.Response(200, json={"files": []})
                if "'root_fld' in parents" in q:
                    return httpx.Response(
                        200,
                        json={
                            "files": [
                                {"id": f"sub_{i}", "name": f"Sub_{i}", "mimeType": gdrive_bridge._DRIVE_FOLDER_MIME}
                                for i in range(10)
                            ]
                        },
                    )
                for i in range(10):
                    if f"'sub_{i}' in parents" in q:
                        return httpx.Response(
                            200,
                            json={
                                "files": [
                                    {
                                        "id": f"file_{i}",
                                        "name": f"f_{i}.bin",
                                        "mimeType": "application/octet-stream",
                                        "size": "128",
                                    }
                                ]
                            },
                        )
                return httpx.Response(200, json={"files": []})
            if request.method == "POST" and path == "/drive/v3/files":
                meta = json.loads(request.content.decode("utf-8"))
                in_flight += 1
                if in_flight > max_in_flight:
                    max_in_flight = in_flight
                try:
                    await asyncio.sleep(0.02)
                finally:
                    in_flight -= 1
                return httpx.Response(201, json={"id": f"dst_{meta['name']}", "name": meta["name"]})
            if request.method == "POST" and path.endswith("/copy"):
                fid = path.split("/")[-2]
                return httpx.Response(200, json={"id": f"copy_{fid}", "name": f"{fid}.bin", "size": "128"})
            return httpx.Response(404)

    async def run():
        async with httpx.AsyncClient(transport=BoundedFolderTransport()) as client:
            return await gdrive_bridge.transfer_gdrive_to_gdrive(
                client=client,
                items=[{"file_id": "root_fld", "name": "Root", "is_folder": True}],
                src_access_token="tok_src",
                dst_access_token="tok_dst",
                src_email="a@gmail.com",
                dst_email="b@gmail.com",
                src_rate_limiter=gdrive_bridge._DriveRateLimiter(min_write_interval=0.0),
                dst_rate_limiter=gdrive_bridge._DriveRateLimiter(min_write_interval=0.0),
                concurrency=5,
                list_concurrency=8,
            )

    summary = asyncio.run(run())
    assert summary["files_done"] == 10
    assert summary["files_failed"] == 0
    assert max_in_flight <= 2


def test_subfolder_quota_error_does_not_abort_sibling_folders(monkeypatch):
    monkeypatch.setattr(gdrive_bridge, "_MAX_DRIVE_RETRIES", 1)
    monkeypatch.setattr(gdrive_bridge, "_QUOTA_CIRCUIT_MIN_ERRORS", 8)

    copied: list[str] = []

    class PartialFolderFailTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            path = request.url.path
            auth = request.headers.get("Authorization", "")
            if request.method == "POST" and path.endswith("/permissions"):
                return httpx.Response(201, json={"id": "p_root"})
            if request.method == "DELETE" and "/permissions/" in path:
                return httpx.Response(204)
            if request.method == "GET" and path == "/drive/v3/files":
                q = request.url.params.get("q", "")
                if auth == "Bearer tok_dst":
                    return httpx.Response(200, json={"files": []})
                if "'root_fld' in parents" in q:
                    return httpx.Response(
                        200,
                        json={
                            "files": [
                                {"id": "bad_sub", "name": "BadSub", "mimeType": gdrive_bridge._DRIVE_FOLDER_MIME},
                                {"id": "good_sub", "name": "GoodSub", "mimeType": gdrive_bridge._DRIVE_FOLDER_MIME},
                            ]
                        },
                    )
                if "'bad_sub' in parents" in q:
                    await asyncio.sleep(0.02)
                    return httpx.Response(
                        200,
                        json={"files": [{"id": "bad_file", "name": "bad.bin", "mimeType": "application/octet-stream", "size": "100"}]},
                    )
                if "'good_sub' in parents" in q:
                    await asyncio.sleep(0.03)
                    return httpx.Response(
                        200,
                        json={"files": [{"id": "good_file", "name": "good.bin", "mimeType": "application/octet-stream", "size": "200"}]},
                    )
                return httpx.Response(200, json={"files": []})
            if request.method == "POST" and path == "/drive/v3/files":
                meta = json.loads(request.content.decode("utf-8"))
                if meta["name"] == "BadSub":
                    return httpx.Response(
                        403,
                        json={"error": {"errors": [{"reason": "userRateLimitExceeded", "message": "User rate limit exceeded."}]}},
                    )
                return httpx.Response(201, json={"id": f"dst_{meta['name']}", "name": meta["name"]})
            if request.method == "POST" and path.endswith("/copy"):
                fid = path.split("/")[-2]
                copied.append(fid)
                return httpx.Response(200, json={"id": f"copy_{fid}", "name": "good.bin", "size": "200"})
            return httpx.Response(404)

    async def run():
        async with httpx.AsyncClient(transport=PartialFolderFailTransport()) as client:
            return await gdrive_bridge.transfer_gdrive_to_gdrive(
                client=client,
                items=[{"file_id": "root_fld", "name": "Root", "is_folder": True}],
                src_access_token="tok_src",
                dst_access_token="tok_dst",
                src_email="a@gmail.com",
                dst_email="b@gmail.com",
                src_rate_limiter=gdrive_bridge._DriveRateLimiter(min_write_interval=0.0),
                dst_rate_limiter=gdrive_bridge._DriveRateLimiter(min_write_interval=0.0),
            )

    summary = asyncio.run(run())
    assert summary["files_done"] == 1
    assert summary["files_failed"] == 1
    assert copied == ["good_file"]
    assert len(summary["failed_files"]) == 1
    assert "BadSub" in summary["failed_files"][0]
    assert "лимит API" in summary["failed_files"][0]


def test_raise_drive_http_error_distinguishes_storage_rate_and_download_quota():
    storage_body = json.dumps({
        "error": {"errors": [{"reason": "storageQuotaExceeded", "message": "The user's Drive storage quota has been exceeded."}]}
    })
    assert gdrive_bridge._is_transient_drive_403(403, storage_body) is False

    storage_calls = 0

    def storage_handler(_request: httpx.Request) -> httpx.Response:
        nonlocal storage_calls
        storage_calls += 1
        return httpx.Response(403, text=storage_body)

    async def run_storage_req():
        async with httpx.AsyncClient(transport=httpx.MockTransport(storage_handler)) as client:
            return await gdrive_bridge._drive_request_with_refresh(
                client,
                "POST",
                "https://www.googleapis.com/drive/v3/files",
                gdrive_bridge.GDriveTokenManager(access_token="tok"),
            )

    resp = asyncio.run(run_storage_req())
    assert resp.status_code == 403
    assert storage_calls == 1

    with pytest.raises(ValueError) as storage_exc:
        gdrive_bridge._raise_drive_http_error(403, storage_body, file_name="Qwen_062024ju")
    assert not isinstance(storage_exc.value, gdrive_bridge._DriveQuotaError)
    assert "квота хранилища" in str(storage_exc.value)
    assert gdrive_bridge._is_fatal_folder_error(storage_exc.value) is True

    rate_body = json.dumps({
        "error": {"errors": [{"reason": "userRateLimitExceeded", "message": "User rate limit exceeded."}]}
    })
    with pytest.raises(gdrive_bridge._DriveQuotaError) as rate_exc:
        gdrive_bridge._raise_drive_http_error(403, rate_body, file_name="Qwen_062024ju")
    assert "лимит API" in str(rate_exc.value)
    assert "скачивание" not in str(rate_exc.value)

    dl_body = json.dumps({
        "error": {"errors": [{"reason": "downloadQuotaExceeded", "message": "The download quota for this file has been exceeded."}]}
    })
    with pytest.raises(gdrive_bridge._DriveQuotaError) as dl_exc:
        gdrive_bridge._raise_drive_http_error(403, dl_body, file_name="weights.bin")
    assert "скачивание" in str(dl_exc.value)


