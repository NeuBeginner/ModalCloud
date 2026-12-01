"""Тесты докачки после длительного разрыва связи, идемпотентности чанков
и многопоточной параллельной загрузки с прогрессом очереди.
"""

from __future__ import annotations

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

import modal_app  # noqa: E402
import desktop_client.api_client as api_mod  # noqa: E402
from desktop_client.api_client import ModalCloudClient  # noqa: E402
from desktop_client.crypto_container import decrypt_container, encrypt_bytes  # noqa: E402
from desktop_client.state_db import ProfileStore, VaultProfile, make_profile_id  # noqa: E402
from desktop_client.sync_engine import SyncEngine  # noqa: E402
from vault_auth import SignedClient, TEST_PASSWORD, init_vault  # noqa: E402


class CountingVolume:
    def __init__(self):
        self.commits = 0
        self.reloads = 0

    def commit(self) -> None:
        self.commits += 1

    def reload(self) -> None:
        self.reloads += 1


@pytest.fixture()
def vault_env(tmp_path, monkeypatch):
    vault_dir = tmp_path / "vault"
    vol = CountingVolume()
    monkeypatch.setattr(modal_app, "VAULT_DIR", str(vault_dir))
    monkeypatch.setattr(modal_app, "volume", vol)
    modal_app._auth_cache["data"] = None
    modal_app._auth_cache["ts"] = 0.0
    modal_app.reset_replay_state()
    raw = TestClient(modal_app.api)
    key = init_vault(raw, vault_dir, TEST_PASSWORD)
    signed = SignedClient(raw, key)
    return vault_dir, vol, raw, signed


def test_chunk_status_idempotent_retry_and_volume_commit(vault_env):
    """Повторная отправка чанка по тому же offset не портит файл, статус точен, volume коммитится."""
    vault_dir, vol, _raw, client = vault_env

    payload = encrypt_bytes(b"A" * 60000 + b"B" * 60000, TEST_PASSWORD, original_name="video.bin")
    chunk_size = 40000
    chunks = [payload[i:i + chunk_size] for i in range(0, len(payload), chunk_size)]
    assert len(chunks) >= 3
    file_id = "resume_sess_1"
    filename = "video.bin.modalcloud"

    # До начала статус пустой.
    st0 = client.get("/api/upload/status", params={"file_id": file_id, "filename": filename})
    assert st0.status_code == 200
    assert st0.json()["exists"] is False
    assert st0.json()["uploaded_bytes"] == 0

    # Отправляем чанк 0.
    r0 = client.post(
        "/api/upload/chunk",
        data={
            "file_id": file_id,
            "chunk_index": "0",
            "total_chunks": str(len(chunks)),
            "total_size": str(len(payload)),
            "offset": "0",
            "chunk_size": str(chunk_size),
        },
        files={"file": (filename, chunks[0], "application/octet-stream")},
    )
    assert r0.status_code == 200
    assert vol.commits >= 1

    # Отправляем чанк 1.
    r1 = client.post(
        "/api/upload/chunk",
        data={
            "file_id": file_id,
            "chunk_index": "1",
            "total_chunks": str(len(chunks)),
            "total_size": str(len(payload)),
            "offset": str(chunk_size),
            "chunk_size": str(chunk_size),
        },
        files={"file": (filename, chunks[1], "application/octet-stream")},
    )
    assert r1.status_code == 200

    # Имитируем повторную отправку чанка 1 (после сетевого обрыва) — не должна дублировать байты!
    r1_dup = client.post(
        "/api/upload/chunk",
        data={
            "file_id": file_id,
            "chunk_index": "1",
            "total_chunks": str(len(chunks)),
            "total_size": str(len(payload)),
            "offset": str(chunk_size),
            "chunk_size": str(chunk_size),
        },
        files={"file": (filename, chunks[1], "application/octet-stream")},
    )
    assert r1_dup.status_code == 200

    # Проверяем статус после перезапуска/обрыва.
    st = client.get("/api/upload/status", params={"file_id": file_id, "filename": filename}).json()
    assert st["exists"] is True
    assert st["next_chunk_index"] == 2
    assert st["uploaded_bytes"] == len(chunks[0]) + len(chunks[1])

    # Досылаем оставшиеся чанки.
    for idx in range(2, len(chunks)):
        r = client.post(
            "/api/upload/chunk",
            data={
                "file_id": file_id,
                "chunk_index": str(idx),
                "total_chunks": str(len(chunks)),
                "total_size": str(len(payload)),
                "offset": str(idx * chunk_size),
                "chunk_size": str(chunk_size),
            },
            files={"file": (filename, chunks[idx], "application/octet-stream")},
        )
        assert r.status_code == 200

    # Итоговый файл на диске должен байт-в-байт совпадать с исходным контейнером и расшифровываться.
    saved = (vault_dir / filename).read_bytes()
    assert saved == payload
    dec = decrypt_container(saved, TEST_PASSWORD)
    assert dec.data == b"A" * 60000 + b"B" * 60000


def test_desktop_client_resumes_after_long_outage(vault_env, monkeypatch):
    """ModalCloudClient ждёт восстановления после длительного обрыва (6 сбоев подряд)
    и продолжает загрузку ровно с недозакачанного чанка, не перекачивая ранние чанки.
    """
    vault_dir, _vol, _raw, _signed = vault_env
    monkeypatch.setattr(api_mod, "SINGLE_UPLOAD_LIMIT", 16 * 1024)
    monkeypatch.setattr(api_mod, "UPLOAD_CHUNK_SIZE", 16 * 1024)

    container = encrypt_bytes(b"Z" * 50000, TEST_PASSWORD, original_name="archive.dat")
    assert len(container) > 48 * 1024  # как минимум 4 чанка

    client = ModalCloudClient("http://testserver")
    client._client.close()
    client._client = TestClient(modal_app.api)
    client.retry_base_delay = 0.01
    client.retry_max_delay = 0.02
    client.unlock(TEST_PASSWORD)

    sent_chunks: list[int] = []
    outage_left = {"count": 6}
    orig_request = client._client.request

    def flaky_request(method, url, **kwargs):
        if method == "POST" and url == "/api/upload/chunk":
            idx = int((kwargs.get("data") or {}).get("chunk_index", -1))
            if idx == 2 and outage_left["count"] > 0:
                outage_left["count"] -= 1
                raise httpx.ConnectError("simulated long network outage")
            sent_chunks.append(idx)
        elif method == "GET" and url == "/api/upload/status" and outage_left["count"] > 0:
            raise httpx.ConnectError("still offline")
        return orig_request(method, url, **kwargs)

    monkeypatch.setattr(client._client, "request", flaky_request)

    statuses: list[str] = []
    res = client.upload_container(
        container,
        "archive.dat.modalcloud",
        status_cb=lambda s: statuses.append(s),
    )
    client.close()

    assert res["ok"] is True
    assert outage_left["count"] == 0
    assert any("Нет связи" in s for s in statuses)
    # Чанки 0 и 1 были отправлены ровно по 1 разу — не перекачивались заново!
    assert sent_chunks.count(0) == 1
    assert sent_chunks.count(1) == 1
    assert sent_chunks.count(2) == 1
    assert (vault_dir / "archive.dat.modalcloud").read_bytes() == container


def test_sync_engine_parallel_uploads_and_queue_progress(vault_env, tmp_path, monkeypatch):
    """SyncEngine загружает очередь в несколько потоков и отчитывается счётчиком очереди."""
    vault_dir, _vol, _raw, _signed = vault_env
    local_dir = tmp_path / "local_mirror"
    app_dir = tmp_path / "app_data"
    local_dir.mkdir()

    for idx in range(6):
        (local_dir / f"file_{idx}.txt").write_text(f"payload-{idx}" * 500, encoding="utf-8")

    base_url = "http://testserver"
    store = ProfileStore(app_dir)
    pid = make_profile_id(base_url, str(local_dir), "")
    profile = VaultProfile(
        profile_id=pid,
        name="ParallelTest",
        server_url=base_url,
        local_dir=str(local_dir),
        cloud_base="",
    )

    progress_events: list[tuple[str, int, int]] = []
    engine = SyncEngine(
        profile,
        store,
        on_progress=lambda lbl, d, t: progress_events.append((lbl, d, t)),
        enable_cloud_placeholders=False,
        max_workers=3,
    )
    engine.client._client.close()
    engine.client._client = TestClient(modal_app.api)

    # Замеряем пиковое число одновременных загрузок.
    active_now = 0
    peak_active = 0
    lock = threading.Lock()
    orig_upload = engine.client.upload_container

    def tracked_upload(*args, **kwargs):
        nonlocal active_now, peak_active
        with lock:
            active_now += 1
            peak_active = max(peak_active, active_now)
        time.sleep(0.08)
        try:
            return orig_upload(*args, **kwargs)
        finally:
            with lock:
                active_now -= 1

    monkeypatch.setattr(engine.client, "upload_container", tracked_upload)

    engine.connect(TEST_PASSWORD, start_background=False)
    report = engine.last_report
    assert report is not None
    engine.detach()

    assert report.uploaded == 6
    assert not report.errors
    assert peak_active >= 2, f"Ожидалась параллельная загрузка (>=2 потоков), было {peak_active}"
    assert any("Очередь:" in lbl and "/ 6" in lbl for lbl, _, _ in progress_events)
    for idx in range(6):
        assert (vault_dir / f"file_{idx}.txt.modalcloud").is_file()
