import asyncio
import base64
import hashlib
import os
import sys
import time
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(PROJECT_ROOT / "tests"))

import desktop_client.crypto_container as crypto_container  # noqa: E402
import gdrive_bridge  # noqa: E402
import modal_app  # noqa: E402
from desktop_client.crypto_container import decrypt_container, encrypt_bytes  # noqa: E402
from vault_auth import SignedClient, TEST_PASSWORD, derive_key, init_vault  # noqa: E402


class RecordingVolume:
    """Локальный Volume-заглушка, фиксирующая порядок commit/reload."""

    def __init__(self, events: list | None = None):
        self.events = events if events is not None else []
        self.commit_count = 0
        self.reload_count = 0

    def commit(self) -> None:
        self.commit_count += 1
        self.events.append(("local_commit", self.commit_count))

    def reload(self) -> None:
        self.reload_count += 1
        self.events.append(("local_reload", self.reload_count))


class _AsyncMethod:
    """Обёртка с .aio, совместимая с вызовами Modal SDK."""

    def __init__(self, fn):
        self.aio = fn

    def __call__(self, *args, **kwargs):
        return self.aio(*args, **kwargs)


class FakeRemoteVolume:
    """Имитация удалённого modal.Volume с отслеживанием конкурентности и порядка операций."""

    def __init__(
        self,
        files: dict[str, bytes] | None = None,
        *,
        events: list | None = None,
        remove_delay: float = 0.0,
        read_delay: float = 0.0,
        upload_delay: float = 0.0,
    ):
        self.files: dict[str, bytes] = dict(files or {})
        self.events = events if events is not None else []
        self.batches: list[list[tuple[str, bytes]]] = []
        self.remove_delay = remove_delay
        self.read_delay = read_delay
        self.upload_delay = upload_delay
        self.active_removes = 0
        self.max_concurrent_removes = 0
        self.active_reads = 0
        self.max_concurrent_reads = 0

        self.listdir = _AsyncMethod(self._listdir_aio)
        self.batch_upload = _AsyncMethod(self._batch_upload_aio)
        self.read_file = _AsyncMethod(self._read_file_aio)
        self.remove_file = _AsyncMethod(self._remove_file_aio)

    async def _listdir_aio(self, root: str, recursive: bool = True):
        prefix = "/" + root.strip("/")
        out = []
        for fpath, data in self.files.items():
            if fpath == prefix or fpath.startswith(prefix.rstrip("/") + "/"):
                out.append(SimpleNamespace(type=1, path=fpath, size=len(data)))
        return out

    @asynccontextmanager
    async def _batch_upload_aio(self, force: bool = False):
        staged: list[tuple[Path, str]] = []

        class _Batch:
            def put_file(self, local_file, remote_path: str):
                staged.append((Path(local_file), str(remote_path)))

        yield _Batch()
        if self.upload_delay > 0:
            await asyncio.sleep(self.upload_delay)
        batch_record: list[tuple[str, bytes]] = []
        for local_p, remote_p in staged:
            data = local_p.read_bytes()
            self.files[remote_p] = data
            batch_record.append((remote_p, data))
            self.events.append(("remote_put", remote_p))
        self.batches.append(batch_record)

    async def _read_file_aio(self, path: str):
        self.active_reads += 1
        self.max_concurrent_reads = max(self.max_concurrent_reads, self.active_reads)
        try:
            if path not in self.files:
                raise FileNotFoundError(path)
            if self.read_delay > 0:
                await asyncio.sleep(self.read_delay)
            data = self.files[path]
            self.events.append(("remote_read", path))
            mid = max(1, len(data) // 2)
            if len(data) > 1:
                yield data[:mid]
                yield data[mid:]
            else:
                yield data
        finally:
            self.active_reads -= 1

    async def _remove_file_aio(self, path: str, recursive: bool = False):
        self.active_removes += 1
        self.max_concurrent_removes = max(self.max_concurrent_removes, self.active_removes)
        try:
            if self.remove_delay > 0:
                await asyncio.sleep(self.remove_delay)
            if recursive:
                prefix = path.rstrip("/") + "/"
                matching = [k for k in list(self.files.keys()) if k == path or k.startswith(prefix)]
                if not matching:
                    raise FileNotFoundError(path)
                for k in matching:
                    del self.files[k]
                self.events.append(("remote_remove_recursive", path))
                return
            if path not in self.files:
                raise FileNotFoundError(path)
            del self.files[path]
            self.events.append(("remote_remove", path))
        finally:
            self.active_removes -= 1


@pytest.fixture()
def vault_env(tmp_path, monkeypatch):
    vault_dir = tmp_path / "vault"
    events: list = []
    rec_vol = RecordingVolume(events)
    monkeypatch.setattr(modal_app, "VAULT_DIR", str(vault_dir))
    monkeypatch.setattr(modal_app, "volume", rec_vol)
    modal_app._auth_cache["data"] = None
    modal_app._auth_cache["ts"] = 0.0
    modal_app._remote_auth_cache.clear()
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
        yield SignedClient(raw_client, key), vault_dir, key, rec_vol, events


def _wait_job(client: SignedClient, job_id: str, timeout: float = 10.0) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        resp = client.get(f"/api/gdrive/jobs/{job_id}")
        assert resp.status_code == 200, resp.text
        data = resp.json()
        if data["status"] in ("done", "error", "cancelled"):
            return data
        time.sleep(0.02)
    raise AssertionError(f"Задача {job_id} не завершилась за {timeout}с")


def _patch_remote_modal(monkeypatch, volumes_by_name: dict[str, FakeRemoteVolume]):
    monkeypatch.setattr(
        modal_app.modal.Client,
        "from_credentials",
        SimpleNamespace(aio=lambda tid, tsec: asyncio.sleep(0, result=SimpleNamespace(tid=tid, tsec=tsec))),
    )

    def _fake_from_name(name: str, **kwargs):
        return volumes_by_name[name]

    monkeypatch.setattr(modal_app.modal.Volume, "from_name", _fake_from_name)

    async def _fake_open_remote(remote_creds):
        _, _, vol_name, _ = remote_creds
        return volumes_by_name[vol_name]

    monkeypatch.setattr(modal_app, "_open_remote_volume", _fake_open_remote)


def _make_encrypted_container(
    plaintext: bytes,
    password: str,
    name: str = "doc.bin",
    scope: str = "master",
    iterations: int = 100_000,
) -> bytes:
    return encrypt_bytes(
        plaintext,
        password,
        iterations=iterations,
        original_name=name,
        original_type="application/octet-stream",
        scope=scope,
    )


def test_modal_transfer_local_to_local_move_and_copy(vault_env, monkeypatch):
    client, vault_dir, key, rec_vol, _ = vault_env
    src_dir = vault_dir / "src_folder"
    src_dir.mkdir(parents=True, exist_ok=True)
    f1 = src_dir / "alpha.txt.modalcloud"
    f2 = src_dir / "beta.txt.modalcloud"
    f1.write_bytes(b"ALPHA_PAYLOAD")
    f2.write_bytes(b"BETA_PAYLOAD")

    # Запрещаем любые исходящие HTTP-запросы — путь должен идти чисто локально
    class _ForbidAsyncClient:
        def __init__(self, *args, **kwargs):
            raise AssertionError("HTTP-клиент не должен создаваться при локальном переносе")

    monkeypatch.setattr(modal_app.httpx, "AsyncClient", _ForbidAsyncClient)

    key_b64 = base64.b64encode(key).decode("ascii")
    # 1) Копирование (delete_source=False)
    resp = client.post(
        "/api/modal/import",
        json={
            "source_url": "http://testserver",
            "source_auth_key_b64": key_b64,
            "items": [
                {"source_path": "src_folder/alpha.txt.modalcloud", "rel_path": "alpha.txt.modalcloud", "size": 13},
                {"source_path": "src_folder/beta.txt.modalcloud", "rel_path": "beta.txt.modalcloud", "size": 12},
            ],
            "target_folder": "copy_dst",
            "delete_source": False,
        },
    )
    assert resp.status_code == 200, resp.text
    job = _wait_job(client, resp.json()["job_id"])
    assert job["status"] == "done", job
    assert (vault_dir / "copy_dst" / "alpha.txt.modalcloud").read_bytes() == b"ALPHA_PAYLOAD"
    assert (vault_dir / "copy_dst" / "beta.txt.modalcloud").read_bytes() == b"BETA_PAYLOAD"
    assert f1.is_file() and f2.is_file()

    # 2) Перемещение (delete_source=True)
    commits_before = rec_vol.commit_count
    resp2 = client.post(
        "/api/modal/import",
        json={
            "source_url": "http://testserver",
            "source_auth_key_b64": key_b64,
            "items": [
                {"source_path": "src_folder/alpha.txt.modalcloud", "rel_path": "alpha.txt.modalcloud", "size": 13},
                {"source_path": "src_folder/beta.txt.modalcloud", "rel_path": "beta.txt.modalcloud", "size": 12},
            ],
            "target_folder": "move_dst",
            "delete_source": True,
        },
    )
    assert resp2.status_code == 200, resp2.text
    job2 = _wait_job(client, resp2.json()["job_id"])
    assert job2["status"] == "done", job2
    assert (vault_dir / "move_dst" / "alpha.txt.modalcloud").read_bytes() == b"ALPHA_PAYLOAD"
    assert (vault_dir / "move_dst" / "beta.txt.modalcloud").read_bytes() == b"BETA_PAYLOAD"
    assert not f1.exists() and not f2.exists()
    assert rec_vol.commit_count > commits_before


def test_modal_transfer_local_to_remote_direct_batch(vault_env, monkeypatch):
    client, vault_dir, key, rec_vol, _ = vault_env
    src_dir = vault_dir / "local_src"
    src_dir.mkdir(parents=True, exist_ok=True)
    for i in range(4):
        (src_dir / f"item_{i}.modalcloud").write_bytes(f"DATA_{i}".encode("utf-8"))

    target_vol = FakeRemoteVolume()
    _patch_remote_modal(monkeypatch, {"remote-target-vol": target_vol})

    class _ForbidAsyncClient:
        def __init__(self, *args, **kwargs):
            raise AssertionError("HTTP-клиент не должен использоваться на быстром пути Local -> Remote")

    monkeypatch.setattr(modal_app.httpx, "AsyncClient", _ForbidAsyncClient)
    monkeypatch.setattr(modal_app, "MODAL_XFER_BATCH_FILES", 2)

    commits_before = rec_vol.commit_count
    key_b64 = base64.b64encode(key).decode("ascii")
    resp = client.post(
        "/api/modal/import",
        json={
            "source_url": "http://testserver",
            "source_auth_key_b64": key_b64,
            "items": [
                {"source_path": f"local_src/item_{i}.modalcloud", "rel_path": f"item_{i}.modalcloud", "size": 6}
                for i in range(4)
            ],
            "target_folder": "dst_dir",
            "delete_source": True,
            "target_modal_token_id": "ak-test",
            "target_modal_token_secret": "as-test",
            "target_modal_volume_name": "remote-target-vol",
        },
    )
    assert resp.status_code == 200, resp.text
    job = _wait_job(client, resp.json()["job_id"])
    assert job["status"] == "done", job
    assert len(target_vol.batches) == 2
    for i in range(4):
        assert target_vol.files[f"/vault/dst_dir/item_{i}.modalcloud"] == f"DATA_{i}".encode("utf-8")
        assert not (src_dir / f"item_{i}.modalcloud").exists()
    assert rec_vol.commit_count > commits_before


def test_modal_transfer_remote_to_remote_pipeline_and_parallel_delete(vault_env, monkeypatch):
    client, _, key, _, _ = vault_env
    src_files = {
        f"/vault/pack/f{i}.modalcloud": f"REMOTE_PAYLOAD_{i:02d}".encode("utf-8")
        for i in range(8)
    }
    src_vol = FakeRemoteVolume(src_files, remove_delay=0.04, read_delay=0.01)
    dst_vol = FakeRemoteVolume(
        {"/vault/out/f0.modalcloud": b"ALREADY_THERE"},
        upload_delay=0.01,
    )
    _patch_remote_modal(
        monkeypatch,
        {
            "src-remote-vol": src_vol,
            "dst-remote-vol": dst_vol,
        },
    )
    monkeypatch.setattr(modal_app, "MODAL_XFER_BATCH_FILES", 4)

    key_b64 = base64.b64encode(key).decode("ascii")
    resp = client.post(
        "/api/modal/import",
        json={
            "source_url": "https://other.modal.run",
            "source_auth_key_b64": key_b64,
            "source_remote_headers": {
                "X-Modal-Target-Token-Id": "ak-src",
                "X-Modal-Target-Token-Secret": "as-src",
                "X-Modal-Target-Volume": "src-remote-vol",
            },
            "items": [
                {
                    "source_path": f"pack/f{i}.modalcloud",
                    "rel_path": f"f{i}.modalcloud",
                    "size": len(f"REMOTE_PAYLOAD_{i:02d}"),
                }
                for i in range(8)
            ],
            "target_folder": "out",
            "delete_source": True,
            "skip_existing": True,
            "target_modal_token_id": "ak-dst",
            "target_modal_token_secret": "as-dst",
            "target_modal_volume_name": "dst-remote-vol",
        },
    )
    assert resp.status_code == 200, resp.text
    job = _wait_job(client, resp.json()["job_id"])
    assert job["status"] == "done", job
    # f0 был пропущен из-за skip_existing, остальные 7 перенесены и удалены из src_vol
    assert dst_vol.files["/vault/out/f0.modalcloud"] == b"ALREADY_THERE"
    assert "/vault/pack/f0.modalcloud" in src_vol.files
    for i in range(1, 8):
        assert dst_vol.files[f"/vault/out/f{i}.modalcloud"] == f"REMOTE_PAYLOAD_{i:02d}".encode("utf-8")
        assert f"/vault/pack/f{i}.modalcloud" not in src_vol.files
    assert src_vol.max_concurrent_removes > 1
    assert len(dst_vol.batches) >= 2


def test_modal_transfer_remote_to_local_delete_after_commit(vault_env, monkeypatch):
    client, vault_dir, key, _, events = vault_env
    src_files = {
        "/vault/inbox/one.modalcloud": b"ONE",
        "/vault/inbox/two.modalcloud": b"TWO",
    }
    src_vol = FakeRemoteVolume(src_files, events=events)
    _patch_remote_modal(monkeypatch, {"src-remote-vol": src_vol})

    key_b64 = base64.b64encode(key).decode("ascii")
    resp = client.post(
        "/api/modal/import",
        json={
            "source_url": "https://other.modal.run",
            "source_auth_key_b64": key_b64,
            "source_remote_headers": {
                "X-Modal-Target-Token-Id": "ak-src",
                "X-Modal-Target-Token-Secret": "as-src",
                "X-Modal-Target-Volume": "src-remote-vol",
            },
            "items": [
                {"source_path": "inbox/one.modalcloud", "rel_path": "one.modalcloud", "size": 3},
                {"source_path": "inbox/two.modalcloud", "rel_path": "two.modalcloud", "size": 3},
            ],
            "target_folder": "landed",
            "delete_source": True,
        },
    )
    assert resp.status_code == 200, resp.text
    job = _wait_job(client, resp.json()["job_id"])
    assert job["status"] == "done", job
    assert (vault_dir / "landed" / "one.modalcloud").read_bytes() == b"ONE"
    assert (vault_dir / "landed" / "two.modalcloud").read_bytes() == b"TWO"
    assert not src_vol.files

    commit_indices = [idx for idx, ev in enumerate(events) if ev[0] == "local_commit"]
    remove_indices = [idx for idx, ev in enumerate(events) if ev[0] == "remote_remove"]
    assert commit_indices and remove_indices
    assert max(commit_indices) < min(remove_indices)


def test_modal_transfer_http_source_bulk_delete_and_fallback(vault_env, monkeypatch):
    client, vault_dir, key, _, _ = vault_env
    calls_bulk: list[tuple[str, dict]] = []
    calls_delete: list[str] = []
    bulk_status = {"code": 200}

    class _FakeStreamResp:
        def __init__(self, body: bytes):
            self.status_code = 200
            self._body = body

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def aiter_bytes(self, chunk_size=1024 * 1024):
            yield self._body

        async def aread(self):
            return self._body

    class _FakeAsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        def stream(self, method: str, url: str, headers=None):
            return _FakeStreamResp(f"BODY:{url.split('/')[-1]}".encode("utf-8"))

        async def post(self, url: str, json=None, headers=None):
            calls_bulk.append((url, dict(json or {})))
            if bulk_status["code"] == 200:
                return httpx.Response(200, json={"ok": True, "processed": len((json or {}).get("paths") or []), "failed": []})
            return httpx.Response(bulk_status["code"], json={"detail": "Not Found"})

        async def delete(self, url: str, headers=None):
            calls_delete.append(url)
            return httpx.Response(200, json={"ok": True})

    monkeypatch.setattr(modal_app.httpx, "AsyncClient", _FakeAsyncClient)
    key_b64 = base64.b64encode(key).decode("ascii")

    # 1) Сервер поддерживает POST /api/bulk
    resp1 = client.post(
        "/api/modal/import",
        json={
            "source_url": "https://peer-a.modal.run",
            "source_auth_key_b64": key_b64,
            "items": [
                {"source_path": "f1.modalcloud", "rel_path": "f1.modalcloud", "size": 10},
                {"source_path": "f2.modalcloud", "rel_path": "f2.modalcloud", "size": 10},
            ],
            "target_folder": "from_http_bulk",
            "delete_source": True,
        },
    )
    assert resp1.status_code == 200, resp1.text
    job1 = _wait_job(client, resp1.json()["job_id"])
    assert job1["status"] == "done", job1
    assert len(calls_bulk) == 1
    assert calls_bulk[0][0] == "https://peer-a.modal.run/api/bulk"
    assert calls_bulk[0][1]["action"] == "delete"
    assert set(calls_bulk[0][1]["paths"]) == {"f1.modalcloud", "f2.modalcloud"}
    assert calls_delete == []
    assert (vault_dir / "from_http_bulk" / "f1.modalcloud").read_bytes() == b"BODY:f1.modalcloud"

    # 2) Fallback на DELETE /api/files/... если /api/bulk вернул 404
    calls_bulk.clear()
    bulk_status["code"] = 404
    resp2 = client.post(
        "/api/modal/import",
        json={
            "source_url": "https://peer-b.modal.run",
            "source_auth_key_b64": key_b64,
            "items": [
                {"source_path": "g1.modalcloud", "rel_path": "g1.modalcloud", "size": 10},
                {"source_path": "g2.modalcloud", "rel_path": "g2.modalcloud", "size": 10},
            ],
            "target_folder": "from_http_fallback",
            "delete_source": True,
        },
    )
    assert resp2.status_code == 200, resp2.text
    job2 = _wait_job(client, resp2.json()["job_id"])
    assert job2["status"] == "done", job2
    assert len(calls_bulk) == 1
    assert set(calls_delete) == {
        "https://peer-b.modal.run/api/files/g1.modalcloud",
        "https://peer-b.modal.run/api/files/g2.modalcloud",
    }


def test_reencrypt_container_file_pbkdf2_cache_and_preserve_src(tmp_path, monkeypatch):
    src_pw = "source-secret-pw"
    dst_pw = "target-secret-pw"
    src_salt = os.urandom(16)
    dst_salt = os.urandom(16)
    dst_salt_b64 = base64.b64encode(dst_salt).decode("ascii")
    dst_key = hashlib.pbkdf2_hmac("sha256", dst_pw.encode("utf-8"), dst_salt, 100_000, dklen=32)

    src_dir = tmp_path / "src"
    dst_dir = tmp_path / "dst"
    src_dir.mkdir()
    dst_dir.mkdir()

    # Фиксируем 16-байтную соль при шифровании исходников, чтобы проверить кэширование PBKDF2
    with monkeypatch.context() as m:
        m.setattr(
            crypto_container.secrets,
            "token_bytes",
            lambda n: src_salt if n == 16 else os.urandom(n),
        )
        for i in range(3):
            blob = _make_encrypted_container(f"plain-{i}".encode("utf-8"), src_pw, name=f"doc{i}.txt")
            (src_dir / f"doc{i}.txt.modalcloud").write_bytes(blob)

    pbkdf2_calls = 0
    real_pbkdf2 = gdrive_bridge.hashlib.pbkdf2_hmac

    def counting_pbkdf2(*args, **kwargs):
        nonlocal pbkdf2_calls
        pbkdf2_calls += 1
        return real_pbkdf2(*args, **kwargs)

    monkeypatch.setattr(gdrive_bridge.hashlib, "pbkdf2_hmac", counting_pbkdf2)

    key_cache: dict[tuple[bytes, int], bytes] = {}
    for i in range(3):
        sp = src_dir / f"doc{i}.txt.modalcloud"
        dp = dst_dir / f"doc{i}.txt.modalcloud"
        reenc = gdrive_bridge.reencrypt_container_file(
            sp,
            src_pw,
            dp,
            dst_key,
            dst_salt_b64,
            100_000,
            key_cache=key_cache,
            preserve_src=True,
        )
        assert reenc is True
        assert sp.is_file()  # исходник сохранён при preserve_src=True

    assert pbkdf2_calls == 1

    for i in range(3):
        dp = dst_dir / f"doc{i}.txt.modalcloud"
        dec = decrypt_container(dp.read_bytes(), dst_pw)
        assert dec.data == f"plain-{i}".encode("utf-8")
        assert dec.original_name == f"doc{i}.txt"

    # Проверка scope != 'master' при preserve_src=True: файл копируется, исходник остаётся
    custom_src = src_dir / "custom.txt.modalcloud"
    custom_dst = dst_dir / "custom.txt.modalcloud"
    custom_blob = _make_encrypted_container(b"CUSTOM_DATA", "other-pw", name="custom.txt", scope="file")
    custom_src.write_bytes(custom_blob)

    reenc_custom = gdrive_bridge.reencrypt_container_file(
        custom_src,
        src_pw,
        custom_dst,
        dst_key,
        dst_salt_b64,
        100_000,
        key_cache=key_cache,
        preserve_src=True,
    )
    assert reenc_custom is False
    assert custom_src.is_file()
    assert custom_dst.read_bytes() == custom_blob


def test_modal_transfer_source_folders_single_recursive_remove(vault_env, monkeypatch):
    client, _, key, _, events = vault_env
    src_files = {
        f"/vault/pack/sub/f{i}.modalcloud": f"PACK_{i}".encode("utf-8")
        for i in range(6)
    }
    src_vol = FakeRemoteVolume(src_files, events=events)
    dst_vol = FakeRemoteVolume(events=events)
    _patch_remote_modal(
        monkeypatch,
        {
            "src-remote-vol": src_vol,
            "dst-remote-vol": dst_vol,
        },
    )

    key_b64 = base64.b64encode(key).decode("ascii")
    resp = client.post(
        "/api/modal/import",
        json={
            "source_url": "https://other.modal.run",
            "source_auth_key_b64": key_b64,
            "source_remote_headers": {
                "X-Modal-Target-Token-Id": "ak-src",
                "X-Modal-Target-Token-Secret": "as-src",
                "X-Modal-Target-Volume": "src-remote-vol",
            },
            "source_folders": ["pack"],
            "items": [
                {
                    "source_path": f"pack/sub/f{i}.modalcloud",
                    "rel_path": f"sub/f{i}.modalcloud",
                    "size": 6,
                }
                for i in range(6)
            ],
            "target_folder": "dst",
            "delete_source": True,
            "target_modal_token_id": "ak-dst",
            "target_modal_token_secret": "as-dst",
            "target_modal_volume_name": "dst-remote-vol",
        },
    )
    assert resp.status_code == 200, resp.text
    job = _wait_job(client, resp.json()["job_id"])
    assert job["status"] == "done", job
    assert not src_vol.files
    for i in range(6):
        assert dst_vol.files[f"/vault/dst/sub/f{i}.modalcloud"] == f"PACK_{i}".encode("utf-8")

    single_removes = [ev for ev in events if ev[0] == "remote_remove"]
    recursive_removes = [ev for ev in events if ev[0] == "remote_remove_recursive"]
    assert single_removes == []
    assert recursive_removes == [("remote_remove_recursive", "/vault/pack")]


def test_modal_transfer_retries_too_many_layers(vault_env, monkeypatch):
    client, _, key, _, _ = vault_env
    src_vol = FakeRemoteVolume({"/vault/dir/a.modalcloud": b"LAYER_DATA"})

    class _FlakyTargetVolume(FakeRemoteVolume):
        def __init__(self):
            super().__init__()
            self.upload_attempts = 0

        @asynccontextmanager
        async def _batch_upload_aio(self, force: bool = False):
            self.upload_attempts += 1
            if self.upload_attempts < 3:
                class _DummyBatch:
                    def put_file(self, *args, **kwargs):
                        pass

                yield _DummyBatch()
                raise RuntimeError("too many layers in volume. Please wait and retry.")
            async with super()._batch_upload_aio(force=force) as b:
                yield b

    class _FlakySourceVolume(FakeRemoteVolume):
        def __init__(self, files):
            super().__init__(files)
            self.remove_attempts = 0

        async def _remove_file_aio(self, path: str, recursive: bool = False):
            self.remove_attempts += 1
            if self.remove_attempts < 2:
                raise RuntimeError("too many layers in volume. Please wait and retry.")
            return await super()._remove_file_aio(path, recursive=recursive)

    flaky_src = _FlakySourceVolume({"/vault/dir/a.modalcloud": b"LAYER_DATA"})
    flaky_dst = _FlakyTargetVolume()
    _patch_remote_modal(
        monkeypatch,
        {
            "src-remote-vol": flaky_src,
            "dst-remote-vol": flaky_dst,
        },
    )

    real_sleep = asyncio.sleep

    async def _fast_sleep(delay, result=None):
        return await real_sleep(0, result=result)

    monkeypatch.setattr(modal_app.asyncio, "sleep", _fast_sleep)

    key_b64 = base64.b64encode(key).decode("ascii")
    resp = client.post(
        "/api/modal/import",
        json={
            "source_url": "https://other.modal.run",
            "source_auth_key_b64": key_b64,
            "source_remote_headers": {
                "X-Modal-Target-Token-Id": "ak-src",
                "X-Modal-Target-Token-Secret": "as-src",
                "X-Modal-Target-Volume": "src-remote-vol",
            },
            "source_folders": ["dir"],
            "items": [
                {"source_path": "dir/a.modalcloud", "rel_path": "a.modalcloud", "size": 10},
            ],
            "target_folder": "dst",
            "delete_source": True,
            "target_modal_token_id": "ak-dst",
            "target_modal_token_secret": "as-dst",
            "target_modal_volume_name": "dst-remote-vol",
        },
    )
    assert resp.status_code == 200, resp.text
    job = _wait_job(client, resp.json()["job_id"])
    assert job["status"] == "done", job
    assert flaky_dst.upload_attempts == 3
    assert flaky_src.remove_attempts == 2
    assert flaky_dst.files["/vault/dst/a.modalcloud"] == b"LAYER_DATA"
    assert not flaky_src.files
