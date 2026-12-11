"""Интеграционные и модульные тесты для десктопного клиента ModalCloud Drive."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import uuid
from collections import Counter
from email.parser import BytesParser
from email.policy import default as email_default
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from desktop_client.api_client import UPLOAD_CHUNK_SIZE, ModalCloudClient  # noqa: E402
from desktop_client.cfapi import get_on_disk_size, is_dehydrated_placeholder  # noqa: E402
from desktop_client.windows_integration import is_local_path_locked, unlock_local_path  # noqa: E402
from desktop_client.crypto_container import (  # noqa: E402
    decrypt_container,
    encrypt_bytes,
    predict_cloud_path,
)
from desktop_client.state_db import ProfileStore, VaultProfile, make_profile_id  # noqa: E402
from desktop_client.sync_engine import SyncEngine  # noqa: E402
from desktop_client.windows_integration import resolve_profile_rel_path  # noqa: E402


def _sanitize_server_name(name: str) -> str:
    base = os.path.basename(name or "")
    clean = "".join(c for c in base if c.isalnum() or c in "._- ").strip(". ")
    return (clean or "vault_file")[:200]


class MockModalVaultServer:
    """Локальный HTTP-сервер, воспроизводящий протокол и проверки modal_app.py."""

    def __init__(self, vault_dir: Path, password: str):
        self.vault_dir = vault_dir
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self.trash_dir = self.vault_dir / ".trash"
        self.trash_dir.mkdir(parents=True, exist_ok=True)

        self.salt = os.urandom(16)
        self.salt_b64 = base64.b64encode(self.salt).decode("ascii")
        self.key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), self.salt, 600_000, 32)
        self.key_id = "epoch_test_1"
        self.used_nonces: set[str] = set()
        self.chunks: dict[str, bytes] = {}
        self.counts: Counter[str] = Counter()
        self.downloaded_paths: list[str] = []
        self.uploaded_paths: list[str] = []
        self._lock = threading.Lock()

        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args):
                return

            def _send_json(self, code: int, payload: dict) -> None:
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _read_body(self) -> bytes:
                length = int(self.headers.get("Content-Length") or 0)
                return self.rfile.read(length) if length > 0 else b""

            def _check_auth(self, method: str) -> bool:
                raw_path = urlsplit(self.path).path
                if raw_path in {"/api/health", "/api/auth/status"}:
                    return True
                auth_hdr = self.headers.get("Authorization", "")
                scheme, _, val = auth_hdr.partition(" ")
                if scheme.lower() != "modalcloud":
                    self._send_json(401, {"detail": "unauthorized"})
                    return False
                parts = val.strip().split(":")
                if len(parts) != 4 or parts[0] != "v2":
                    self._send_json(401, {"detail": "bad auth format"})
                    return False
                _, ts_s, nonce, sig = parts
                ts = int(ts_s)
                if abs(int(time.time()) - ts) > 60:
                    self._send_json(401, {"detail": "expired"})
                    return False
                with outer._lock:
                    if nonce in outer.used_nonces:
                        self._send_json(401, {"detail": "replay"})
                        return False
                    outer.used_nonces.add(nonce)

                for cand in {raw_path, unquote(raw_path)}:
                    msg = f"modalcloud-auth-v2:{ts}:{nonce}:{method}:{cand}".encode("utf-8")
                    expected = hmac.new(outer.key, msg, hashlib.sha256).hexdigest()
                    if hmac.compare_digest(expected, sig):
                        return True
                self._send_json(401, {"detail": "bad signature"})
                return False

            def _safe_path(self, rel: str, allow_root: bool = False) -> Path:
                parts = [p for p in rel.strip("/").replace("\\", "/").split("/") if p]
                if not parts and not allow_root:
                    raise ValueError("root disallowed")
                target = (outer.vault_dir / Path(*parts)).resolve() if parts else outer.vault_dir.resolve()
                target.relative_to(outer.vault_dir.resolve())
                return target

            def do_GET(self):
                if not self._check_auth("GET"):
                    return
                parsed = urlsplit(self.path)
                path = parsed.path
                qs = parse_qs(parsed.query)

                if path == "/api/auth/status":
                    outer.counts["auth_status"] += 1
                    return self._send_json(
                        200,
                        {
                            "initialized": True,
                            "salt": outer.salt_b64,
                            "iterations": 600_000,
                            "label": "modalcloud-auth-v2",
                            "key_id": outer.key_id,
                            "server_time": int(time.time()),
                        },
                    )
                if path == "/api/auth/state":
                    outer.counts["auth_state"] += 1
                    return self._send_json(
                        200,
                        {
                            "salt": outer.salt_b64,
                            "key_id": outer.key_id,
                            "iterations": 600_000,
                            "label": "modalcloud-auth-v2",
                            "prev": None,
                            "server_time": int(time.time()),
                        },
                    )
                if path == "/api/stats":
                    outer.counts["stats"] += 1
                    return self._send_json(
                        200,
                        {"used_bytes": 100, "quota_bytes": 1024**3, "file_count": 1, "percent": 0.01},
                    )
                if path == "/api/folders/tree":
                    outer.counts["folders_tree"] += 1

                    def walk_tree(d: Path, prefix: str) -> list[dict]:
                        out = []
                        for e in sorted(d.iterdir(), key=lambda x: x.name.lower()):
                            if e.name.startswith(".") or not e.is_dir():
                                continue
                            rel = f"{prefix}/{e.name}" if prefix else e.name
                            out.append({"name": e.name, "path": rel, "children": walk_tree(e, rel)})
                        return out

                    return self._send_json(200, {"tree": walk_tree(outer.vault_dir, "")})
                if path == "/api/files":
                    outer.counts["list_files"] += 1
                    rel = (qs.get("path") or [""])[0]
                    target = self._safe_path(rel, allow_root=True)
                    if not target.is_dir():
                        return self._send_json(404, {"detail": "not found"})
                    folders = []
                    files = []
                    for entry in target.iterdir():
                        if entry.name.startswith("."):
                            continue
                        st = entry.stat()
                        item_rel = str(entry.relative_to(outer.vault_dir)).replace("\\", "/")
                        if entry.is_dir():
                            folders.append({"name": entry.name, "path": item_rel, "modified": int(st.st_mtime), "count": 0, "size": 0})
                        else:
                            scope = "master"
                            try:
                                head = entry.read_bytes()[:65536]
                                nl = head.find(b"\n")
                                header_raw = head[:nl] if (nl > 1 and head[nl - 1 : nl] == b"}") else head
                                meta = json.loads(header_raw.decode("utf-8", errors="ignore"))
                                if isinstance(meta, dict) and meta.get("scope"):
                                    scope = str(meta["scope"])
                            except Exception:
                                pass
                            files.append({
                                "name": entry.name,
                                "path": item_rel,
                                "size": st.st_size,
                                "modified": int(st.st_mtime),
                                "scope": scope,
                                "locked": scope == "file",
                            })
                    return self._send_json(200, {"folders": folders, "files": files})
                if path.startswith("/api/download/"):
                    outer.counts["download"] += 1
                    rel = unquote(path[len("/api/download/") :])
                    target = self._safe_path(rel, allow_root=False)
                    if not target.is_file():
                        return self._send_json(404, {"detail": "not found"})
                    outer.downloaded_paths.append(rel)
                    data = target.read_bytes()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return
                return self._send_json(404, {"detail": "unknown"})

            def _parse_multipart(self) -> tuple[dict[str, str], str, bytes]:
                ctype = self.headers.get("Content-Type", "")
                raw = self._read_body()
                msg_bytes = f"Content-Type: {ctype}\r\nMIME-Version: 1.0\r\n\r\n".encode("utf-8") + raw
                msg = BytesParser(policy=email_default).parsebytes(msg_bytes)
                fields: dict[str, str] = {}
                filename = "file"
                file_bytes = b""
                for part in msg.iter_parts():
                    name = part.get_param("name", header="Content-Disposition")
                    fname = part.get_filename()
                    payload = part.get_payload(decode=True) or b""
                    if fname is not None:
                        filename = fname
                        file_bytes = payload
                    elif name:
                        fields[name] = payload.decode("utf-8")
                return fields, filename, file_bytes

            def _is_container(self, head: bytes) -> bool:
                return bool(
                    head.lstrip()[:1] == b"{"
                    and re.search(rb'"format"\s*:\s*"MODALCLOUD"', head)
                    and all(re.search(rb'"%s"\s*:' % k, head) for k in (b"cipher", b"kdf", b"salt", b"iv"))
                )

            def do_POST(self):
                if not self._check_auth("POST"):
                    return
                path = urlsplit(self.path).path

                if path == "/api/folders":
                    outer.counts["create_folder"] += 1
                    req = json.loads(self._read_body().decode("utf-8"))
                    parent = self._safe_path(req.get("path") or "", allow_root=True)
                    parts = [_sanitize_server_name(p) for p in req["name"].replace("\\", "/").split("/") if p]
                    target = parent / Path(*parts)
                    target.mkdir(parents=True, exist_ok=True)
                    return self._send_json(200, {"ok": True, "path": str(target.relative_to(outer.vault_dir)).replace("\\", "/")})

                if path == "/api/upload":
                    outer.counts["upload"] += 1
                    fields, fname, payload = self._parse_multipart()
                    if not self._is_container(payload[:65536]):
                        return self._send_json(400, {"detail": "invalid container"})
                    parent = self._safe_path(fields.get("folder", ""), allow_root=True)
                    for seg in (fields.get("rel_path") or "").replace("\\", "/").split("/"):
                        if seg.strip():
                            parent = parent / _sanitize_server_name(seg)
                    parent.mkdir(parents=True, exist_ok=True)
                    clean = _sanitize_server_name(fname)
                    dest = parent / clean
                    dest.write_bytes(payload)
                    rel = str(dest.relative_to(outer.vault_dir)).replace("\\", "/")
                    outer.uploaded_paths.append(rel)
                    return self._send_json(200, {"ok": True, "name": clean, "path": rel, "size": len(payload)})

                if path == "/api/upload/chunk":
                    outer.counts["upload_chunk"] += 1
                    fields, fname, payload = self._parse_multipart()
                    fid = fields["file_id"]
                    idx = int(fields["chunk_index"])
                    total = int(fields["total_chunks"])
                    if idx == 0:
                        if not self._is_container(payload[:65536]):
                            return self._send_json(400, {"detail": "invalid container head"})
                        outer.chunks[fid] = payload
                    else:
                        outer.chunks[fid] += payload
                    if idx < total - 1:
                        return self._send_json(200, {"ok": True, "status": "chunk_received"})
                    full = outer.chunks.pop(fid)
                    parent = self._safe_path(fields.get("folder", ""), allow_root=True)
                    for seg in (fields.get("rel_path") or "").replace("\\", "/").split("/"):
                        if seg.strip():
                            parent = parent / _sanitize_server_name(seg)
                    parent.mkdir(parents=True, exist_ok=True)
                    clean = _sanitize_server_name(fname)
                    dest = parent / clean
                    dest.write_bytes(full)
                    rel = str(dest.relative_to(outer.vault_dir)).replace("\\", "/")
                    outer.uploaded_paths.append(rel)
                    return self._send_json(200, {"ok": True, "name": clean, "path": rel, "size": len(full)})

                if path == "/api/trash":
                    outer.counts["trash"] += 1
                    req = json.loads(self._read_body().decode("utf-8"))
                    moved = []
                    for raw_p in req.get("paths") or []:
                        src = self._safe_path(raw_p, allow_root=False)
                        if src.exists():
                            tid = uuid.uuid4().hex[:8]
                            dst = outer.trash_dir / tid / src.name
                            dst.parent.mkdir(parents=True, exist_ok=True)
                            shutil.move(str(src), str(dst))
                            moved.append({"id": tid, "original_path": raw_p})
                    return self._send_json(200, {"ok": True, "moved": moved, "failed": []})

                if path == "/api/rename":
                    outer.counts["rename"] += 1
                    req = json.loads(self._read_body().decode("utf-8"))
                    src = self._safe_path(req.get("path") or "", allow_root=False)
                    if not src.exists():
                        return self._send_json(404, {"detail": "not found"})
                    raw_name = (req.get("new_name") or "").strip()
                    if not raw_name or "/" in raw_name or "\\" in raw_name or raw_name.startswith("."):
                        return self._send_json(400, {"detail": "bad name"})
                    dst = src.parent / raw_name
                    if dst.exists() and dst.resolve() != src.resolve():
                        return self._send_json(409, {"detail": "exists"})
                    shutil.move(str(src), str(dst))
                    rel = str(dst.relative_to(outer.vault_dir)).replace("\\", "/")
                    return self._send_json(200, {"ok": True, "path": rel})

                if path == "/api/move":
                    outer.counts["move"] += 1
                    req = json.loads(self._read_body().decode("utf-8"))
                    src = self._safe_path(req.get("source") or "", allow_root=False)
                    if not src.exists():
                        return self._send_json(404, {"detail": "source not found"})
                    dest_dir = self._safe_path(req.get("destination") or "", allow_root=True)
                    if not dest_dir.exists() or not dest_dir.is_dir():
                        return self._send_json(404, {"detail": "destination not found"})
                    target_name = _sanitize_server_name(req["new_name"]) if req.get("new_name") else src.name
                    dst = dest_dir / target_name
                    if dst.exists() and dst.resolve() != src.resolve():
                        return self._send_json(409, {"detail": "exists"})
                    shutil.move(str(src), str(dst))
                    rel_dst = str(dst.relative_to(outer.vault_dir)).replace("\\", "/")
                    return self._send_json(200, {"ok": True, "source": req.get("source"), "destination": rel_dst})

                return self._send_json(404, {"detail": "unknown"})

            def do_DELETE(self):
                if not self._check_auth("DELETE"):
                    return
                path = urlsplit(self.path).path
                if path.startswith("/api/files/"):
                    outer.counts["delete_file"] += 1
                    rel = unquote(path[len("/api/files/") :])
                    target = self._safe_path(rel, allow_root=False)
                    if not target.is_file():
                        return self._send_json(404, {"detail": "not found"})
                    target.unlink()
                    return self._send_json(200, {"ok": True})
                if path.startswith("/api/folders/"):
                    outer.counts["delete_folder"] += 1
                    rel = unquote(path[len("/api/folders/") :])
                    target = self._safe_path(rel, allow_root=False)
                    if not target.is_dir():
                        return self._send_json(404, {"detail": "not found"})
                    shutil.rmtree(target)
                    return self._send_json(200, {"ok": True})
                return self._send_json(404, {"detail": "unknown"})

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_port
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()


@pytest.fixture()
def env(tmp_path):
    password = "my-secret-master-pw"
    server = MockModalVaultServer(tmp_path / "vault", password)
    app_dir = tmp_path / "app_data"
    local_dir = tmp_path / "ModalCloudLocal"
    local_dir.mkdir(parents=True, exist_ok=True)
    store = ProfileStore(app_dir)
    pid = make_profile_id(server.base_url, str(local_dir), "")
    profile = VaultProfile(
        profile_id=pid,
        name="TestDrive",
        server_url=server.base_url,
        local_dir=str(local_dir),
        drive_letter="",
        trash_on_local_delete=False,
        trash_on_cloud_delete=True,
    )
    store.upsert_profile(profile)
    yield server, store, profile, local_dir, password
    server.stop()


def test_python_and_js_crypto_cross_compatibility(tmp_path):
    """Контейнер Python должен расшифровываться в JS src/crypto.js и наоборот."""
    pw = "cross-compat-pass"
    raw = "Привет, ModalCloud! Проверка AES-256-GCM.".encode("utf-8")
    container = encrypt_bytes(raw, pw, original_name="hello.txt", epoch="ep1")
    py_dec = decrypt_container(container, pw)
    assert py_dec.data == raw
    assert py_dec.original_name == "hello.txt"

    # Проверка через Node.js против src/crypto.js
    c_file = tmp_path / "py.modalcloud"
    c_file.write_bytes(container)
    js_out = tmp_path / "js.modalcloud"
    node_script = f"""
import fs from 'node:fs';
import {{ decryptFile, encryptFile }} from '{(PROJECT_ROOT / "src" / "crypto.js").as_uri()}';

const raw = fs.readFileSync({json.dumps(str(c_file))});
const dec = await decryptFile(new Blob([raw]), {json.dumps(pw)});
const text = await dec.blob.text();
if (text !== 'Привет, ModalCloud! Проверка AES-256-GCM.') throw new Error('mismatch: ' + text);
const enc = await encryptFile(new Blob([Buffer.from('from-js-blob')]), {json.dumps(pw)}, {{ originalName: 'from_js.txt', epoch: 'ep2' }});
fs.writeFileSync({json.dumps(str(js_out))}, Buffer.from(await enc.arrayBuffer()));
"""
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", node_script],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    assert proc.returncode == 0
    dec_from_js = decrypt_container(js_out.read_bytes(), pw)
    assert dec_from_js.data == b"from-js-blob"
    assert dec_from_js.original_name == "from_js.txt"
    assert dec_from_js.epoch == "ep2"


def test_bidirectional_sync_and_detach_without_redownload(env):
    """После временного отсоединения и повторного подключения файлы НЕ скачиваются заново."""
    server, store, profile, local_dir, pw = env

    # Создаём локальные файлы и одну папку.
    (local_dir / "doc1.txt").write_text("hello 1", encoding="utf-8")
    (local_dir / "Work").mkdir()
    (local_dir / "Work" / "report (v1).txt").write_text("report body", encoding="utf-8")

    # И один файл заранее кладём в облако (будто загружен с веба).
    web_container = encrypt_bytes(b"from cloud", pw, original_name="cloud_note.txt", epoch=server.key_id)
    (server.vault_dir / "cloud_note.txt.modalcloud").write_bytes(web_container)

    engine = SyncEngine(profile, store)
    rep1 = engine.connect(pw, start_background=False, run_initial_sync=True)
    assert rep1.uploaded == 2
    assert rep1.downloaded == 1
    assert (local_dir / "cloud_note.txt").read_bytes() == b"from cloud"
    assert (server.vault_dir / "doc1.txt.modalcloud").is_file()
    assert (server.vault_dir / "Work" / "report v1.txt.modalcloud").is_file()

    # Сбрасываем счётчики и временно отсоединяем диск.
    server.counts.clear()
    server.downloaded_paths.clear()
    server.uploaded_paths.clear()
    engine.detach()
    assert not engine.is_connected
    engine.close()

    # Файлы остались и на ПК, и на Modal.
    assert (local_dir / "doc1.txt").is_file()
    assert (server.vault_dir / "doc1.txt.modalcloud").is_file()

    # Создаём совершенно новый экземпляр SyncEngine (имитация перезапуска приложения) и подключаемся заново!
    loaded_profile = store.get_active_profile()
    assert loaded_profile is not None
    assert loaded_profile.status == "detached"

    engine2 = SyncEngine(loaded_profile, store)
    rep2 = engine2.connect(pw, start_background=False, run_initial_sync=True)
    assert rep2.downloaded == 0
    assert rep2.uploaded == 0
    assert rep2.unchanged == 3
    assert server.counts["download"] == 0
    assert server.counts["upload"] == 0

    # Проверка: даже если у локального файла сбился mtime при неизменном содержимом -> SHA-256 спасёт от перезагрузки!
    p = local_dir / "doc1.txt"
    old_st = p.stat()
    os.utime(p, ns=(old_st.st_atime_ns, old_st.st_mtime_ns + 5_000_000_000))
    rep3 = engine2.sync_once()
    assert rep3.uploaded == 0
    assert rep3.downloaded == 0
    assert rep3.unchanged == 3

    # А если во время отсоединения в облаке обновили ТОЛЬКО один файл -> скачается только он (1 из 3)!
    engine2.detach()
    engine2.close()
    server.counts.clear()

    updated_web = encrypt_bytes(b"from cloud v2", pw, original_name="cloud_note.txt", epoch=server.key_id)
    (server.vault_dir / "cloud_note.txt.modalcloud").write_bytes(updated_web)

    engine3 = SyncEngine(store.get_active_profile(), store)
    rep4 = engine3.connect(pw, start_background=False, run_initial_sync=True)
    assert rep4.downloaded == 1
    assert rep4.unchanged == 2
    assert server.counts["download"] == 1
    assert (local_dir / "cloud_note.txt").read_bytes() == b"from cloud v2"
    engine3.close()


def test_selective_sync_cloud_only_and_local_only_with_nested_override(env):
    """Проверка режимов: Оба / Только в облаке / Только на ПК + вложенные правила + сохранение при отсоединении."""
    server, store, profile, local_dir, pw = env
    engine = SyncEngine(profile, store)

    (local_dir / "Archive").mkdir()
    archive_payload = b"archive-data-" * 200
    (local_dir / "Archive" / "old.bin").write_bytes(archive_payload)
    (local_dir / "Archive" / "keep_me.txt").write_text("stay-synced", encoding="utf-8")
    (local_dir / "Private").mkdir()
    (local_dir / "Private" / "secret.txt").write_text("local-only-secret", encoding="utf-8")

    rep1 = engine.connect(pw, start_background=False, run_initial_sync=True)
    assert rep1.uploaded == 3

    # 1. Папку Archive переводим в 'cloud_only', но внутри Archive/keep_me.txt оставляем 'both'.
    engine.set_policy("Archive", "cloud_only", is_dir=True, apply_recursive=True, sync_immediately=False)
    engine.set_policy("Archive/keep_me.txt", "both", is_dir=False, sync_immediately=True)

    # old.bin должен остаться видимым как placeholder с 0 Б на диске, а keep_me.txt — полноценным в обоих местах!
    old_bin = local_dir / "Archive" / "old.bin"
    assert old_bin.exists()
    assert is_dehydrated_placeholder(old_bin)
    assert get_on_disk_size(old_bin) == 0
    assert (server.vault_dir / "Archive" / "old.bin.modalcloud").is_file()
    assert (local_dir / "Archive" / "keep_me.txt").is_file()
    assert get_on_disk_size(local_dir / "Archive" / "keep_me.txt") > 0
    assert (server.vault_dir / "Archive" / "keep_me.txt.modalcloud").is_file()

    # 2. Папку Private переводим в 'local_only' -> файл остаётся на ПК, а с основного облака переносится в корзину!
    engine.set_policy("Private", "local_only", is_dir=True, apply_recursive=True, sync_immediately=True)
    assert (local_dir / "Private" / "secret.txt").is_file()
    assert not (server.vault_dir / "Private" / "secret.txt.modalcloud").exists()

    # Добавляем новый файл в Private (local_only) -> НЕ должен залиться в облако!
    (local_dir / "Private" / "new_local.txt").write_text("never upload", encoding="utf-8")
    rep_after = engine.sync_once()
    assert rep_after.uploaded == 0
    assert not (server.vault_dir / "Private" / "new_local.txt.modalcloud").exists()

    # 3. Отсоединяем и переподключаем диск: политики обязаны сохраниться, old.bin остаётся 0 Б на диске и НЕ скачивается!
    server.counts.clear()
    engine.detach()
    engine.close()

    engine2 = SyncEngine(store.get_active_profile(), store)
    rep_re = engine2.connect(pw, start_background=False, run_initial_sync=True)
    assert rep_re.downloaded == 0
    assert rep_re.uploaded == 0
    assert old_bin.exists()
    assert is_dehydrated_placeholder(old_bin)
    assert get_on_disk_size(old_bin) == 0
    assert (server.vault_dir / "Archive" / "old.bin.modalcloud").is_file()
    assert (local_dir / "Private" / "secret.txt").is_file()
    assert (local_dir / "Private" / "new_local.txt").is_file()

    # 4. Чтение old.bin в режиме cloud_only подгружает файл по требованию (on-demand hydration)!
    assert old_bin.read_bytes() == archive_payload
    assert server.counts["download"] == 1

    # 5. Возвращаем Archive/old.bin в 'both' -> файл остаётся синхронизированным на ПК и в облаке.
    engine2.set_policy("Archive/old.bin", "both", is_dir=False, sync_immediately=True)
    assert old_bin.read_bytes() == archive_payload
    assert not is_dehydrated_placeholder(old_bin)
    engine2.close()


def test_cloud_only_remote_file_creates_placeholder_and_hydrates_on_read(env):
    """Новый облачный файл под политикой cloud_only появляется на диске с 0 Б и подгружается при открытии."""
    server, store, profile, local_dir, pw = env

    raw_bytes = b"STREAM_JPEG_DATA_" * 200
    (server.vault_dir / "CloudPics").mkdir()
    (server.vault_dir / "CloudPics" / "photo.jpg.modalcloud").write_bytes(
        encrypt_bytes(raw_bytes, pw, original_name="photo.jpg", epoch=server.key_id)
    )

    engine = SyncEngine(profile, store)
    engine.set_policy("CloudPics", "cloud_only", is_dir=True, sync_immediately=False)
    rep = engine.connect(pw, start_background=False, run_initial_sync=True)
    assert rep.downloaded == 0

    ph = local_dir / "CloudPics" / "photo.jpg"
    assert ph.exists()
    assert is_dehydrated_placeholder(ph)
    assert get_on_disk_size(ph) == 0

    # Открываем файл по требованию -> должен скачаться, расшифроваться и отдать точное содержимое.
    assert ph.read_bytes()[:len(raw_bytes)] == raw_bytes

    # Повторный вызов set_policy('cloud_only') снова освобождает место на диске (0 Б), оставляя файл видимым.
    engine.set_policy("CloudPics/photo.jpg", "cloud_only", is_dir=False, sync_immediately=True)
    assert ph.exists()
    assert is_dehydrated_placeholder(ph)
    assert get_on_disk_size(ph) == 0
    engine.close()


def test_resolve_profile_rel_path_supports_drive_letter(tmp_path):
    local_dir = tmp_path / "VaultFolder"
    local_dir.mkdir()
    assert resolve_profile_rel_path(local_dir, local_dir / "Docs" / "a.txt", "M:") == "Docs/a.txt"
    assert resolve_profile_rel_path(local_dir, "M:\\Docs\\a.txt", "M:") == "Docs/a.txt"
    assert resolve_profile_rel_path(local_dir, "m:\\", "M:") == ""
    assert resolve_profile_rel_path(local_dir, "C:\\Other\\a.txt", "M:") is None


def test_chunked_upload_and_conflict_preservation(env, monkeypatch):
    """Проверяет чанковую загрузку больших контейнеров и сохранение обеих версий при конфликте."""
    import desktop_client.api_client as api_mod

    server, store, profile, local_dir, pw = env
    monkeypatch.setattr(api_mod, "SINGLE_UPLOAD_LIMIT", 1024)
    monkeypatch.setattr(api_mod, "UPLOAD_CHUNK_SIZE", 1024)

    engine = SyncEngine(profile, store)
    (local_dir / "big.txt").write_text("A" * 2500, encoding="utf-8")
    rep = engine.connect(pw, start_background=False, run_initial_sync=True)
    assert rep.uploaded == 1
    assert server.counts["upload_chunk"] >= 2

    # Имитируем конфликт: изменили и на ПК, и на сервере!
    (local_dir / "big.txt").write_text("LOCAL_NEW_CONTENT", encoding="utf-8")
    server_new = encrypt_bytes(b"REMOTE_NEW_CONTENT", pw, original_name="big.txt", epoch=server.key_id)
    (server.vault_dir / "big.txt.modalcloud").write_bytes(server_new)

    rep_conf = engine.sync_once()
    assert rep_conf.conflicts == 1
    assert (local_dir / "big.txt").read_bytes() == b"REMOTE_NEW_CONTENT"
    conflict_files = list(local_dir.glob("big (конфликт ПК *).txt"))
    assert len(conflict_files) == 1
    assert conflict_files[0].read_text(encoding="utf-8") == "LOCAL_NEW_CONTENT"
    engine.close()


def test_rename_folder_renames_on_server_without_reupload_or_redownload(env):
    """Переименование папки на ПК (с watchdog-событием) переименовывает её на сервере без перезагрузки."""
    server, store, profile, local_dir, pw = env
    engine = SyncEngine(profile, store, enable_cloud_placeholders=False)

    (local_dir / "Projects" / "Sub").mkdir(parents=True)
    (local_dir / "Projects" / "readme.txt").write_text("hello project", encoding="utf-8")
    (local_dir / "Projects" / "Sub" / "data.bin").write_bytes(b"\x01\x02\x03" * 500)

    rep1 = engine.connect(pw, start_background=False, run_initial_sync=True)
    assert rep1.uploaded == 2
    assert (server.vault_dir / "Projects" / "readme.txt.modalcloud").is_file()
    assert (server.vault_dir / "Projects" / "Sub" / "data.bin.modalcloud").is_file()

    # Сбрасываем счётчики сервера перед переименованием.
    uploads_before = server.counts["upload"] + server.counts["upload_chunk"]
    downloads_before = server.counts["download"]
    trash_before = server.counts["trash"]

    # Переименовываем папку локально и имитируем событие watchdog on_moved.
    (local_dir / "Projects").rename(local_dir / "Archive2026")
    engine.record_local_move("Projects", "Archive2026", True)

    rep2 = engine.sync_once()
    assert rep2.renamed_remote == 1
    assert rep2.uploaded == 0
    assert rep2.downloaded == 0
    assert rep2.deleted_remote == 0
    assert rep2.errors == []

    # Сервер выполнил /api/rename без единого upload/download/trash.
    assert server.counts["rename"] == 1
    assert server.counts["upload"] + server.counts["upload_chunk"] == uploads_before
    assert server.counts["download"] == downloads_before
    assert server.counts["trash"] == trash_before

    assert not (server.vault_dir / "Projects").exists()
    assert (server.vault_dir / "Archive2026" / "readme.txt.modalcloud").is_file()
    assert (server.vault_dir / "Archive2026" / "Sub" / "data.bin.modalcloud").is_file()

    # Повторный проход синхронизации — ничего лишнего не делает.
    rep3 = engine.sync_once()
    assert rep3.uploaded == 0
    assert rep3.downloaded == 0
    assert rep3.deleted_remote == 0
    assert rep3.unchanged == 2
    engine.close()


def test_rename_folder_offline_detected_heuristically_without_reupload(env):
    """Переименование папки при отсоединённом диске (без watchdog) всё равно переименовывает на сервере."""
    server, store, profile, local_dir, pw = env
    engine = SyncEngine(profile, store, enable_cloud_placeholders=False)

    (local_dir / "Photos" / "Trip").mkdir(parents=True)
    (local_dir / "Photos" / "Trip" / "img1.jpg").write_bytes(b"JPEG_BYTES_1" * 200)
    (local_dir / "Photos" / "notes.txt").write_text("my trip", encoding="utf-8")

    rep1 = engine.connect(pw, start_background=False, run_initial_sync=True)
    assert rep1.uploaded == 2

    # Отсоединяем диск, переименовываем папку «офлайн» (watchdog выключен).
    engine.detach()
    (local_dir / "Photos").rename(local_dir / "Vacation")

    uploads_before = server.counts["upload"] + server.counts["upload_chunk"]
    downloads_before = server.counts["download"]
    trash_before = server.counts["trash"]

    rep2 = engine.connect(pw, start_background=False, run_initial_sync=True)
    assert rep2.renamed_remote == 1
    assert rep2.uploaded == 0
    assert rep2.downloaded == 0
    assert rep2.deleted_remote == 0
    assert rep2.errors == []

    assert server.counts["rename"] == 1
    assert server.counts["upload"] + server.counts["upload_chunk"] == uploads_before
    assert server.counts["download"] == downloads_before
    assert server.counts["trash"] == trash_before
    assert not (server.vault_dir / "Photos").exists()
    assert (server.vault_dir / "Vacation" / "Trip" / "img1.jpg.modalcloud").is_file()
    assert (server.vault_dir / "Vacation" / "notes.txt.modalcloud").is_file()
    engine.close()


def test_move_folder_between_parents_and_preserve_policy(env):
    """Перемещение папки в другой каталог использует /api/move и переносит политику без перезагрузки."""
    server, store, profile, local_dir, pw = env
    engine = SyncEngine(profile, store, enable_cloud_placeholders=False)

    (local_dir / "SrcParent" / "Work").mkdir(parents=True)
    (local_dir / "SrcParent" / "Work" / "doc.txt").write_text("important", encoding="utf-8")
    (local_dir / "DstParent").mkdir(parents=True)

    rep1 = engine.connect(pw, start_background=False, run_initial_sync=True)
    assert rep1.uploaded == 1

    # Также создаём отдельную папку с явной политикой local_only и проверим её перенос.
    (local_dir / "PrivateLocal").mkdir(parents=True)
    (local_dir / "PrivateLocal" / "secret.txt").write_text("only on pc", encoding="utf-8")
    engine.set_policy("PrivateLocal", "local_only", is_dir=True, sync_immediately=True)
    assert not (server.vault_dir / "PrivateLocal").exists()

    uploads_before = server.counts["upload"] + server.counts["upload_chunk"]
    downloads_before = server.counts["download"]

    shutil.move(str(local_dir / "SrcParent" / "Work"), str(local_dir / "DstParent" / "WorkMoved"))
    engine.record_local_move("SrcParent/Work", "DstParent/WorkMoved", True)

    (local_dir / "PrivateLocal").rename(local_dir / "PrivateRenamed")
    engine.record_local_move("PrivateLocal", "PrivateRenamed", True)

    rep2 = engine.sync_once()
    assert rep2.renamed_remote == 1
    assert rep2.uploaded == 0
    assert rep2.downloaded == 0
    assert rep2.deleted_remote == 0
    assert server.counts["move"] == 1
    assert server.counts["upload"] + server.counts["upload_chunk"] == uploads_before
    assert server.counts["download"] == downloads_before
    assert not (server.vault_dir / "SrcParent" / "Work").exists()
    assert (server.vault_dir / "DstParent" / "WorkMoved" / "doc.txt.modalcloud").is_file()
    # Политика local_only переехала на новое имя и файл не улетел в облако.
    policies = engine.db.get_policies()
    assert "PrivateLocal" not in policies
    assert policies.get("PrivateRenamed") == ("local_only", True)
    assert not (server.vault_dir / "PrivateRenamed").exists()
    engine.close()


def test_rename_single_file_renames_container_on_server(env):
    """Переименование одного файла переименовывает .modalcloud на сервере без перезагрузки."""
    server, store, profile, local_dir, pw = env
    engine = SyncEngine(profile, store, enable_cloud_placeholders=False)

    (local_dir / "old_name.txt").write_text("file body 123", encoding="utf-8")
    rep1 = engine.connect(pw, start_background=False, run_initial_sync=True)
    assert rep1.uploaded == 1
    assert (server.vault_dir / "old_name.txt.modalcloud").is_file()

    uploads_before = server.counts["upload"] + server.counts["upload_chunk"]
    downloads_before = server.counts["download"]

    (local_dir / "old_name.txt").rename(local_dir / "new_name.txt")
    # Без record_local_move — проверяем эвристику 1-к-1 (size+mtime+sha256).
    rep2 = engine.sync_once()
    assert rep2.renamed_remote == 1
    assert rep2.uploaded == 0
    assert rep2.downloaded == 0
    assert rep2.deleted_remote == 0
    assert server.counts["rename"] == 1
    assert server.counts["upload"] + server.counts["upload_chunk"] == uploads_before
    assert server.counts["download"] == downloads_before
    assert not (server.vault_dir / "old_name.txt.modalcloud").exists()
    assert (server.vault_dir / "new_name.txt.modalcloud").is_file()
    engine.close()


def test_cloud_locked_encrypts_with_separate_password_and_keeps_tree_visible(env, tmp_path):
    """Режим cloud_locked: дерево видно, локальных открытых копий нет, доступ только через отдельный пароль."""
    server, store, profile, local_dir, pw = env
    engine = SyncEngine(profile, store, enable_cloud_placeholders=False)

    (local_dir / "Secret" / "Sub").mkdir(parents=True)
    (local_dir / "Secret" / "notes.txt").write_text("top secret note", encoding="utf-8")
    (local_dir / "Secret" / "Sub" / "deep.bin").write_bytes(b"\x01\x02\x03deep-payload")
    (local_dir / "single.txt").write_text("single locked file", encoding="utf-8")

    rep1 = engine.connect(pw, start_background=False, run_initial_sync=True)
    assert rep1.uploaded == 3

    file_pw = "File-Secret-Pass-99!"
    engine.set_policy("Secret", "cloud_locked", is_dir=True, apply_recursive=True, sync_immediately=True, lock_password=file_pw)

    # Папка Secret видна на ПК, внутрь неё можно зайти и видеть файлы/подпапки,
    # а файлы внутри заблокированы и содержат 0 Б открытых данных.
    assert (local_dir / "Secret").is_dir()
    assert "Secret" in os.listdir(local_dir)
    assert not is_local_path_locked(local_dir / "Secret")
    assert "notes.txt" in os.listdir(local_dir / "Secret")
    assert "Sub" in os.listdir(local_dir / "Secret")
    assert "deep.bin" in os.listdir(local_dir / "Secret" / "Sub")
    assert (local_dir / "Secret" / "notes.txt").stat().st_size == 0
    assert (local_dir / "Secret" / "Sub" / "deep.bin").stat().st_size == 0
    assert is_local_path_locked(local_dir / "Secret" / "notes.txt")
    assert is_local_path_locked(local_dir / "Secret" / "Sub" / "deep.bin")
    with pytest.raises(PermissionError):
        (local_dir / "Secret" / "notes.txt").read_bytes()
    with pytest.raises(PermissionError):
        (local_dir / "Secret" / "notes.txt").unlink()
    with pytest.raises(PermissionError):
        (local_dir / "Secret" / "notes.txt").write_bytes(b"hack")
    with pytest.raises(PermissionError):
        shutil.rmtree(local_dir / "Secret")

    # На сервере контейнеры зашифрованы отдельным паролем (scope='file'), мастер-пароль не подходит.
    notes_remote = (server.vault_dir / "Secret" / "notes.txt.modalcloud").read_bytes()
    deep_remote = (server.vault_dir / "Secret" / "Sub" / "deep.bin.modalcloud").read_bytes()
    with pytest.raises(ValueError):
        decrypt_container(notes_remote, pw)
    dec_notes = decrypt_container(notes_remote, file_pw)
    assert dec_notes.data == b"top secret note"
    assert dec_notes.scope == "file"
    assert decrypt_container(deep_remote, file_pw).data == b"\x01\x02\x03deep-payload"

    # Новый файл, добавленный в защищённую папку в той же сессии, шифруется автоматически.
    (local_dir / "Secret" / "added_later.txt").write_text("added in same session", encoding="utf-8")
    rep_added = engine.sync_once()
    assert rep_added.errors == []
    assert rep_added.uploaded == 1
    assert (local_dir / "Secret" / "added_later.txt").stat().st_size == 0
    assert is_local_path_locked(local_dir / "Secret" / "added_later.txt")
    assert decrypt_container((server.vault_dir / "Secret" / "added_later.txt.modalcloud").read_bytes(), file_pw).data == b"added in same session"

    # В дереве видны папки и файлы со статусом cloud_locked.
    tree_online = {e.rel_path: e for e in engine.build_tree_view(include_remote=True)}
    assert tree_online["Secret"].presence == "cloud_locked"
    assert tree_online["Secret"].locked is True
    assert tree_online["Secret/notes.txt"].presence == "cloud_locked"
    assert tree_online["Secret/notes.txt"].locked is True
    assert tree_online["Secret/Sub/deep.bin"].presence == "cloud_locked"

    # При отсоединении и повторном подключении файлы НЕ скачиваются на ПК и остаются в дереве.
    engine.detach()
    tree_offline = {e.rel_path: e for e in engine.build_tree_view(include_remote=False)}
    assert tree_offline["Secret/notes.txt"].presence == "cloud_locked"
    assert tree_offline["Secret/notes.txt"].locked is True
    engine.close()

    engine2 = SyncEngine(store.get_active_profile(), store, enable_cloud_placeholders=False)
    server.counts.clear()
    rep_re = engine2.connect(pw, start_background=False, run_initial_sync=True)
    assert rep_re.downloaded == 0
    assert rep_re.errors == []
    assert (local_dir / "Secret").is_dir()
    assert not is_local_path_locked(local_dir / "Secret")
    assert is_local_path_locked(local_dir / "Secret" / "notes.txt")

    # Доступ к защищённому файлу: неверный пароль отклоняется, верный сохраняет файл.
    out_file = tmp_path / "exported_notes.txt"
    with pytest.raises(ValueError):
        engine2.decrypt_locked_file("Secret/notes.txt", "wrong-password", dest_path=out_file)
    assert not out_file.exists()

    data, orig_name = engine2.decrypt_locked_file("Secret/notes.txt", file_pw, dest_path=out_file)
    assert data == b"top secret note"
    assert orig_name == "notes.txt"
    assert out_file.read_text(encoding="utf-8") == "top secret note"

    # Попытка снять защиту неверным паролем ничего не меняет.
    with pytest.raises(ValueError):
        engine2.unlock_to_policy("Secret", "both", "wrong-password", is_dir=True)
    assert engine2.db.get_policies()["Secret"] == ("cloud_locked", True)

    # Снятие защиты верным паролем переводит папку в 'both' и перешифровывает мастер-паролем.
    engine2.unlock_to_policy("Secret", "both", file_pw, is_dir=True)
    assert (local_dir / "Secret" / "notes.txt").read_text(encoding="utf-8") == "top secret note"
    assert (local_dir / "Secret" / "Sub" / "deep.bin").read_bytes() == b"\x01\x02\x03deep-payload"
    master_dec = decrypt_container((server.vault_dir / "Secret" / "notes.txt.modalcloud").read_bytes(), pw)
    assert master_dec.scope == "master"
    assert master_dec.data == b"top secret note"

    # Одиночный файл в cloud_locked виден на ПК (0 Б, заблокирован ACL) -> затем unlock_to_policy('local_only') снимает защиту.
    engine2.set_policy("single.txt", "cloud_locked", is_dir=False, sync_immediately=True, lock_password="Single-PW!")
    single_path = local_dir / "single.txt"
    assert single_path.exists()
    assert "single.txt" in os.listdir(local_dir)
    assert single_path.stat().st_size == 0
    assert is_local_path_locked(single_path)
    with pytest.raises(PermissionError):
        single_path.read_bytes()
    with pytest.raises(PermissionError):
        single_path.write_bytes(b"overwrite")
    with pytest.raises(PermissionError):
        single_path.unlink()
    engine2.unlock_to_policy("single.txt", "local_only", "Single-PW!", is_dir=False)
    assert not is_local_path_locked(single_path)
    assert single_path.read_text(encoding="utf-8") == "single locked file"
    assert not (server.vault_dir / "single.txt.modalcloud").exists()
    engine2.close()


def test_remote_locked_file_from_web_is_never_decrypted_with_master(env):
    """Файл со scope='file', загруженный через Web UI, не падает при синке и виден на диске заблокированным."""
    server, store, profile, local_dir, pw = env

    web_pw = "Web-Only-Password-77!"
    (server.vault_dir / "WebVault").mkdir(parents=True)
    (server.vault_dir / "WebVault" / "passports.pdf.modalcloud").write_bytes(
        encrypt_bytes(b"PDF-SECRET-BYTES", web_pw, original_name="passports.pdf", scope="file", epoch=None)
    )

    engine = SyncEngine(profile, store, enable_cloud_placeholders=False)
    rep = engine.connect(pw, start_background=False, run_initial_sync=True)
    assert rep.errors == []
    assert rep.downloaded == 0
    assert rep.skipped_cloud_locked == 1
    web_file = local_dir / "WebVault" / "passports.pdf"
    assert web_file.exists()
    assert web_file.stat().st_size == 0
    assert is_local_path_locked(web_file)
    with pytest.raises(PermissionError):
        web_file.read_bytes()
    with pytest.raises(PermissionError):
        web_file.unlink()

    tree = {e.rel_path: e for e in engine.build_tree_view(include_remote=True)}
    assert "WebVault/passports.pdf" in tree
    assert tree["WebVault/passports.pdf"].presence == "cloud_locked"
    assert tree["WebVault/passports.pdf"].locked is True
    assert tree["WebVault/passports.pdf"].policy == "cloud_locked"
    unlock_local_path(web_file)
    engine.close()


def test_cfapi_locked_open_prompts_and_re_dehydrates(env):
    """CFAPI: двойной клик по cloud_locked запрашивает пароль один раз, отдаёт данные и снова закрывает файл."""
    from desktop_client.cfapi import is_cfapi_supported

    if not is_cfapi_supported():
        pytest.skip("CFAPI не поддерживается на этой ОС")

    server, store, profile, local_dir, pw = env
    file_pw = "CFAPI-File-Pass-11!"
    (local_dir / "VaultDir").mkdir()
    payload = b"CFAPI_SECRET_CONTENT_" + b"A" * 4096
    (local_dir / "VaultDir" / "photo.bin").write_bytes(payload)

    prompts: list[tuple[str, str]] = []

    def prompt_cb(rel_path: str, err_text: str):
        prompts.append((rel_path, err_text))
        if len(prompts) == 1:
            return "wrong-pass"
        return file_pw

    engine = SyncEngine(
        profile,
        store,
        enable_cloud_placeholders=True,
        on_locked_password_prompt=prompt_cb,
    )
    try:
        engine.connect(pw, start_background=False, run_initial_sync=True)
        engine.set_policy(
            "VaultDir",
            "cloud_locked",
            is_dir=True,
            apply_recursive=True,
            sync_immediately=True,
            lock_password=file_pw,
        )

        fpath = local_dir / "VaultDir" / "photo.bin"
        assert get_on_disk_size(fpath) == 0
        assert is_dehydrated_placeholder(fpath)
        assert is_local_path_locked(fpath)

        # Параллельное чтение двумя потоками должно запросить пароль через одну цепочку и отдать байты.
        out: list[bytes] = []
        t1 = threading.Thread(target=lambda: out.append(fpath.read_bytes()))
        t2 = threading.Thread(target=lambda: out.append(fpath.read_bytes()))
        t1.start()
        t2.start()
        t1.join()
        t2.join()

        assert out == [payload, payload]
        assert len(prompts) == 2
        assert prompts[0][1] == ""
        assert "Неверный" in prompts[1][1]

        # После просмотра файл временно гидрирован, но sync_once сразу закрывает его обратно в 0 Б.
        assert get_on_disk_size(fpath) == len(payload)
        engine.sync_once()
        assert get_on_disk_size(fpath) == 0
        assert is_dehydrated_placeholder(fpath)
        assert is_local_path_locked(fpath)
    finally:
        fpath = local_dir / "VaultDir" / "photo.bin"
        if fpath.exists():
            unlock_local_path(fpath)
        engine.close()


def test_api_client_sign_headers_decodes_percent_encoded_path():
    """_sign_headers нормализует percent-encoded кириллицу и пробелы перед вычислением HMAC."""
    client = ModalCloudClient("https://example.invalid")
    try:
        key = b"k" * 32
        client._auth_key = key
        client._server_offset = 0

        encoded_path = (
            "/api/download/%D0%A2%D0%BE%D0%BB%D1%8C%D0%BA%D0%BE%20%D0%B2%20%D0%BE%D0%B1%D0%BB%D0%B0%D0%BA%D0%B5/"
            "run_gui.bat%20-%20Shortcut.lnk.modalcloud"
        )
        decoded_path = "/api/download/Только в облаке/run_gui.bat - Shortcut.lnk.modalcloud"

        headers = client._sign_headers("GET", encoded_path)
        scheme, _, token = headers["Authorization"].partition(" ")
        assert scheme == "ModalCloud"
        version, stamp, nonce, sig = token.split(":")
        assert version == "v2"

        expected_msg = f"modalcloud-auth-v2:{stamp}:{nonce}:GET:{decoded_path}".encode("utf-8")
        expected_sig = hmac.new(key, expected_msg, hashlib.sha256).hexdigest()
        assert sig == expected_sig
    finally:
        client.close()


def test_cfapi_transfer_data_error_sets_required_length():
    """При STATUS_UNSUCCESSFUL _transfer_data передаёт RequiredLength в CfExecute и возвращает HRESULT."""
    import ctypes
    from desktop_client.cfapi import (
        CF_OPERATION_PARAMETERS,
        STATUS_UNSUCCESSFUL,
        CloudFilesSyncRoot,
    )

    captured = {}

    class FakeCldApi:
        def CfExecute(self, op_info_ptr, op_params_ptr):
            params = ctypes.cast(op_params_ptr, ctypes.POINTER(CF_OPERATION_PARAMETERS)).contents
            captured["status"] = int(params.Param.TransferData.CompletionStatus)
            captured["offset"] = int(params.Param.TransferData.Offset)
            captured["length"] = int(params.Param.TransferData.Length)
            captured["buffer"] = params.Param.TransferData.Buffer
            return 0

    hr = CloudFilesSyncRoot._transfer_data(
        FakeCldApi(),
        conn_key=1,
        transfer_key=2,
        request_key=3,
        offset=0,
        data=b"",
        status=STATUS_UNSUCCESSFUL,
        length=1051,
    )
    assert hr == 0
    assert captured["status"] == STATUS_UNSUCCESSFUL
    assert captured["offset"] == 0
    assert captured["length"] == 1051
    assert captured["buffer"] is None


def test_build_tree_view_folder_presence_and_hierarchy(env):
    """Папки в cloud_only без локальных файлов имеют presence='cloud_only', а дерево идёт в порядке DFS."""
    server, store, profile, local_dir, pw = env

    (server.vault_dir / "Только в облаке" / "New folder").mkdir(parents=True)
    (server.vault_dir / "Только в облаке" / "EmptySub").mkdir(parents=True)
    (server.vault_dir / "Только в облаке" / "root_note.txt.modalcloud").write_bytes(
        encrypt_bytes(b"root-cloud-only", pw, original_name="root_note.txt", epoch=server.key_id)
    )
    (server.vault_dir / "Только в облаке" / "New folder" / "sub_item.bin.modalcloud").write_bytes(
        encrypt_bytes(b"nested-cloud-only", pw, original_name="sub_item.bin", epoch=server.key_id)
    )

    engine = SyncEngine(profile, store)
    engine.set_policy("Только в облаке", "cloud_only", is_dir=True, sync_immediately=False)
    rep = engine.connect(pw, start_background=False, run_initial_sync=True)
    assert rep.errors == []

    # На диске папки созданы CfAPI как контейнеры для заглушек, но все файлы дегидрированы.
    assert (local_dir / "Только в облаке" / "New folder").is_dir()
    assert is_dehydrated_placeholder(local_dir / "Только в облаке" / "New folder" / "sub_item.bin")

    tree_list = engine.build_tree_view(include_remote=True)
    tree = {e.rel_path: e for e in tree_list}
    assert tree["Только в облаке"].presence == "cloud_only"
    assert tree["Только в облаке/New folder"].presence == "cloud_only"
    assert tree["Только в облаке/EmptySub"].presence == "cloud_only"
    assert tree["Только в облаке/New folder/sub_item.bin"].presence == "cloud_only"

    # В офлайн-режиме статус папок тоже остаётся cloud_only.
    tree_offline = {e.rel_path: e for e in engine.build_tree_view(include_remote=False)}
    assert tree_offline["Только в облаке"].presence == "cloud_only"
    assert tree_offline["Только в облаке/New folder"].presence == "cloud_only"

    # Проверка DFS-порядка: после родительской папки сразу идут её подпапки и файлы.
    paths = [e.rel_path for e in tree_list]
    assert paths == [
        "Только в облаке",
        "Только в облаке/EmptySub",
        "Только в облаке/New folder",
        "Только в облаке/New folder/sub_item.bin",
        "Только в облаке/root_note.txt",
    ]

    # Если внутри cloud_only папки один из файлов переведён в 'both', папка с ним становится 'both',
    # а соседняя пустая/облачная подпапка остаётся 'cloud_only'.
    engine.set_policy("Только в облаке/New folder/sub_item.bin", "both", is_dir=False, sync_immediately=True)
    tree_mixed = {e.rel_path: e for e in engine.build_tree_view(include_remote=True)}
    assert tree_mixed["Только в облаке/New folder/sub_item.bin"].presence == "both"
    assert tree_mixed["Только в облаке/New folder"].presence == "both"
    assert tree_mixed["Только в облаке"].presence == "both"
    assert tree_mixed["Только в облаке/EmptySub"].presence == "cloud_only"

    engine.close()


def test_visible_tree_rows_collapse_expand_search_and_filter():
    """Проверка сворачивания/раскрытия, счётчиков детей, поиска и фильтрации дерева."""
    from desktop_client.gui import build_visible_tree_rows
    from desktop_client.sync_engine import TreeEntryView

    def d(rel: str, policy: str = "both") -> TreeEntryView:
        return TreeEntryView(
            rel_path=rel,
            name=rel.split("/")[-1],
            is_dir=True,
            policy=policy,
            explicit_policy=None,
            presence=policy,
            local_size=None,
            cloud_size=None,
            cloud_path=rel,
        )

    def f(rel: str, policy: str = "both") -> TreeEntryView:
        return TreeEntryView(
            rel_path=rel,
            name=rel.split("/")[-1],
            is_dir=False,
            policy=policy,
            explicit_policy=None,
            presence=policy,
            local_size=128,
            cloud_size=128,
            cloud_path=f"{rel}.modalcloud",
        )

    entries = [
        d("Alpha"),
        d("Alpha/Sub"),
        f("Alpha/Sub/deep.txt"),
        f("Alpha/top.txt"),
        d("CloudOnly", "cloud_only"),
        d("CloudOnly/Inner", "cloud_only"),
        f("CloudOnly/Inner/archive.bin", "cloud_only"),
        f("root.md"),
    ]

    # 1. По умолчанию все папки свёрнуты -> видны только корневые узлы и точные счётчики.
    collapsed = build_visible_tree_rows(entries, expanded_dirs=set())
    assert [r.entry.rel_path for r in collapsed] == ["Alpha", "CloudOnly", "root.md"]
    assert collapsed[0].has_children is True
    assert collapsed[0].is_expanded is False
    assert (collapsed[0].subfolder_count, collapsed[0].file_count) == (1, 2)
    assert (collapsed[1].subfolder_count, collapsed[1].file_count) == (1, 1)

    # 2. Раскрытие Alpha показывает только её прямых детей (Alpha/Sub остаётся свёрнутой).
    exp1 = build_visible_tree_rows(entries, expanded_dirs={"Alpha"})
    assert [(r.entry.rel_path, r.depth) for r in exp1] == [
        ("Alpha", 0),
        ("Alpha/Sub", 1),
        ("Alpha/top.txt", 1),
        ("CloudOnly", 0),
        ("root.md", 0),
    ]

    # 3. Раскрытие Alpha/Sub показывает deep.txt на глубине 2.
    exp2 = build_visible_tree_rows(entries, expanded_dirs={"Alpha", "Alpha/Sub"})
    assert [(r.entry.rel_path, r.depth) for r in exp2] == [
        ("Alpha", 0),
        ("Alpha/Sub", 1),
        ("Alpha/Sub/deep.txt", 2),
        ("Alpha/top.txt", 1),
        ("CloudOnly", 0),
        ("root.md", 0),
    ]

    # 4. Поиск автоматически раскрывает предков найденного файла.
    searched = build_visible_tree_rows(entries, expanded_dirs=set(), search_query="deep")
    assert [(r.entry.rel_path, r.depth, r.is_expanded) for r in searched] == [
        ("Alpha", 0, True),
        ("Alpha/Sub", 1, True),
        ("Alpha/Sub/deep.txt", 2, False),
    ]

    # 5. Фильтр "Только в облаке" оставляет ветку CloudOnly, уважая свёрнутость подходящей папки.
    filtered = build_visible_tree_rows(entries, expanded_dirs=set(), policy_filter="Только в облаке")
    assert [(r.entry.rel_path, r.has_children, r.is_expanded) for r in filtered] == [
        ("CloudOnly", True, False),
    ]

    filtered_exp = build_visible_tree_rows(
        entries, expanded_dirs={"CloudOnly", "CloudOnly/Inner"}, policy_filter="Только в облаке"
    )
    assert [(r.entry.rel_path, r.depth) for r in filtered_exp] == [
        ("CloudOnly", 0),
        ("CloudOnly/Inner", 1),
        ("CloudOnly/Inner/archive.bin", 2),
    ]


def test_cfapi_locked_cancel_suppresses_folder_cascade_and_ignores_background_procs(env):
    """Отмена пароля на одном файле в папке не даёт каскада диалогов на соседние файлы."""
    server, store, profile, local_dir, pw = env
    file_pw = "Vault-Pass-99!"
    (local_dir / "Vault").mkdir()
    (local_dir / "Vault" / "a.txt").write_bytes(b"AAA")
    (local_dir / "Vault" / "b.txt").write_bytes(b"BBB")

    prompts: list[str] = []

    def prompt_cb(rel_path: str, err_text: str):
        prompts.append(rel_path)
        return None  # Пользователь нажал Отмена

    engine = SyncEngine(
        profile,
        store,
        enable_cloud_placeholders=False,
        on_locked_password_prompt=prompt_cb,
    )
    try:
        engine.connect(pw, start_background=False, run_initial_sync=True)
        engine.set_policy(
            "Vault",
            "cloud_locked",
            is_dir=True,
            apply_recursive=True,
            sync_immediately=True,
            lock_password=file_pw,
        )

        # Первый запрос запрашивает пароль и отменяется.
        with pytest.raises(PermissionError):
            engine._fetch_for_cfapi("Vault/a.txt")
        assert prompts == ["Vault/a.txt"]

        # Немедленный запрос соседнего файла из той же папки не должен открывать новый диалог.
        with pytest.raises(PermissionError):
            engine._fetch_for_cfapi("Vault/b.txt")
        assert prompts == ["Vault/a.txt"]
    finally:
        for name in ("a.txt", "b.txt"):
            p = local_dir / "Vault" / name
            if p.exists():
                unlock_local_path(p)
        if (local_dir / "Vault").exists():
            unlock_local_path(local_dir / "Vault")
        engine.close()

    # Проверка фильтрации фоновых процессов Windows в cfapi.
    import ctypes
    from desktop_client.cfapi import CF_CALLBACK_INFO, CF_PROCESS_INFO, CloudFilesSyncRoot

    proc = CF_PROCESS_INFO()
    proc.ImagePath = r"\Device\HarddiskVolume3\Windows\System32\dllhost.exe"
    info = CF_CALLBACK_INFO()
    info.ProcessInfo = ctypes.addressof(proc)
    assert CloudFilesSyncRoot._extract_process_name(info) == "dllhost.exe"


def test_cloud_locked_deleted_local_folder_is_deleted_in_cloud_not_restored(env):
    """Удаление локальной подпапки внутри cloud_locked удаляет её в облаке, а не восстанавливает обратно."""
    server, store, profile, local_dir, pw = env
    engine = SyncEngine(profile, store, enable_cloud_placeholders=False)

    (local_dir / "Secret").mkdir(parents=True)
    engine.connect(pw, start_background=False, run_initial_sync=True)
    engine.set_policy(
        "Secret",
        "cloud_locked",
        is_dir=True,
        apply_recursive=True,
        sync_immediately=True,
        lock_password="File-Secret-Pass-99!",
    )

    sub_local = local_dir / "Secret" / "SubFolder"
    sub_remote = server.vault_dir / "Secret" / "SubFolder"
    sub_local.mkdir()
    rep_create = engine.sync_once()
    assert rep_create.errors == []
    assert sub_remote.is_dir()

    # Удаляем папку локально и запускаем синхронизацию — папка не должна восстанавливаться.
    sub_local.rmdir()
    rep_del = engine.sync_once()
    assert rep_del.errors == []
    assert not sub_local.exists()
    assert not sub_remote.exists()
    assert "Secret/SubFolder" not in engine.db.get_all_folders()
    engine.close()


def test_stop_transfers_cancels_active_sync_and_allows_next_sync(env, monkeypatch):
    """stop_transfers() прерывает активную передачу, но оставляет диск подключённым для следующих синхронизаций."""
    from desktop_client.api_client import CancelledError

    server, store, profile, local_dir, pw = env
    engine = SyncEngine(profile, store, enable_cloud_placeholders=False)
    engine.connect(pw, start_background=False, run_initial_sync=True)

    target_file = local_dir / "large_upload.bin"
    target_file.write_bytes(b"payload-for-stop-test" * 50)

    orig_upload = engine.client.upload_container
    triggered = {"done": False}

    def wrapped_upload(*args, **kwargs):
        if not triggered["done"]:
            triggered["done"] = True
            engine.stop_transfers()
            cancel_ev = kwargs.get("cancel_event")
            assert cancel_ev is not None and cancel_ev.is_set()
            raise CancelledError("Загрузка отменена.")
        return orig_upload(*args, **kwargs)

    monkeypatch.setattr(engine.client, "upload_container", wrapped_upload)

    with pytest.raises(CancelledError):
        engine.sync_once()

    assert engine.is_connected is True
    assert not (server.vault_dir / "large_upload.bin.modalcloud").exists()

    # Следующая синхронизация сбрасывает cancel_event и успешно загружает файл.
    rep = engine.sync_once()
    assert rep.errors == []
    assert rep.uploaded == 1
    assert (server.vault_dir / "large_upload.bin.modalcloud").is_file()
    engine.close()


def test_new_remote_folders_default_to_cloud_only_without_auto_download(env):
    """Новые папки из облака автоматически получают cloud_only и не скачиваются на ПК."""
    server, store, profile, local_dir, pw = env
    assert profile.auto_cloud_only_new_folders is True

    # 1) Без CFAPI: новая папка и файлы из облака вообще не создаются на диске.
    (server.vault_dir / "RemoteOnly" / "Sub").mkdir(parents=True)
    (server.vault_dir / "RemoteOnly" / "Sub" / "big.bin.modalcloud").write_bytes(
        encrypt_bytes(b"remote-folder-payload", pw, original_name="big.bin", epoch=server.key_id)
    )

    engine = SyncEngine(profile, store, enable_cloud_placeholders=False)
    rep = engine.connect(pw, start_background=False, run_initial_sync=True)
    assert rep.errors == []
    assert rep.downloaded == 0
    assert not (local_dir / "RemoteOnly").exists()
    assert engine.db.get_policies().get("RemoteOnly") == ("cloud_only", True)

    # Локально созданная папка по-прежнему остаётся в режиме both и загружается в облако.
    (local_dir / "LocalWork").mkdir()
    (local_dir / "LocalWork" / "note.txt").write_text("hello", encoding="utf-8")
    rep2 = engine.sync_once()
    assert rep2.errors == []
    assert rep2.uploaded == 1
    assert (local_dir / "LocalWork" / "note.txt").is_file()
    assert (server.vault_dir / "LocalWork" / "note.txt.modalcloud").is_file()

    # Явный перевод папки в 'both' скачивает её, а новые подпапки внутри неё наследуют 'both'.
    engine.set_policy("RemoteOnly", "both", is_dir=True, sync_immediately=True)
    assert (local_dir / "RemoteOnly" / "Sub" / "big.bin").read_bytes() == b"remote-folder-payload"

    (server.vault_dir / "RemoteOnly" / "Sub2").mkdir()
    (server.vault_dir / "RemoteOnly" / "Sub2" / "next.txt.modalcloud").write_bytes(
        encrypt_bytes(b"inherited-both", pw, original_name="next.txt", epoch=server.key_id)
    )
    rep3 = engine.sync_once()
    assert rep3.errors == []
    assert (local_dir / "RemoteOnly" / "Sub2" / "next.txt").read_bytes() == b"inherited-both"
    engine.close()


def test_new_remote_folders_with_cfapi_create_dehydrated_placeholders(env):
    """С включённым CFAPI новые папки из облака создают только 0-байтные заглушки."""
    server, store, profile, local_dir, pw = env

    (server.vault_dir / "CloudArchive").mkdir(parents=True)
    (server.vault_dir / "CloudArchive" / "video.mp4.modalcloud").write_bytes(
        encrypt_bytes(b"0123456789" * 100, pw, original_name="video.mp4", epoch=server.key_id)
    )

    engine = SyncEngine(profile, store)
    rep = engine.connect(pw, start_background=False, run_initial_sync=True)
    assert rep.errors == []
    assert rep.downloaded == 0
    assert (local_dir / "CloudArchive").is_dir()
    placeholder = local_dir / "CloudArchive" / "video.mp4"
    assert is_dehydrated_placeholder(placeholder)
    assert engine.db.get_policies().get("CloudArchive") == ("cloud_only", True)
    engine.close()


def test_new_remote_folders_auto_download_when_setting_disabled(env):
    """При auto_cloud_only_new_folders=False новые папки из облака скачиваются автоматически."""
    server, store, profile, local_dir, pw = env
    profile.auto_cloud_only_new_folders = False

    (server.vault_dir / "AutoDownloadDir").mkdir(parents=True)
    (server.vault_dir / "AutoDownloadDir" / "doc.txt.modalcloud").write_bytes(
        encrypt_bytes(b"auto-downloaded", pw, original_name="doc.txt", epoch=server.key_id)
    )

    engine = SyncEngine(profile, store, enable_cloud_placeholders=False)
    rep = engine.connect(pw, start_background=False, run_initial_sync=True)
    assert rep.errors == []
    assert rep.downloaded == 1
    assert (local_dir / "AutoDownloadDir" / "doc.txt").read_bytes() == b"auto-downloaded"
    engine.close()





