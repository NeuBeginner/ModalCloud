"""Тесты перезагрузки десктопного клиента ModalCloud Drive."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import desktop_client.gui as gui_mod
import desktop_client.main as main_mod
from desktop_client.state_db import VaultProfile
from desktop_client.windows_integration import (
    IS_WINDOWS,
    build_restart_command,
    spawn_restart_process,
    wait_for_process_exit,
)


def test_build_restart_command_deduplicates_and_formats(tmp_path: Path):
    cmd = build_restart_command(
        tmp_path,
        wait_pid=12345,
        reconnect_profile_ids=["prof-b", "prof-a", "prof-b", "", "  ", "prof-c"],
        executable="pythonw.exe",
    )
    assert cmd == [
        "pythonw.exe",
        str(tmp_path.resolve() / "desktop_client" / "main.py"),
        "--wait-pid",
        "12345",
        "--reconnect",
        "prof-b",
        "--reconnect",
        "prof-a",
        "--reconnect",
        "prof-c",
    ]


def test_wait_for_process_exit_real_subprocess():
    assert wait_for_process_exit(0, timeout=0.5) is True
    assert wait_for_process_exit(os.getpid(), timeout=0.5) is True

    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(0.15)"])
    assert wait_for_process_exit(proc.pid, timeout=5.0) is True
    assert proc.wait(timeout=2.0) == 0


def test_spawn_restart_process_args(monkeypatch):
    captured: dict = {}

    class _DummyPopen:
        pid = 9999

    def fake_popen(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["kwargs"] = kwargs
        return _DummyPopen()

    monkeypatch.setattr(subprocess, "Popen", fake_popen)

    res = spawn_restart_process(
        PROJECT_ROOT,
        wait_pid=777,
        reconnect_profile_ids=["p1", "p2", "p1"],
        executable=sys.executable,
    )
    assert res.pid == 9999
    assert captured["cmd"] == [
        sys.executable,
        str(PROJECT_ROOT.resolve() / "desktop_client" / "main.py"),
        "--wait-pid",
        "777",
        "--reconnect",
        "p1",
        "--reconnect",
        "p2",
    ]
    assert captured["kwargs"]["cwd"] == str(PROJECT_ROOT.resolve())
    assert captured["kwargs"]["close_fds"] is True
    if IS_WINDOWS:
        assert captured["kwargs"]["creationflags"] == getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        assert captured["kwargs"]["start_new_session"] is True


def test_main_passes_wait_pid_and_reconnect(monkeypatch):
    events: list[tuple] = []

    def fake_wait(pid: int, timeout: float = 10.0) -> bool:
        events.append(("wait", pid, timeout))
        return True

    def fake_send_ipc(app_dir, payload, timeout=3.0):
        events.append(("ipc", payload))
        return None

    class _FakeApp:
        def __init__(self, project_root: Path, reconnect_profile_ids=None):
            events.append(("init", Path(project_root), list(reconnect_profile_ids or [])))

        def mainloop(self):
            events.append(("mainloop",))

    monkeypatch.setattr(main_mod, "wait_for_process_exit", fake_wait)
    monkeypatch.setattr(main_mod, "send_ipc_command", fake_send_ipc)
    monkeypatch.setattr(main_mod, "set_process_app_user_model_id", lambda *a, **k: True)
    monkeypatch.setattr(gui_mod, "ModalCloudDriveApp", _FakeApp)

    rc = main_mod.main(["--wait-pid", "4321", "--reconnect", "p1", "--reconnect", "p2"])
    assert rc == 0
    assert events == [
        ("wait", 4321, 10.0),
        ("ipc", {"action": "show"}),
        ("init", PROJECT_ROOT, ["p1", "p2"]),
        ("mainloop",),
    ]


def test_restart_app_shuts_down_before_spawning_and_passes_connected_ids(monkeypatch):
    order: list[tuple] = []

    class _FakeIpc:
        def stop(self):
            order.append(("ipc_stop",))

    class _FakeEngine:
        def __init__(self, pid: str, connected: bool):
            self.pid = pid
            self.is_connected = connected

        def close(self):
            order.append(("engine_close", self.pid))

    class _FakeTray:
        def stop(self):
            order.append(("tray_stop",))

    def fake_spawn(project_root: Path, *, wait_pid: int = 0, reconnect_profile_ids=None, executable=None):
        order.append(("spawn", Path(project_root), wait_pid, list(reconnect_profile_ids or [])))
        return None

    monkeypatch.setattr(gui_mod, "spawn_restart_process", fake_spawn)

    app = gui_mod.ModalCloudDriveApp.__new__(gui_mod.ModalCloudDriveApp)
    app.project_root = PROJECT_ROOT
    app._is_quitting = False
    app.ipc = _FakeIpc()
    app.engines = {
        "p_conn_1": _FakeEngine("p_conn_1", True),
        "p_off": _FakeEngine("p_off", False),
        "p_conn_2": _FakeEngine("p_conn_2", True),
    }
    app._temp_decrypted_files = []
    app._tray_icon = _FakeTray()
    app.update_idletasks = lambda: None
    app.destroy = lambda: order.append(("destroy",))

    app._restart_app()
    # Повторный вызов игнорируется.
    app._restart_app()

    assert order == [
        ("ipc_stop",),
        ("engine_close", "p_conn_1"),
        ("engine_close", "p_off"),
        ("engine_close", "p_conn_2"),
        ("tray_stop",),
        ("spawn", PROJECT_ROOT, os.getpid(), ["p_conn_1", "p_conn_2"]),
        ("destroy",),
    ]


def test_run_pending_reconnects_uses_saved_dpapi_password(monkeypatch):
    app = gui_mod.ModalCloudDriveApp.__new__(gui_mod.ModalCloudDriveApp)
    app._is_quitting = False
    app._pending_reconnect_ids = ["p_saved", "p_nopw", "p_saved", "p_missing"]
    app._connecting_ids = set()
    app._cached_passwords = {}

    prof_saved = VaultProfile(
        profile_id="p_saved",
        name="SavedSrv",
        server_url="https://a.modal.run",
        local_dir="E:\\A",
        saved_password_dpapi="ENC_TOKEN",
    )
    prof_nopw = VaultProfile(
        profile_id="p_nopw",
        name="NoPwSrv",
        server_url="https://b.modal.run",
        local_dir="E:\\B",
        saved_password_dpapi="",
    )

    class _Eng:
        is_connected = False

    app.profiles = {"p_saved": prof_saved, "p_nopw": prof_nopw}
    app.engines = {"p_saved": _Eng(), "p_nopw": _Eng()}

    connected: list[tuple[str, str]] = []
    logs: list[str] = []

    monkeypatch.setattr(gui_mod, "dpapi_decrypt", lambda tok: "secret-pw" if tok == "ENC_TOKEN" else "")
    app._connect_profile_async = lambda pid, pw: connected.append((pid, pw))
    app._append_log = lambda msg: logs.append(msg)

    app._run_pending_reconnects()

    assert app._pending_reconnect_ids == []
    assert connected == [("p_saved", "secret-pw")]
    assert app._cached_passwords["p_saved"] == "secret-pw"
    assert any("NoPwSrv" in line and "нет сохранённого пароля" in line for line in logs)
