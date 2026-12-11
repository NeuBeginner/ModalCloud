"""Тесты сохранения и восстановления размера окна ModalCloud Drive."""

from __future__ import annotations

import sys
from pathlib import Path

import customtkinter as ctk

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from desktop_client.gui import ModalCloudDriveApp
from desktop_client.state_db import ProfileStore, VaultProfile


def test_profile_store_window_state_preserves_profiles(tmp_path: Path):
    store = ProfileStore(tmp_path)
    assert store.get_window_state() == {}

    profile = VaultProfile(
        profile_id="p1",
        name="Test",
        server_url="https://example.modal.run",
        local_dir=str(tmp_path / "vault"),
    )
    store.upsert_profile(profile, set_active=True)

    store.save_window_state({"geometry": "1400x850+50+40", "maximized": False})
    assert store.get_window_state() == {"geometry": "1400x850+50+40", "maximized": False}

    # Сохранение профиля не должно затирать window_state, и наоборот.
    loaded_profile = store.get_profile("p1")
    assert loaded_profile is not None
    assert loaded_profile.name == "Test"

    store.upsert_profile(profile, set_active=True)
    assert store.get_window_state() == {"geometry": "1400x850+50+40", "maximized": False}


def test_parse_window_geometry():
    parse = ModalCloudDriveApp._parse_window_geometry
    assert parse("1220x740") == (1220, 740, None, None)
    assert parse("1440x900+100+50") == (1440, 900, 100, 50)
    assert parse("1300x800+-20+10") == (1300, 800, -20, 10)
    assert parse("1300x800+10+-30") == (1300, 800, 10, -30)
    assert parse("") is None
    assert parse("invalid") is None
    assert parse("1220x") is None


def test_restore_and_save_window_geometry_clamping(tmp_path: Path):
    store = ProfileStore(tmp_path)
    store.save_window_state({"geometry": "900x500+40+30", "maximized": True})

    class _FakeApp:
        _DEFAULT_WINDOW_WIDTH = ModalCloudDriveApp._DEFAULT_WINDOW_WIDTH
        _DEFAULT_WINDOW_HEIGHT = ModalCloudDriveApp._DEFAULT_WINDOW_HEIGHT
        _MIN_WINDOW_WIDTH = ModalCloudDriveApp._MIN_WINDOW_WIDTH
        _MIN_WINDOW_HEIGHT = ModalCloudDriveApp._MIN_WINDOW_HEIGHT
        _parse_window_geometry = staticmethod(ModalCloudDriveApp._parse_window_geometry)
        _restore_window_geometry = ModalCloudDriveApp._restore_window_geometry
        _restore_maximized_state = ModalCloudDriveApp._restore_maximized_state
        _save_window_geometry = ModalCloudDriveApp._save_window_geometry

        def __init__(self, st: ProfileStore):
            self.store = st
            self._window_save_job = None
            self._is_quitting = False
            self._state = "normal"
            self._geom = "1220x740+0+0"
            self.after_calls: list[tuple[int, object]] = []

        def geometry(self, val: str | None = None):
            if val is not None:
                self._geom = val
                return None
            return self._geom

        def state(self):
            return self._state

        def after(self, ms: int, fn):
            self.after_calls.append((ms, fn))
            return "job-1"

        def after_cancel(self, _job):
            pass

    app = _FakeApp(store)
    app._restore_window_geometry()
    # Размер меньше minsize должен быть поднят до minsize (1060x620) с сохранением позиции.
    assert app._geom == "1060x620+40+30"
    assert len(app.after_calls) == 1

    # Игнорируем свернутое/скрытое состояние при сохранении.
    app._state = "iconic"
    app._geom = "160x30+0+0"
    app._save_window_geometry()
    assert store.get_window_state() == {"geometry": "900x500+40+30", "maximized": True}

    # В обычном состоянии сохраняем новый размер и maximized=False.
    app._state = "normal"
    app._geom = "1480x880+120+60"
    app._save_window_geometry()
    assert store.get_window_state() == {"geometry": "1480x880+120+60", "maximized": False}

    # В развёрнутом (zoomed) состоянии сохраняем maximized=True и последний normal geometry.
    app._state = "zoomed"
    app._geom = "1920x1080+0+0"
    app._save_window_geometry()
    assert store.get_window_state() == {"geometry": "1480x880+120+60", "maximized": True}


def test_ctk_geometry_roundtrip_no_scaling_drift():
    root = ctk.CTk()
    try:
        root.attributes("-alpha", 0.0)
        root.geometry("1350x810+120+80")
        root.update()
        parsed = ModalCloudDriveApp._parse_window_geometry(root.geometry())
        assert parsed is not None
        w, h, _x, _y = parsed
        assert abs(w - 1350) <= 2
        assert abs(h - 810) <= 2
    finally:
        root.destroy()
