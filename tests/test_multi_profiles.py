"""Тесты поддержки нескольких серверов/профилей Modal и одновременного подключения томов."""

from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from desktop_client.modal_profiles import (
    build_modal_storage_url,
    infer_modal_profile_from_url,
    list_modal_profiles,
)
from desktop_client.state_db import ProfileStore, VaultProfile, make_profile_id
from desktop_client.sync_engine import SyncEngine
from desktop_client.windows_integration import (
    find_chrome_profile_directory,
    open_url_in_browser_profile,
    pick_free_drive_letter,
)
from test_desktop_sync import MockModalVaultServer


def test_list_modal_profiles_and_infer_from_url(tmp_path: Path):
    toml = tmp_path / ".modal.toml"
    toml.write_text(
        """
[usgoogl20266]
token_id = "ak-1"
token_secret = "as-1"

[usgoogl202612]
token_id = "ak-2"
token_secret = "as-2"
active = true
""".strip(),
        encoding="utf-8",
    )
    profiles, active = list_modal_profiles(toml)
    assert profiles == ["usgoogl20266", "usgoogl202612"]
    assert active == "usgoogl202612"

    assert infer_modal_profile_from_url("https://usgoogl20266--modalcloud-web.us-east.modal.run") == "usgoogl20266"
    assert infer_modal_profile_from_url("https://usgoogl202612--modalcloud-web.modal.run/") == "usgoogl202612"
    assert infer_modal_profile_from_url("https://example.com") == ""


def test_multi_profile_store_and_drive_letter_exclusion(tmp_path: Path):
    store = ProfileStore(tmp_path / "app")
    p1 = VaultProfile(
        profile_id=make_profile_id("https://a.modal.run", str(tmp_path / "dir_a")),
        name="usgoogl20266",
        server_url="https://a.modal.run",
        local_dir=str(tmp_path / "dir_a"),
        drive_letter="M:",
        modal_profile="usgoogl20266",
    )
    p2 = VaultProfile(
        profile_id=make_profile_id("https://b.modal.run", str(tmp_path / "dir_b")),
        name="usgoogl202612",
        server_url="https://b.modal.run",
        local_dir=str(tmp_path / "dir_b"),
        drive_letter="N:",
        modal_profile="usgoogl202612",
    )
    store.upsert_profile(p1, set_active=True)
    store.upsert_profile(p2, set_active=False)

    assert len(store.list_profiles()) == 2
    assert store.get_active_profile().profile_id == p1.profile_id
    assert store.get_profile(p2.profile_id).modal_profile == "usgoogl202612"

    store.set_active_profile(p2.profile_id)
    assert store.get_active_profile().profile_id == p2.profile_id

    picked = pick_free_drive_letter("M:", exclude={"M:", "N:"})
    assert picked not in ("", "M:", "N:")


def test_two_engines_connected_concurrently(tmp_path: Path):
    srv1 = MockModalVaultServer(tmp_path / "vault1", "pass-one")
    srv2 = MockModalVaultServer(tmp_path / "vault2", "pass-two")
    try:
        store = ProfileStore(tmp_path / "app")
        dir1 = tmp_path / "ModalCloud_1"
        dir2 = tmp_path / "ModalCloud_2"
        dir1.mkdir()
        dir2.mkdir()
        (dir1 / "alpha.txt").write_text("from server 1", encoding="utf-8")
        (dir2 / "beta.txt").write_text("from server 2", encoding="utf-8")

        p1 = VaultProfile(
            profile_id=make_profile_id(srv1.base_url, str(dir1)),
            name="usgoogl20266",
            server_url=srv1.base_url,
            local_dir=str(dir1),
            drive_letter="",
            modal_profile="usgoogl20266",
            trash_on_local_delete=False,
        )
        p2 = VaultProfile(
            profile_id=make_profile_id(srv2.base_url, str(dir2)),
            name="usgoogl202612",
            server_url=srv2.base_url,
            local_dir=str(dir2),
            drive_letter="",
            modal_profile="usgoogl202612",
            trash_on_local_delete=False,
        )
        store.upsert_profile(p1, set_active=True)
        store.upsert_profile(p2, set_active=False)

        eng1 = SyncEngine(p1, store, enable_cloud_placeholders=False)
        eng2 = SyncEngine(p2, store, enable_cloud_placeholders=False)
        try:
            rep1 = eng1.connect("pass-one", start_background=False, run_initial_sync=True)
            rep2 = eng2.connect("pass-two", start_background=False, run_initial_sync=True)

            assert eng1.is_connected and eng2.is_connected
            assert rep1.uploaded == 1
            assert rep2.uploaded == 1
            assert (srv1.vault_dir / "alpha.txt.modalcloud").is_file()
            assert not (srv1.vault_dir / "beta.txt.modalcloud").exists()
            assert (srv2.vault_dir / "beta.txt.modalcloud").is_file()
            assert not (srv2.vault_dir / "alpha.txt.modalcloud").exists()

            # Отсоединение первого не затрагивает второй.
            eng1.detach()
            assert not eng1.is_connected
            assert eng2.is_connected
            assert store.get_active_profile().profile_id == p1.profile_id
        finally:
            eng1.close()
            eng2.close()
    finally:
        srv1.stop()
        srv2.stop()


def test_build_modal_storage_url_and_chrome_profile_matching(tmp_path: Path, monkeypatch):
    assert (
        build_modal_storage_url("usgoogl202612")
        == "https://modal.com/storage/usgoogl202612/main/volumes/modalcloud-vault-volume/vault"
    )
    assert (
        build_modal_storage_url("usgoogl202612", "docs/my folder")
        == "https://modal.com/storage/usgoogl202612/main/volumes/modalcloud-vault-volume/vault/docs/my%20folder"
    )
    assert build_modal_storage_url("") == ""

    local_state = tmp_path / "Local State"
    local_state.write_text(
        """
{
  "profile": {
    "info_cache": {
      "Profile 476": {"name": "u.sgoogl20266@gmail.com", "user_name": "u.sgoogl20266@gmail.com", "gaia_name": ""},
      "Profile 125": {"name": "usgoogl20266", "user_name": "usgoogl20266@gmail.com", "gaia_name": "My Name"},
      "Profile 141": {"name": "usgoogl202612", "user_name": "usgoogl202612@gmail.com", "gaia_name": "My Name"},
      "Profile 99": {"name": "Work", "user_name": "customuser@gmail.com", "gaia_name": "Custom Person"}
    }
  }
}
""".strip(),
        encoding="utf-8",
    )

    assert find_chrome_profile_directory("usgoogl20266", local_state) == "Profile 125"
    assert find_chrome_profile_directory("USGOOGL202612", local_state) == "Profile 141"
    assert find_chrome_profile_directory("customuser", local_state) == "Profile 99"
    assert find_chrome_profile_directory("u.sgoogl20266@gmail.com", local_state) == "Profile 476"
    assert find_chrome_profile_directory("nonexistent_profile", local_state) is None

    fake_chrome = tmp_path / "chrome.exe"
    fake_chrome.write_bytes(b"")
    launched: list[list[str]] = []

    def fake_popen(cmd, **_kwargs):
        launched.append(list(cmd))
        return None

    monkeypatch.setattr("desktop_client.windows_integration.subprocess.Popen", fake_popen)

    url = build_modal_storage_url("usgoogl202612")
    ok, msg = open_url_in_browser_profile(
        url,
        "usgoogl202612",
        chrome_exe=fake_chrome,
        local_state_path=local_state,
    )
    assert ok is True
    assert "Profile 141" in msg
    assert launched == [[str(fake_chrome), "--profile-directory=Profile 141", url]]


def test_get_modal_profile_credentials(tmp_path: Path):
    from desktop_client.modal_profiles import get_modal_profile_credentials

    toml = tmp_path / ".modal.toml"
    toml.write_text(
        """
[neubeginner]
token_id = "ak-neu"
token_secret = "as-neu"

[usgoogl202612]
token_id = "ak-12"
token_secret = "as-12"
active = true
""".strip(),
        encoding="utf-8",
    )

    assert get_modal_profile_credentials("usgoogl202612", toml) == ("ak-12", "as-12")
    assert get_modal_profile_credentials("NEUBEGINNER", toml) == ("ak-neu", "as-neu")
    assert get_modal_profile_credentials("missing", toml) is None


def test_sort_modal_profile_values():
    from desktop_client.gui import CUSTOM_MODAL_OPTION, sort_modal_profile_values

    raw = ["usgoogl20266", "bolt32466", "Alpha", "ju-1", "bolt32466", CUSTOM_MODAL_OPTION, " 062024ju-02 "]
    assert sort_modal_profile_values(raw) == [
        CUSTOM_MODAL_OPTION,
        "062024ju-02",
        "Alpha",
        "bolt32466",
        "ju-1",
        "usgoogl20266",
    ]
    assert sort_modal_profile_values(raw, include_custom=False) == [
        "062024ju-02",
        "Alpha",
        "bolt32466",
        "ju-1",
        "usgoogl20266",
    ]


def test_searchable_combobox_filter_and_selection():
    import tkinter as tk
    import customtkinter as ctk
    from desktop_client.gui import CUSTOM_MODAL_OPTION, SearchableComboBox, sort_modal_profile_values

    root = ctk.CTk()
    root.withdraw()
    try:
        var = tk.StringVar(value=CUSTOM_MODAL_OPTION)
        selected: list[str] = []
        values = sort_modal_profile_values(["usgoogl20266", "bolt32466", "ju-1", "usgoogl202612"])
        combo = SearchableComboBox(root, values=values, variable=var, command=selected.append)

        assert combo.get() == CUSTOM_MODAL_OPTION
        assert combo.cget("values") == values
        assert combo.filter_values("") == values
        assert combo.filter_values("USG") == ["usgoogl202612", "usgoogl20266"]
        assert combo.filter_values("ju-1") == ["ju-1"]
        assert combo.filter_values("not-found") == []

        combo._open_popup()
        root.update()
        assert combo._popup is not None and combo._listbox is not None
        assert list(combo._listbox.get(0, tk.END)) == values
        assert combo._search_var is not None
        combo._search_var.set("usg")
        root.update()
        assert list(combo._listbox.get(0, tk.END)) == ["usgoogl202612", "usgoogl20266"]
        combo._close_popup()
        assert combo._popup is None

        combo._select_value("usgoogl202612")
        assert combo.get() == "usgoogl202612"
        assert var.get() == "usgoogl202612"
        assert selected == ["usgoogl202612"]

        combo.configure(values=[CUSTOM_MODAL_OPTION, "alpha", "beta"])
        assert combo.filter_values("alp") == ["alpha"]
    finally:
        root.destroy()
