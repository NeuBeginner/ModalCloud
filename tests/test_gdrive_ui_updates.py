"""Тесты выбора Google-аккаунта/папки получателя в секции 3 и времени задач в секции 4."""

from __future__ import annotations

import sys
import tkinter as tk
from datetime import datetime
from pathlib import Path

import customtkinter as ctk
import httpx

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import desktop_client.gui as gui_mod  # noqa: E402
from desktop_client.gdrive_oauth import (  # noqa: E402
    GDRIVE_FOLDER_MIME,
    GDRIVE_SHORTCUT_MIME,
    create_drive_folder,
    list_drive_folders,
)
from desktop_client.gui import (  # noqa: E402
    ModalCloudDriveApp,
    extract_job_failed_files,
    format_job_timestamps,
    format_job_warning_text,
)
import modal_app  # noqa: E402


def _fmt(ts: int) -> str:
    return datetime.fromtimestamp(ts).strftime("%d.%m.%Y %H:%M:%S")


def test_format_job_timestamps_states():
    t_create = 1765380000
    t_start = 1765380015
    t_finish = 1765380120

    assert format_job_timestamps(
        {"status": "queued", "created_at": t_create, "started_at": None, "finished_at": None}
    ) == f"В очереди с: {_fmt(t_create)}  ·  Завершение: —"

    assert format_job_timestamps(
        {"status": "running", "created_at": t_create, "started_at": t_start, "finished_at": None}
    ) == f"Начало: {_fmt(t_start)}  ·  Завершение: —"

    assert format_job_timestamps(
        {"status": "done", "created_at": t_create, "started_at": t_start, "finished_at": t_finish}
    ) == f"Начало: {_fmt(t_start)}  ·  Завершение: {_fmt(t_finish)}"

    # Обратная совместимость со старыми задачами, где есть только created_at и updated_at
    assert format_job_timestamps(
        {"status": "error", "created_at": t_create, "updated_at": t_finish}
    ) == f"Начало: {_fmt(t_create)}  ·  Завершение: {_fmt(t_finish)}"

    assert format_job_timestamps({"status": "queued"}) == ""


def test_modal_app_job_timestamp_helpers():
    job = {"id": "j1", "status": "queued", "created_at": 1000, "started_at": None, "finished_at": None}
    start_now = modal_app._mark_job_started(job)
    assert job["status"] == "running"
    assert job["started_at"] == start_now
    assert job["updated_at"] == start_now
    assert job["finished_at"] is None

    end_now = modal_app._mark_job_finished(job, "done")
    assert job["status"] == "done"
    assert job["started_at"] == start_now
    assert job["finished_at"] == end_now
    assert job["updated_at"] == end_now


def test_list_and_create_drive_folders():
    requests_log: list[tuple[str, dict]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            requests_log.append(("GET", dict(request.url.params)))
            return httpx.Response(
                200,
                json={
                    "files": [
                        {"id": "f2", "name": "Zoo", "mimeType": GDRIVE_FOLDER_MIME},
                        {"id": "f1", "name": "Alpha", "mimeType": GDRIVE_FOLDER_MIME},
                        {
                            "id": "sc_fld",
                            "name": "Linked",
                            "mimeType": GDRIVE_SHORTCUT_MIME,
                            "shortcutDetails": {"targetId": "target_99", "targetMimeType": GDRIVE_FOLDER_MIME},
                        },
                        {
                            "id": "sc_file",
                            "name": "IgnoredFileShortcut",
                            "mimeType": GDRIVE_SHORTCUT_MIME,
                            "shortcutDetails": {"targetId": "file_1", "targetMimeType": "application/pdf"},
                        },
                    ]
                },
            )
        if request.method == "POST":
            import json as _json

            payload = _json.loads(request.content.decode("utf-8"))
            requests_log.append(("POST", payload))
            return httpx.Response(201, json={"id": "new_123", "name": payload["name"], "mimeType": GDRIVE_FOLDER_MIME})
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    with httpx.Client(transport=transport) as client:
        folders = list_drive_folders("tok", folder_id="parent_1", client=client)
        assert [f["name"] for f in folders] == ["Alpha", "Linked", "Zoo"]
        assert "'parent_1' in parents" in requests_log[0][1]["q"]

        created = create_drive_folder("tok", "Backups 2026", parent_id="parent_1", client=client)
        assert created["id"] == "new_123"
        assert requests_log[1][1]["parents"] == ["parent_1"]

        created_root = create_drive_folder("tok", "TopFolder", parent_id="root", client=client)
        assert created_root["name"] == "TopFolder"
        assert "parents" not in requests_log[2][1]


def test_section3_independent_account_and_folder_picker_and_section4_time_labels(monkeypatch):
    monkeypatch.setattr(gui_mod, "save_gdrive_settings", lambda *a, **kw: None)
    monkeypatch.setattr(gui_mod, "save_gdrive_ui_state", lambda **kw: None)

    root = ctk.CTk()
    try:
        root.withdraw()
        app = ModalCloudDriveApp.__new__(ModalCloudDriveApp)
        app._gdrive_saved_accounts = {
            "first@gmail.com": {"refresh_token": "r1"},
            "second@gmail.com": {"refresh_token": "r2"},
        }
        app._gdrive_active_email = "first@gmail.com"
        app._gdrive_export_email = "first@gmail.com"
        app._gdrive_crumbs = [("root", "Мой диск"), ("fld1", "Backups")]
        app._gdrive_export_crumbs = [("root", "Мой диск")]
        app._gdrive_export_folder_map = {}
        app._gdrive_export_folder_gen = 0
        app._gdrive_d2d_email = "second@gmail.com"
        app._gdrive_d2d_crumbs = [("root", "Мой диск")]
        app._gdrive_d2d_folder_map = {}
        app._gdrive_d2d_folder_gen = 0
        app._gdrive_ui_state = {}
        app._gdrive_tokens = {}
        app._gdrive_jobs = []
        app._gdrive_job_speed_cache = {}
        app._gdrive_job_widgets = {}
        app._gdrive_jobs_empty_lbl = None
        app._gdrive_font_bold = ctk.CTkFont(weight="bold")
        app._gdrive_font_small = ctk.CTkFont(size=11)
        app._restoring_ui_state = False
        app.selected_profile_id = None

        app.gdrive_client_id_var = tk.StringVar(value="cid")
        app.gdrive_client_secret_var = tk.StringVar(value="")
        app.gdrive_search_var = tk.StringVar(value="")
        app.gdrive_account_var = tk.StringVar(value="first@gmail.com")
        app.gdrive_export_account_var = tk.StringVar(value="first@gmail.com")
        app.gdrive_export_subfolder_var = tk.StringVar(value="(нажмите «Обновить»)")
        app.gdrive_export_dest_var = tk.StringVar(value="")
        app.gdrive_d2d_account_var = tk.StringVar(value="second@gmail.com")
        app.gdrive_d2d_subfolder_var = tk.StringVar(value="(нажмите «Обновить»)")
        app.gdrive_d2d_dest_var = tk.StringVar(value="")
        app.gdrive_auth_status_var = tk.StringVar(value="")

        app.gdrive_account_combo = ctk.CTkComboBox(
            root, variable=app.gdrive_account_var, values=list(app._gdrive_saved_accounts.keys()), state="readonly"
        )
        app.gdrive_export_account_combo = ctk.CTkComboBox(
            root,
            variable=app.gdrive_export_account_var,
            values=list(app._gdrive_saved_accounts.keys()),
            state="readonly",
        )
        app.gdrive_export_subfolder_combo = ctk.CTkComboBox(
            root, variable=app.gdrive_export_subfolder_var, values=["(нажмите «Обновить»)"], state="readonly"
        )
        app.gdrive_d2d_account_combo = ctk.CTkComboBox(
            root,
            variable=app.gdrive_d2d_account_var,
            values=list(app._gdrive_saved_accounts.keys()),
            state="readonly",
        )
        app.gdrive_d2d_subfolder_combo = ctk.CTkComboBox(
            root, variable=app.gdrive_d2d_subfolder_var, values=["(нажмите «Обновить»)"], state="readonly"
        )
        app.btn_gdrive_logout = ctk.CTkButton(root, text="Удалить")
        app.btn_gdrive_refresh = ctk.CTkButton(root, text="Обновить")
        app.btn_gdrive_login = ctk.CTkButton(root, text="+ Добавить аккаунт")
        app.btn_gdrive_export_add_acc = ctk.CTkButton(root, text="+ Добавить аккаунт")
        app.btn_gdrive_export_up = ctk.CTkButton(root, text="<- Назад")
        app.btn_gdrive_export_root = ctk.CTkButton(root, text="Корень")
        app.btn_gdrive_export_new_folder = ctk.CTkButton(root, text="+ Папка")
        app.btn_gdrive_export_refresh_folders = ctk.CTkButton(root, text="Обновить")
        app.btn_gdrive_d2d_add_acc = ctk.CTkButton(root, text="+ Добавить аккаунт")
        app.btn_gdrive_d2d_up = ctk.CTkButton(root, text="<- Назад")
        app.btn_gdrive_d2d_root = ctk.CTkButton(root, text="Корень")
        app.btn_gdrive_d2d_new_folder = ctk.CTkButton(root, text="+ Папка")
        app.btn_gdrive_d2d_refresh_folders = ctk.CTkButton(root, text="Обновить")
        app.btn_gdrive_d2d_transfer = ctk.CTkButton(root, text="Перенести в Google Drive")
        app.gdrive_jobs_frame = ctk.CTkFrame(root)

        refreshed_drive: list[str] = []
        refreshed_export: list[tuple[str, str]] = []
        refreshed_d2d: list[tuple[str, str]] = []
        app._gdrive_refresh_drive_list = lambda: refreshed_drive.append(app._gdrive_active_email)  # type: ignore[method-assign]
        app._gdrive_refresh_export_drive_folders = (  # type: ignore[method-assign]
            lambda quiet=True: refreshed_export.append((app._gdrive_export_email, app._gdrive_export_crumbs[-1][0]))
        )
        app._gdrive_refresh_d2d_drive_folders = (  # type: ignore[method-assign]
            lambda quiet=True: refreshed_d2d.append((app._gdrive_d2d_email, app._gdrive_d2d_crumbs[-1][0]))
        )
        app._append_log = lambda _msg: None  # type: ignore[method-assign]

        app._gdrive_sync_account_combo()
        assert app.gdrive_account_var.get() == "first@gmail.com"
        assert app.gdrive_export_account_var.get() == "first@gmail.com"
        assert app.gdrive_export_dest_var.get() == "Куда отправится: first@gmail.com  →  Мой диск"

        # Переключение аккаунта в секции 3 НЕ меняет секцию 2 и сбрасывает путь получателя на корень
        app._gdrive_on_export_account_selected("second@gmail.com")
        assert app._gdrive_export_email == "second@gmail.com"
        assert app.gdrive_export_account_var.get() == "second@gmail.com"
        assert app._gdrive_active_email == "first@gmail.com"
        assert app.gdrive_account_var.get() == "first@gmail.com"
        assert app._gdrive_crumbs == [("root", "Мой диск"), ("fld1", "Backups")]
        assert refreshed_drive == []
        assert refreshed_export == [("second@gmail.com", "root")]
        assert app.gdrive_export_dest_var.get() == "Куда отправится: second@gmail.com  →  Мой диск"

        # Загрузка подпапок аккаунта-получателя (включая дубликат имени и ярлык) и переход в папку
        app._gdrive_export_folder_gen = 5
        app._gdrive_on_export_folders_loaded(
            "second@gmail.com",
            5,
            [
                {"id": "dst_111111", "name": "Archive", "mimeType": GDRIVE_FOLDER_MIME},
                {"id": "dst_222222", "name": "Archive", "mimeType": GDRIVE_FOLDER_MIME},
                {
                    "id": "sc_dst",
                    "name": "SharedTarget",
                    "mimeType": GDRIVE_SHORTCUT_MIME,
                    "shortcutDetails": {"targetId": "dst_shared_99", "targetMimeType": GDRIVE_FOLDER_MIME},
                },
            ],
        )
        assert list(app._gdrive_export_folder_map.keys()) == [
            "Archive",
            "Archive (dst_22)",
            "SharedTarget",
        ]

        app._gdrive_on_export_subfolder_selected("SharedTarget")
        assert app._gdrive_export_crumbs == [("root", "Мой диск"), ("dst_shared_99", "SharedTarget")]
        assert app.gdrive_export_dest_var.get() == "Куда отправится: second@gmail.com  →  Мой диск / SharedTarget"
        assert refreshed_export[-1] == ("second@gmail.com", "dst_shared_99")

        # Создание новой папки у получателя сразу переводит в неё
        app._gdrive_on_export_folder_created("second@gmail.com", {"id": "new_dst_1", "name": "2026"}, "2026")
        assert app._gdrive_export_crumbs == [
            ("root", "Мой диск"),
            ("dst_shared_99", "SharedTarget"),
            ("new_dst_1", "2026"),
        ]
        assert (
            app.gdrive_export_dest_var.get()
            == "Куда отправится: second@gmail.com  →  Мой диск / SharedTarget / 2026"
        )

        # Кнопки «<- Назад» и «Корень»
        app._gdrive_export_go_up_clicked()
        assert app._gdrive_export_crumbs == [("root", "Мой диск"), ("dst_shared_99", "SharedTarget")]
        app._gdrive_export_go_root_clicked()
        assert app._gdrive_export_crumbs == [("root", "Мой диск")]
        assert app.gdrive_export_dest_var.get() == "Куда отправится: second@gmail.com  →  Мой диск"

        # Добавление нового аккаунта из секции 3 выбирает его только в секции 3
        def fake_upsert(email: str, **_kw):
            app._gdrive_saved_accounts[email] = {"refresh_token": "r3"}
            return {"accounts": dict(app._gdrive_saved_accounts), "active_email": app._gdrive_active_email}

        monkeypatch.setattr(gui_mod, "upsert_gdrive_account", fake_upsert)
        app._gdrive_on_oauth_ok(
            {"email": "third@gmail.com", "access_token": "tok3", "refresh_token": "r3"},
            target="export",
        )
        assert app._gdrive_export_email == "third@gmail.com"
        assert app.gdrive_export_account_var.get() == "third@gmail.com"
        assert app._gdrive_active_email == "first@gmail.com"
        assert app.gdrive_account_var.get() == "first@gmail.com"
        assert refreshed_drive == []

        # Переключение аккаунта в секции 2 не сбивает выбранный аккаунт и папку в секции 3
        app._gdrive_on_account_selected("second@gmail.com")
        assert app._gdrive_active_email == "second@gmail.com"
        assert app.gdrive_account_var.get() == "second@gmail.com"
        assert app._gdrive_export_email == "third@gmail.com"
        assert app.gdrive_export_account_var.get() == "third@gmail.com"
        assert refreshed_drive == ["second@gmail.com"]

        # Проверяем отображение времени начала и завершения в секции 4
        t1, t2 = 1765380015, 1765380120
        app._gdrive_jobs = [
            {
                "id": "job-1",
                "direction": "export",
                "mode": "oauth",
                "status": "running",
                "name": "archive.zip",
                "transferred_bytes": 50,
                "total_bytes": 100,
                "created_at": t1 - 5,
                "started_at": t1,
                "finished_at": None,
            }
        ]
        app._gdrive_render_jobs()
        entry = app._gdrive_job_widgets["job-1"]
        assert entry["time_text"] == f"Начало: {_fmt(t1)}  ·  Завершение: —"

        app._gdrive_jobs[0]["status"] = "done"
        app._gdrive_jobs[0]["transferred_bytes"] = 100
        app._gdrive_jobs[0]["finished_at"] = t2
        app._gdrive_render_jobs()
        assert entry["time_text"] == f"Начало: {_fmt(t1)}  ·  Завершение: {_fmt(t2)}"

        # Проверяем отображение Drive -> Drive в секции 4 и выбор второго аккаунта d2d
        app._gdrive_on_d2d_account_selected("third@gmail.com")
        assert app._gdrive_d2d_email == "third@gmail.com"
        assert app.gdrive_d2d_dest_var.get() == "Куда перенесётся: third@gmail.com  →  Мой диск"
        assert refreshed_d2d[-1] == ("third@gmail.com", "root")

        app._gdrive_jobs = [
            {
                "id": "job-d2d",
                "direction": "drive_to_drive",
                "mode": "hybrid",
                "status": "done",
                "name": "Папка: Photos",
                "vault_path": "first@gmail.com -> third@gmail.com",
                "transferred_bytes": 200,
                "total_bytes": 200,
                "created_at": t1,
                "started_at": t1,
                "finished_at": t2,
            }
        ]
        app._gdrive_render_jobs()
        d2d_entry = app._gdrive_job_widgets["job-d2d"]
        assert d2d_entry["title"] == "[Drive -> Drive] Папка: Photos"
        assert "Передано:" in d2d_entry["status_full"]
        assert d2d_entry["foot_text"] == "Маршрут: first@gmail.com -> third@gmail.com"
    finally:
        root.destroy()


def test_gdrive_and_m2m_render_jobs_regressions():
    root = ctk.CTk()
    try:
        root.withdraw()
        app = ModalCloudDriveApp.__new__(ModalCloudDriveApp)
        app._gdrive_jobs = []
        app._gdrive_job_speed_cache = {}
        app._gdrive_job_widgets = {}
        app._gdrive_jobs_empty_lbl = None
        app._gdrive_font_bold = ctk.CTkFont(weight="bold")
        app._gdrive_font_small = ctk.CTkFont(size=11)
        app._gdrive_poll_scheduled = False
        app._gdrive_poll_errors = 0
        app._gdrive_completed_imports = set()
        app._is_quitting = False
        app.selected_profile_id = None
        app.gdrive_jobs_frame = ctk.CTkFrame(root)

        app._m2m_jobs = []
        app._m2m_job_widgets = {}
        app._m2m_jobs_empty_lbl = None
        app._m2m_font_title = ctk.CTkFont(size=12, weight="bold")
        app._m2m_font_stats = ctk.CTkFont(size=11)
        app._m2m_jobs_req_seq = 1
        app._m2m_jobs_poll_after_id = None
        app.m2m_jobs_frame = ctk.CTkFrame(root)

        # 1. Переход карточки Drive -> Drive: vault -> error -> warning -> vault (без ValueError по font=None)
        app._gdrive_jobs = [
            {
                "id": "old-d2d",
                "direction": "drive_to_drive",
                "mode": "hybrid",
                "status": "running",
                "name": "Папка: HDD",
                "vault_path": "a@gmail.com -> b@gmail.com",
                "transferred_bytes": 100,
                "total_bytes": 1000,
                "created_at": 1765380000,
                "started_at": 1765380005,
                "finished_at": None,
            }
        ]
        app._gdrive_render_jobs()
        old_entry = app._gdrive_job_widgets["old-d2d"]
        assert old_entry["foot_kind"] == "vault"
        assert old_entry["foot_text"] == "Маршрут: a@gmail.com -> b@gmail.com"

        app._gdrive_jobs[0]["status"] = "cancelled"
        app._gdrive_jobs[0]["error"] = "Операция остановлена пользователем."
        app._gdrive_jobs[0]["finished_at"] = 1765380050
        app._gdrive_render_jobs()
        assert old_entry["foot_kind"] == "error"
        assert old_entry["foot_text"] == "Операция остановлена пользователем."

        app._gdrive_jobs[0]["status"] = "done"
        app._gdrive_jobs[0]["error"] = None
        app._gdrive_jobs[0]["warning"] = "Часть файлов пропущена."
        app._gdrive_render_jobs()
        assert old_entry["foot_kind"] == "warning"
        assert old_entry["foot_text"] == "Часть файлов пропущена."

        app._gdrive_jobs[0]["warning"] = None
        app._gdrive_render_jobs()
        assert old_entry["foot_kind"] == "vault"
        assert old_entry["foot_text"] == "Маршрут: a@gmail.com -> b@gmail.com"

        # 2. Новая задача queued -> running рядом с отменённой задачей обновляется корректно
        app._gdrive_jobs = [
            {
                "id": "new-d2d",
                "direction": "drive_to_drive",
                "mode": "hybrid",
                "status": "queued",
                "name": "Папка: HDD",
                "vault_path": "a@gmail.com -> b@gmail.com",
                "transferred_bytes": 0,
                "total_bytes": None,
                "created_at": 1765380100,
                "started_at": None,
                "finished_at": None,
            },
            {
                "id": "old-d2d",
                "direction": "drive_to_drive",
                "mode": "hybrid",
                "status": "cancelled",
                "name": "Папка: HDD",
                "vault_path": "a@gmail.com -> b@gmail.com",
                "transferred_bytes": 0,
                "total_bytes": None,
                "error": "Операция остановлена пользователем.",
                "created_at": 1765380000,
                "started_at": 1765380005,
                "finished_at": 1765380050,
            },
        ]
        app._gdrive_render_jobs()
        assert "В очереди" in app._gdrive_job_widgets["new-d2d"]["status_full"]

        scheduled: list[int] = []
        app.after = lambda ms, _fn: scheduled.append(ms) or "after-1"  # type: ignore[method-assign]
        app._gdrive_on_jobs_loaded(
            None,
            [
                {
                    **app._gdrive_jobs[0],
                    "status": "running",
                    "started_at": 1765380105,
                    "transferred_bytes": 512 * 1024 * 1024,
                    "total_bytes": 1024 * 1024 * 1024,
                    "files_done": 10,
                    "files_total": 20,
                    "speed_bps": 1024 * 1024,
                },
                app._gdrive_jobs[1],
            ],
        )
        new_entry = app._gdrive_job_widgets["new-d2d"]
        assert "Передача..." in new_entry["status_full"]
        assert "50%" in new_entry["status_full"]
        assert scheduled == [1500]
        assert app._gdrive_poll_scheduled is True

        # 3. _m2m_render_jobs во всех статусах без UnboundLocalError по jid
        app._m2m_jobs = [
            {
                "id": "m2m-run",
                "mode": "modal",
                "status": "running",
                "name": "folder-1",
                "transferred_bytes": 100,
                "total_bytes": 200,
                "speed_bps": 50,
            },
            {
                "id": "m2m-done",
                "mode": "modal",
                "status": "done",
                "name": "folder-2",
                "transferred_bytes": 200,
                "total_bytes": 200,
            },
            {
                "id": "m2m-err",
                "mode": "modal",
                "status": "error",
                "name": "folder-3",
                "transferred_bytes": 10,
                "total_bytes": 200,
                "error": "Сбой",
            },
            {
                "id": "m2m-can",
                "mode": "modal",
                "status": "cancelled",
                "name": "folder-4",
                "transferred_bytes": 0,
                "total_bytes": 0,
            },
        ]
        app._m2m_render_jobs()
        assert app._m2m_job_widgets["m2m-run"]["show_stop"] is True
        assert app._m2m_job_widgets["m2m-run"]["show_remove"] is False
        assert app._m2m_job_widgets["m2m-done"]["show_remove"] is True
        assert app._m2m_job_widgets["m2m-err"]["err"] == "Сбой"
        assert app._m2m_job_widgets["m2m-can"]["show_remove"] is True
    finally:
        root.destroy()


def test_gdrive_two_pane_mode_switch_and_collapsible_panels(monkeypatch):
    monkeypatch.setattr(gui_mod, "save_gdrive_ui_state", lambda **kw: None)

    root = ctk.CTk()
    try:
        root.withdraw()
        app = ModalCloudDriveApp.__new__(ModalCloudDriveApp)
        app.tab_gdrive = ctk.CTkFrame(root)
        app.selected_profile_id = "prof-1"
        app._restoring_ui_state = False
        app._tree_entries = []
        app._gdrive_remote_folders = ["/Archive"]
        app._gdrive_saved_client_id = "client-123.apps.googleusercontent.com"
        app._gdrive_saved_client_secret = "secret"
        app._gdrive_saved_accounts = {"user1@gmail.com": {"refresh_token": "r1"}}
        app._gdrive_active_email = "user1@gmail.com"
        app._gdrive_export_email = "user1@gmail.com"
        app._gdrive_d2d_email = "user1@gmail.com"
        app._gdrive_crumbs = [("root", "Мой диск")]
        app._gdrive_export_crumbs = [("root", "Мой диск")]
        app._gdrive_d2d_crumbs = [("root", "Мой диск")]
        app._gdrive_export_folder_map = {}
        app._gdrive_d2d_folder_map = {}
        app._gdrive_ui_state = {}
        app._gdrive_items = []
        app._gdrive_selected_vars = {}
        app._gdrive_folder_size_cache = {}
        app._gdrive_jobs = []
        app._gdrive_job_speed_cache = {}
        app._gdrive_job_widgets = {}
        app._gdrive_jobs_empty_lbl = None
        app._gdrive_font_bold = ctk.CTkFont(weight="bold")
        app._gdrive_font_small = ctk.CTkFont(size=11)

        app._gdrive_refresh_export_choices = lambda: None  # type: ignore[method-assign]
        app._gdrive_refresh_export_drive_folders = lambda quiet=True: None  # type: ignore[method-assign]
        app._gdrive_refresh_d2d_drive_folders = lambda quiet=True: None  # type: ignore[method-assign]

        app._build_gdrive_tab()
        root.update_idletasks()

        # Когда Client ID и аккаунт уже есть, панель OAuth по умолчанию свёрнута
        assert app._gdrive_oauth_open is False
        assert app.gdrive_oauth_panel.winfo_manager() == ""
        assert "OAuth (1 акк.)" in app.btn_gdrive_oauth_toggle.cget("text")

        # Переключение панели OAuth показывает и скрывает её
        app._gdrive_toggle_oauth_panel()
        assert app._gdrive_oauth_open is True
        assert app.gdrive_oauth_panel.winfo_manager() == "grid"
        app._gdrive_toggle_oauth_panel(force=False)
        assert app._gdrive_oauth_open is False
        assert app.gdrive_oauth_panel.winfo_manager() == ""

        # Проверка всех 4 режимов двухпанельного макета
        expected = {
            "Drive -> Modal": (app.gdrive_src_drive_panel, app.gdrive_dst_modal_oauth_panel),
            "Modal -> Drive": (app.gdrive_src_modal_panel, app.gdrive_dst_export_drive_panel),
            "Drive -> Drive": (app.gdrive_src_drive_panel, app.gdrive_dst_d2d_drive_panel),
            "По ссылке": (app.gdrive_src_public_panel, app.gdrive_dst_modal_public_panel),
        }
        all_panels = {
            app.gdrive_src_drive_panel,
            app.gdrive_src_modal_panel,
            app.gdrive_src_public_panel,
            app.gdrive_dst_modal_oauth_panel,
            app.gdrive_dst_export_drive_panel,
            app.gdrive_dst_d2d_drive_panel,
            app.gdrive_dst_modal_public_panel,
        }
        for mode_name, (exp_left, exp_right) in expected.items():
            app.gdrive_mode_var.set(mode_name)
            app._gdrive_on_mode_changed(mode_name)
            for p in all_panels:
                if p in (exp_left, exp_right):
                    assert p.winfo_manager() == "grid", f"{mode_name}: {p} должен быть показан"
                else:
                    assert p.winfo_manager() == "", f"{mode_name}: {p} должен быть скрыт"

        # Проверка сворачивания очереди задач и счётчика активных задач в заголовке
        app._gdrive_jobs = [
            {
                "id": "j-act",
                "direction": "import",
                "mode": "oauth",
                "status": "running",
                "name": "file.bin",
                "transferred_bytes": 10,
                "total_bytes": 100,
            }
        ]
        app._gdrive_render_jobs()
        assert "▾ Очередь задач (активных: 1)" == app.btn_gdrive_jobs_toggle.cget("text")

        app._gdrive_toggle_jobs_panel()
        assert app._gdrive_jobs_collapsed is True
        assert app.gdrive_jobs_body.winfo_manager() == ""
        assert "▸ Очередь задач (активных: 1)" == app.btn_gdrive_jobs_toggle.cget("text")

        app._gdrive_toggle_jobs_panel(force_open=True)
        assert app._gdrive_jobs_collapsed is False
        assert app.gdrive_jobs_body.winfo_manager() == "grid"
    finally:
        root.destroy()


def test_list_drive_folder_items_and_batched_folder_size():
    from desktop_client.gdrive_oauth import compute_drive_folder_size, list_drive_folder_items

    seen_queries: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        q = request.url.params.get("q", "")
        seen_queries.append(q)
        if "'dest_root' in parents" in q:
            return httpx.Response(
                200,
                json={
                    "files": [
                        {"id": "f_b", "name": "z_file.bin", "mimeType": "application/octet-stream", "size": "2048"},
                        {"id": "d_a", "name": "Alpha", "mimeType": GDRIVE_FOLDER_MIME},
                        {"id": "f_a", "name": "a_note.txt", "mimeType": "text/plain", "size": "120"},
                    ]
                },
            )
        if "'size_root' in parents" in q:
            return httpx.Response(
                200,
                json={
                    "files": [
                        {"id": "sub_a", "mimeType": GDRIVE_FOLDER_MIME},
                        {"id": "sub_b", "mimeType": GDRIVE_FOLDER_MIME},
                        {"id": "f0", "mimeType": "application/octet-stream", "size": "100"},
                    ]
                },
            )
        if "'sub_a' in parents" in q and "'sub_b' in parents" in q:
            return httpx.Response(
                200,
                json={
                    "files": [
                        {"id": "f1", "mimeType": "application/octet-stream", "size": "300"},
                        {"id": "f2", "mimeType": "application/octet-stream", "size": "600"},
                    ]
                },
            )
        return httpx.Response(200, json={"files": []})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        items = list_drive_folder_items("tok", folder_id="dest_root", client=client)
        assert [it["name"] for it in items] == ["Alpha", "a_note.txt", "z_file.bin"]

        seen_queries.clear()
        stats = compute_drive_folder_size("tok", "size_root", client=client)
        assert stats == {"total_bytes": 1000, "file_count": 3, "folder_count": 2}
        # Подпапки sub_a и sub_b должны быть опрошены одним батчевым запросом
        assert len(seen_queries) == 2


def test_d2d_list_renders_items_and_refreshes_on_job_done():
    root = ctk.CTk()
    root.withdraw()
    try:
        app = ModalCloudDriveApp.__new__(ModalCloudDriveApp)
        app._is_quitting = False
        app._gdrive_d2d_email = "second@gmail.com"
        app._gdrive_d2d_crumbs = [("root", "Мой диск")]
        app._gdrive_d2d_folder_map = {}
        app._gdrive_d2d_folder_gen = 1
        app._gdrive_d2d_items = []
        app._gdrive_d2d_folder_meta_labels = {}
        app._gdrive_folder_size_cache = {}
        app._gdrive_completed_imports = set()
        app._gdrive_completed_d2d = set()
        app._gdrive_jobs = []
        app._gdrive_job_speed_cache = {}
        app._gdrive_job_widgets = {}
        app._gdrive_jobs_collapsed = False
        app._gdrive_poll_scheduled = False
        app._gdrive_poll_errors = 0
        app.selected_profile_id = None
        app.engines = {}
        app._gdrive_font_bold = ctk.CTkFont(weight="bold")
        app._gdrive_font_small = ctk.CTkFont(size=11)
        app._gdrive_font_normal = ctk.CTkFont()
        app._save_ui_session_state = lambda: None  # type: ignore[method-assign]
        app._gdrive_render_jobs = lambda: None  # type: ignore[method-assign]

        app.gdrive_d2d_subfolder_var = tk.StringVar(value="(нажмите «Обновить»)")
        app.gdrive_d2d_subfolder_combo = ctk.CTkComboBox(
            root, variable=app.gdrive_d2d_subfolder_var, values=["(нажмите «Обновить»)"], state="readonly"
        )
        app.btn_gdrive_d2d_refresh_folders = ctk.CTkButton(root, text="Обновить")
        app.gdrive_d2d_list_frame = ctk.CTkScrollableFrame(root)

        app._gdrive_on_d2d_folders_loaded(
            "second@gmail.com",
            1,
            [
                {"id": "f1", "name": "copied.zip", "mimeType": "application/zip", "size": "4096"},
                {"id": "d1", "name": "SubDest", "mimeType": GDRIVE_FOLDER_MIME},
            ],
        )
        assert app.gdrive_d2d_subfolder_var.get() == "(открыть подпапку...)"
        assert "SubDest" in app._gdrive_d2d_folder_map
        assert len(app._gdrive_d2d_items) == 2
        rendered_texts: list[str] = []
        stack = list(app.gdrive_d2d_list_frame.winfo_children())
        while stack:
            w = stack.pop()
            if isinstance(w, ctk.CTkLabel):
                rendered_texts.append(str(w.cget("text")))
            stack.extend(w.winfo_children())
        assert any("SubDest" in t for t in rendered_texts)
        assert any("copied.zip" in t for t in rendered_texts)
        assert any("Папка (считаю...)" in t for t in rendered_texts)

        app._gdrive_on_d2d_folder_size_ready(
            "second@gmail.com",
            1,
            "d1",
            "d1",
            {"total_bytes": 2048, "file_count": 5, "folder_count": 1},
        )
        assert "2.0 КБ (5 ф.)" in str(app._gdrive_d2d_folder_meta_labels["d1"].cget("text"))

        refreshed: list[tuple[bool, bool]] = []
        app._gdrive_refresh_d2d_drive_folders = (  # type: ignore[method-assign]
            lambda quiet=True, refresh_sizes=False: refreshed.append((quiet, refresh_sizes))
        )
        app._gdrive_on_jobs_loaded(
            None,
            [{"id": "job-d2d-1", "direction": "drive_to_drive", "status": "done"}],
        )
        assert refreshed == [(True, True)]
    finally:
        root.destroy()


def test_gdrive_get_compute_target_uses_ju1_default(monkeypatch) -> None:
    app = ModalCloudDriveApp.__new__(ModalCloudDriveApp)
    app.profiles = {}
    app.modal_profile_var = type("_Var", (), {"get": staticmethod(lambda: "")})()
    resolved_calls: list[str] = []
    app._get_or_resolve_compute_url = lambda prof: (  # type: ignore[method-assign]
        resolved_calls.append(prof) or f"https://{prof}--modalcloud-web.modal.run"
    )
    monkeypatch.setattr(
        gui_mod,
        "get_modal_profile_credentials",
        lambda prof: ("tid-other", "tsec-other") if prof == "otherprof" else None,
    )

    direct_url = "https://ju-1--modalcloud-web.modal.run"
    assert app._gdrive_get_compute_target(None, direct_url) == (direct_url, None, None, None)
    assert resolved_calls == []

    eff_url, headers, tid, tsec = app._gdrive_get_compute_target(
        None, "https://otherprof--modalcloud-web.modal.run"
    )
    assert resolved_calls == ["ju-1"]
    assert eff_url == "https://ju-1--modalcloud-web.modal.run"
    assert headers == {
        "X-Modal-Target-Token-Id": "tid-other",
        "X-Modal-Target-Token-Secret": "tsec-other",
    }
    assert tid == "tid-other"
    assert tsec == "tsec-other"


def test_gdrive_format_api_error_404_mentions_ju1() -> None:
    app = ModalCloudDriveApp.__new__(ModalCloudDriveApp)
    msg = app._gdrive_format_api_error(gui_mod.ModalApiError("HTTP 404", 404))
    assert "HTTP 404" in msg
    assert "ju-1" in msg
    assert "neubeginner" not in msg


def test_gdrive_get_compute_target_prefers_selected_compute_profile(monkeypatch) -> None:
    app = ModalCloudDriveApp.__new__(ModalCloudDriveApp)
    app.profiles = {}
    app.modal_profile_var = type("_Var", (), {"get": staticmethod(lambda: "usgoogl20266")})()
    resolved_calls: list[str] = []
    app._get_or_resolve_compute_url = lambda prof: (  # type: ignore[method-assign]
        resolved_calls.append(prof) or f"https://{prof}--modalcloud-web.us-east.modal.run"
    )
    monkeypatch.setattr(
        gui_mod,
        "get_modal_profile_credentials",
        lambda prof: ("tid-12", "tsec-12") if prof == "usgoogl202612" else None,
    )

    eff_url, headers, tid, tsec = app._gdrive_get_compute_target(
        None, "https://usgoogl202612--modalcloud-web.modal.run"
    )
    assert resolved_calls == ["usgoogl20266"]
    assert eff_url == "https://usgoogl20266--modalcloud-web.us-east.modal.run"
    assert headers == {
        "X-Modal-Target-Token-Id": "tid-12",
        "X-Modal-Target-Token-Secret": "tsec-12",
    }
    assert tid == "tid-12"
    assert tsec == "tsec-12"


def test_gdrive_format_api_error_404_mentions_selected_compute_profile() -> None:
    app = ModalCloudDriveApp.__new__(ModalCloudDriveApp)
    app.modal_profile_var = type("_Var", (), {"get": staticmethod(lambda: "usgoogl20266")})()
    msg = app._gdrive_format_api_error(gui_mod.ModalApiError("HTTP 404", 404))
    assert "HTTP 404" in msg
    assert "usgoogl20266" in msg


def test_extract_and_format_job_warning_text() -> None:
    assert extract_job_failed_files({}) == []
    assert extract_job_failed_files({"failed_files": None}) == []
    assert extract_job_failed_files({"failed_files": ["  ", " a.jpg: err1 ", ""]}) == ["a.jpg: err1"]

    assert format_job_warning_text("Предупреждение", []) == "Предупреждение"
    assert (
        format_job_warning_text("Передано 9 из 10 ф., не удалось: 1.", ["dir/a.jpg: quota exceeded"])
        == "Передано 9 из 10 ф., не удалось: 1. — dir/a.jpg: quota exceeded"
    )
    assert (
        format_job_warning_text("Передано 8 из 10 ф., не удалось: 2.", ["a.jpg: e1", "b.jpg: e2"])
        == "Передано 8 из 10 ф., не удалось: 2. Первая ошибка: a.jpg: e1"
    )
    assert (
        format_job_warning_text("", ["a.jpg: e1"])
        == "Ошибок при передаче файлов: 1. — a.jpg: e1"
    )
    long_err = "x" * 300
    formatted_long = format_job_warning_text("Warn", [long_err], max_inline_len=30)
    assert formatted_long.endswith("…")
    assert len(formatted_long) < 60


def test_gdrive_job_card_failed_files_button_and_logging() -> None:
    root = ctk.CTk()
    root.withdraw()
    try:
        app = ModalCloudDriveApp.__new__(ModalCloudDriveApp)
        app._gdrive_jobs_empty_lbl = None
        app._gdrive_job_widgets = {}
        app._gdrive_job_speed_cache = {}
        app._gdrive_font_bold = ctk.CTkFont(weight="bold")
        app._gdrive_font_small = ctk.CTkFont(size=11)
        app._gdrive_font_normal = ctk.CTkFont()
        app._gdrive_update_jobs_header = lambda: None  # type: ignore[method-assign]
        logs: list[str] = []
        app._append_log = lambda text: logs.append(text)  # type: ignore[method-assign]
        app.gdrive_jobs_frame = ctk.CTkFrame(root)

        job = {
            "id": "job-fail-1",
            "direction": "drive_to_drive",
            "status": "done",
            "name": "Папка: ! ! ! Move2cloud",
            "transferred_bytes": 1000,
            "total_bytes": 1000,
            "files_done": 47079,
            "files_total": 47080,
            "files_failed": 1,
            "failed_files": ["! ! ! Move2cloud/Camera/IMG_1.jpg: quota exceeded"],
            "warning": "Передано 47079 из 47080 ф., не удалось: 1.",
        }
        app._gdrive_jobs = [job]

        app._gdrive_render_jobs()

        entry = app._gdrive_job_widgets["job-fail-1"]
        foot_txt = str(entry["foot_lbl"].cget("text"))
        assert "Передано 47079 из 47080 ф., не удалось: 1." in foot_txt
        assert "IMG_1.jpg: quota exceeded" in foot_txt
        assert str(entry["errors_btn"].cget("text")) == "Ошибки (1)"
        assert entry["errors_btn"].winfo_manager() == "grid"
        assert any("IMG_1.jpg: quota exceeded" in line for line in logs)

        logs_before = len(logs)
        app._gdrive_render_jobs()
        assert len(logs) == logs_before
    finally:
        root.destroy()


def test_gdrive_refresh_drive_list_clears_size_cache_only_when_requested():
    root = ctk.CTk()
    root.withdraw()
    try:
        app = ModalCloudDriveApp.__new__(ModalCloudDriveApp)
        app._gdrive_active_email = "first@gmail.com"
        app._gdrive_crumbs = [("root", "Мой диск")]
        app._gdrive_folder_size_cache = {
            ("first@gmail.com", "old_id"): {"total_bytes": 100, "file_count": 1, "folder_count": 0},
            ("second@gmail.com", "other_id"): {"total_bytes": 200, "file_count": 2, "folder_count": 0},
        }
        app.gdrive_search_var = tk.StringVar(value="")
        app.gdrive_crumb_var = tk.StringVar(value="")
        app.gdrive_auth_status_var = tk.StringVar(value="")
        app.btn_gdrive_up = ctk.CTkButton(root, text="<-")
        app.btn_gdrive_refresh = ctk.CTkButton(root, text="Обновить")
        app._gdrive_update_export_dest_label = lambda: None  # type: ignore[method-assign]
        app._save_ui_session_state = lambda: None  # type: ignore[method-assign]
        app._gdrive_ensure_access_token_sync = lambda _e: "tok"  # type: ignore[method-assign]
        app.after = lambda _ms, *_a: None  # type: ignore[method-assign]

        # Обычная навигация (без refresh_sizes=True) кэш сохраняет
        app._gdrive_refresh_drive_list()
        assert ("first@gmail.com", "old_id") in app._gdrive_folder_size_cache
        assert ("second@gmail.com", "other_id") in app._gdrive_folder_size_cache

        # Явное «Обновить» (refresh_sizes=True) сбрасывает кэш только для активного аккаунта
        app._gdrive_refresh_drive_list(refresh_sizes=True)
        assert ("first@gmail.com", "old_id") not in app._gdrive_folder_size_cache
        assert ("second@gmail.com", "other_id") in app._gdrive_folder_size_cache
    finally:
        root.destroy()
