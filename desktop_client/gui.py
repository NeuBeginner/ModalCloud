"""Графический интерфейс и системный трей ModalCloud Drive (Windows).

Поддерживает одновременную работу с несколькими серверами/профилями ModalCloud,
подшитыми под разными буквами дисков (томами) в Проводнике Windows.
"""

from __future__ import annotations

import ctypes
import os
import queue
import tempfile
import threading
import time
import tkinter as tk
from dataclasses import dataclass
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog
from typing import Callable, Optional

import customtkinter as ctk

from .api_client import ModalApiError
from .crypto_container import normalize_rel_path
from .modal_profiles import (
    build_modal_storage_url,
    deploy_modal_profile,
    fetch_setup_code_from_volume,
    infer_modal_profile_from_url,
    list_modal_profiles,
)
from .state_db import ProfileStore, VaultProfile, default_app_dir, make_profile_id
from .sync_engine import SyncEngine, SyncReport, TreeEntryView
from .windows_integration import (
    IS_WINDOWS,
    LocalIpcServer,
    create_modalcloud_icon_image,
    dpapi_decrypt,
    dpapi_encrypt,
    ensure_icon_file,
    is_context_menu_registered,
    is_explorer_nav_pane_registered,
    open_in_explorer,
    open_url_in_browser_profile,
    pick_free_drive_letter,
    register_context_menu,
    register_explorer_nav_pane,
    resolve_profile_rel_path,
    set_process_app_user_model_id,
    spawn_restart_process,
    unregister_context_menu,
    unregister_explorer_nav_pane,
)

DEFAULT_SERVER_URL = "https://usgoogl20266--modalcloud-web.us-east.modal.run"
CUSTOM_MODAL_OPTION = "(свой URL / без Modal CLI)"
DRIVE_LETTER_OPTIONS = ["AUTO"] + [f"{chr(c)}:" for c in range(ord("D"), ord("Z") + 1)]

POLICY_TO_LABEL = {
    "both": "Оба (ПК + Облако)",
    "cloud_only": "Только в облаке",
    "cloud_locked": "В облаке под паролем",
    "local_only": "Только на ПК",
}
LABEL_TO_POLICY = {v: k for k, v in POLICY_TO_LABEL.items()}


@dataclass(slots=True)
class VisibleTreeRow:
    """Строка отображаемого дерева папок и файлов с метаданными раскрытия."""

    entry: TreeEntryView
    depth: int
    is_expanded: bool
    has_children: bool
    subfolder_count: int
    file_count: int


def _format_dir_count(subfolders: int, files: int) -> str:
    if subfolders == 0 and files == 0:
        return "пусто"
    if subfolders > 0 and files > 0:
        return f"{subfolders} пап., {files} ф."
    if subfolders > 0:
        return f"{subfolders} пап."
    return f"{files} ф."


def _matches_tree_filter(entry: TreeEntryView, needle: str, policy_filter: str) -> bool:
    if needle and needle not in entry.rel_path.lower():
        return False
    if policy_filter == "Оба (ПК + Облако)" and entry.policy != "both":
        return False
    if policy_filter == "Только в облаке" and entry.policy != "cloud_only":
        return False
    if policy_filter == "В облаке под паролем" and entry.policy != "cloud_locked" and not entry.locked:
        return False
    if policy_filter == "Только на ПК" and entry.policy != "local_only":
        return False
    return True


def build_visible_tree_rows(
    entries: list[TreeEntryView],
    *,
    expanded_dirs: set[str],
    search_query: str = "",
    policy_filter: str = "Все",
) -> list[VisibleTreeRow]:
    """Формирует плоский список видимых строк иерархического дерева с учётом раскрытия, поиска и фильтра."""
    if not entries:
        return []

    entry_by_path = {e.rel_path: e for e in entries}
    parent_of: dict[str, str] = {}
    children_by_parent: dict[str, list[TreeEntryView]] = {}
    for entry in entries:
        parts = entry.rel_path.split("/")
        parent_key = ""
        for idx in range(len(parts) - 1, 0, -1):
            cand = "/".join(parts[:idx])
            parent_entry = entry_by_path.get(cand)
            if parent_entry is not None and parent_entry.is_dir:
                parent_key = cand
                break
        parent_of[entry.rel_path] = parent_key
        children_by_parent.setdefault(parent_key, []).append(entry)

    for child_list in children_by_parent.values():
        child_list.sort(key=lambda e: (not e.is_dir, e.name.lower(), e.rel_path.lower()))

    dir_counts: dict[str, tuple[int, int]] = {}

    def count_descendants(dir_path: str) -> tuple[int, int]:
        sub_dirs = 0
        sub_files = 0
        for child in children_by_parent.get(dir_path, ()):
            if child.is_dir:
                c_dirs, c_files = count_descendants(child.rel_path)
                dir_counts[child.rel_path] = (c_dirs, c_files)
                sub_dirs += 1 + c_dirs
                sub_files += c_files
            else:
                sub_files += 1
        return sub_dirs, sub_files

    count_descendants("")

    needle = (search_query or "").strip().lower()
    has_filter = bool(needle) or (policy_filter != "Все")

    rows: list[VisibleTreeRow] = []

    if not has_filter:
        def walk_plain(parent_key: str, depth: int) -> None:
            for child in children_by_parent.get(parent_key, ()):
                if child.is_dir:
                    sub_dirs, sub_files = dir_counts.get(child.rel_path, (0, 0))
                    has_children = bool(children_by_parent.get(child.rel_path))
                    is_expanded = has_children and (child.rel_path in expanded_dirs)
                    rows.append(
                        VisibleTreeRow(
                            entry=child,
                            depth=depth,
                            is_expanded=is_expanded,
                            has_children=has_children,
                            subfolder_count=sub_dirs,
                            file_count=sub_files,
                        )
                    )
                    if is_expanded:
                        walk_plain(child.rel_path, depth + 1)
                else:
                    rows.append(
                        VisibleTreeRow(
                            entry=child,
                            depth=depth,
                            is_expanded=False,
                            has_children=False,
                            subfolder_count=0,
                            file_count=0,
                        )
                    )

        walk_plain("", 0)
        return rows

    direct_matches: set[str] = set()
    ancestor_of_match: set[str] = set()
    for entry in entries:
        if _matches_tree_filter(entry, needle, policy_filter):
            direct_matches.add(entry.rel_path)
            cur = parent_of.get(entry.rel_path, "")
            while cur:
                if cur in ancestor_of_match:
                    break
                ancestor_of_match.add(cur)
                cur = parent_of.get(cur, "")

    if not direct_matches:
        return []

    allowed = direct_matches | ancestor_of_match
    auto_expand = ancestor_of_match if needle else (ancestor_of_match - direct_matches)

    def walk_filtered(parent_key: str, depth: int) -> None:
        for child in children_by_parent.get(parent_key, ()):
            if child.rel_path not in allowed:
                continue
            if child.is_dir:
                sub_dirs, sub_files = dir_counts.get(child.rel_path, (0, 0))
                visible_children = [
                    c for c in children_by_parent.get(child.rel_path, ()) if c.rel_path in allowed
                ]
                has_children = bool(visible_children)
                is_expanded = has_children and (
                    (child.rel_path in auto_expand) or (child.rel_path in expanded_dirs)
                )
                rows.append(
                    VisibleTreeRow(
                        entry=child,
                        depth=depth,
                        is_expanded=is_expanded,
                        has_children=has_children,
                        subfolder_count=sub_dirs,
                        file_count=sub_files,
                    )
                )
                if is_expanded:
                    walk_filtered(child.rel_path, depth + 1)
            else:
                rows.append(
                    VisibleTreeRow(
                        entry=child,
                        depth=depth,
                        is_expanded=False,
                        has_children=False,
                        subfolder_count=0,
                        file_count=0,
                    )
                )

    walk_filtered("", 0)
    return rows


def format_bytes(num: Optional[int]) -> str:
    if num is None:
        return "—"
    value = float(num)
    for unit in ("Б", "КБ", "МБ", "ГБ", "ТБ"):
        if value < 1024 or unit == "ТБ":
            return f"{int(value)} {unit}" if unit == "Б" else f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{num} Б"


def _suggest_local_dir(existing_profiles: list[VaultProfile], name_hint: str) -> str:
    """Подбирает уникальную локальную папку рядом с существующими профилями."""
    safe_name = "".join(ch if (ch.isalnum() or ch in "-_") else "_" for ch in (name_hint or "Server")).strip("_")
    if not safe_name:
        safe_name = "Server"

    base_parent = Path.home()
    if existing_profiles:
        try:
            first_parent = Path(existing_profiles[0].local_dir).resolve().parent
            if first_parent.exists():
                base_parent = first_parent
        except Exception:
            pass

    used_dirs = {str(Path(p.local_dir).resolve()).lower() for p in existing_profiles}
    candidate = base_parent / f"ModalCloud_{safe_name}"
    idx = 2
    while str(candidate.resolve()).lower() in used_dirs:
        candidate = base_parent / f"ModalCloud_{safe_name}_{idx}"
        idx += 1
    return str(candidate)


def _suggest_drive_letter(existing_profiles: list[VaultProfile]) -> str:
    """Подбирает первую свободную букву диска, не занятую системой и другими профилями."""
    reserved = {
        (p.drive_letter or "").strip().upper()
        for p in existing_profiles
        if p.drive_letter and p.drive_letter.upper() != "AUTO"
    }
    return pick_free_drive_letter("M:", exclude=reserved) or "AUTO"


class AddServerDialog(ctk.CTkToplevel):
    """Модальное окно добавления нового сервера / профиля ModalCloud."""

    def __init__(
        self,
        parent: "ModalCloudDriveApp",
        modal_profiles: list[str],
        active_modal_profile: str,
        existing_profiles: list[VaultProfile],
    ):
        super().__init__(parent)
        self.parent_app = parent
        self.existing_profiles = existing_profiles
        self.result: Optional[tuple[VaultProfile, str, bool]] = None  # (profile, password, connect_now)

        self.title("Добавить сервер хранения ModalCloud")
        self.geometry("660x580")
        self.minsize(600, 520)
        self.transient(parent)
        self.grab_set()

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)

        # Выбираем профиль по умолчанию: активный (если ещё не добавлен) или первый недобавленный.
        existing_modal_names = {
            (p.modal_profile or infer_modal_profile_from_url(p.server_url)).lower()
            for p in existing_profiles
        }
        default_modal = CUSTOM_MODAL_OPTION
        if active_modal_profile and active_modal_profile.lower() not in existing_modal_names:
            default_modal = active_modal_profile
        else:
            for mp in modal_profiles:
                if mp.lower() not in existing_modal_names:
                    default_modal = mp
                    break
            else:
                if active_modal_profile:
                    default_modal = active_modal_profile
                elif modal_profiles:
                    default_modal = modal_profiles[0]

        form = ctk.CTkFrame(self, corner_radius=10)
        form.grid(row=0, column=0, padx=14, pady=(14, 8), sticky="new")
        form.grid_columnconfigure(1, weight=1)

        # Профиль Modal
        ctk.CTkLabel(form, text="Профиль Modal (~/.modal.toml):").grid(
            row=0, column=0, padx=12, pady=(12, 6), sticky="w"
        )
        profile_values = ([CUSTOM_MODAL_OPTION] + modal_profiles) if modal_profiles else [CUSTOM_MODAL_OPTION]
        self.modal_profile_var = tk.StringVar(value=default_modal)
        self.modal_combo = ctk.CTkComboBox(
            form,
            values=profile_values,
            variable=self.modal_profile_var,
            command=self._on_modal_profile_changed,
        )
        self.modal_combo.grid(row=0, column=1, padx=6, pady=(12, 6), sticky="ew")

        self.btn_deploy = ctk.CTkButton(
            form,
            text="Развернуть на Modal",
            width=155,
            fg_color="#2563eb",
            hover_color="#1d4ed8",
            command=self._deploy_clicked,
        )
        self.btn_deploy.grid(row=0, column=2, padx=(4, 12), pady=(12, 6))

        # Имя сервера / тома
        ctk.CTkLabel(form, text="Имя сервера / тома:").grid(row=1, column=0, padx=12, pady=6, sticky="w")
        self.name_var = tk.StringVar()
        ctk.CTkEntry(form, textvariable=self.name_var).grid(row=1, column=1, columnspan=2, padx=(6, 12), pady=6, sticky="ew")

        # URL
        ctk.CTkLabel(form, text="URL сервера ModalCloud:").grid(row=2, column=0, padx=12, pady=6, sticky="w")
        self.url_var = tk.StringVar()
        ctk.CTkEntry(
            form,
            textvariable=self.url_var,
            placeholder_text="https://<профиль>--modalcloud-web.modal.run",
        ).grid(row=2, column=1, columnspan=2, padx=(6, 12), pady=6, sticky="ew")

        # Мастер-пароль
        ctk.CTkLabel(form, text="Мастер-пароль:").grid(row=3, column=0, padx=12, pady=6, sticky="w")
        self.password_var = tk.StringVar()
        self.pw_entry = ctk.CTkEntry(form, textvariable=self.password_var, show="*")
        self.pw_entry.grid(row=3, column=1, padx=6, pady=6, sticky="ew")
        self._show_pw = False
        self.btn_pw = ctk.CTkButton(form, text="Показать", width=155, command=self._toggle_pw)
        self.btn_pw.grid(row=3, column=2, padx=(4, 12), pady=6)

        self.remember_pw_var = tk.BooleanVar(value=True)
        ctk.CTkCheckBox(
            form,
            text="Запомнить пароль (Windows DPAPI)",
            variable=self.remember_pw_var,
        ).grid(row=4, column=1, columnspan=2, padx=6, pady=(0, 6), sticky="w")

        # Локальная папка
        ctk.CTkLabel(form, text="Папка на компьютере:").grid(row=5, column=0, padx=12, pady=6, sticky="w")
        self.local_dir_var = tk.StringVar()
        ctk.CTkEntry(form, textvariable=self.local_dir_var).grid(row=5, column=1, padx=6, pady=6, sticky="ew")
        ctk.CTkButton(form, text="Выбрать...", width=155, command=self._browse_dir).grid(
            row=5, column=2, padx=(4, 12), pady=6
        )

        # Буква диска
        ctk.CTkLabel(form, text="Буква диска (том):").grid(row=6, column=0, padx=12, pady=(6, 12), sticky="w")
        drive_row = ctk.CTkFrame(form, fg_color="transparent")
        drive_row.grid(row=6, column=1, columnspan=2, padx=6, pady=(6, 12), sticky="w")
        self.use_drive_var = tk.BooleanVar(value=True)
        ctk.CTkCheckBox(drive_row, text="Подшить как том:", variable=self.use_drive_var).pack(side="left", padx=(0, 8))
        self.drive_letter_var = tk.StringVar(value=_suggest_drive_letter(existing_profiles))
        ctk.CTkOptionMenu(
            drive_row,
            values=DRIVE_LETTER_OPTIONS,
            variable=self.drive_letter_var,
            width=95,
        ).pack(side="left")

        # Лог развёртывания
        log_frame = ctk.CTkFrame(self, corner_radius=10)
        log_frame.grid(row=1, column=0, padx=14, pady=(0, 8), sticky="nsew")
        log_frame.grid_columnconfigure(0, weight=1)
        log_frame.grid_rowconfigure(1, weight=1)
        ctk.CTkLabel(
            log_frame,
            text="Статус развёртывания (если профиль ещё не развёрнут, нажмите «Развернуть на Modal»):",
            font=ctk.CTkFont(size=12),
            text_color="#9ca3af",
        ).grid(row=0, column=0, padx=10, pady=(8, 4), sticky="w")
        self.deploy_log = ctk.CTkTextbox(log_frame, height=110, font=ctk.CTkFont(family="Consolas", size=11))
        self.deploy_log.grid(row=1, column=0, padx=10, pady=(0, 10), sticky="nsew")
        self.deploy_log.configure(state="disabled")

        # Кнопки внизу
        footer = ctk.CTkFrame(self, fg_color="transparent")
        footer.grid(row=2, column=0, padx=14, pady=(0, 14), sticky="ew")
        ctk.CTkButton(footer, text="Отмена", width=110, fg_color="#374151", command=self.destroy).pack(
            side="right", padx=(6, 0)
        )
        self.btn_add_connect = ctk.CTkButton(
            footer,
            text="Добавить и подключить",
            width=190,
            fg_color="#10b981",
            hover_color="#059669",
            command=lambda: self._submit(connect_now=True),
        )
        self.btn_add_connect.pack(side="right", padx=6)
        self.btn_add_only = ctk.CTkButton(
            footer,
            text="Только добавить",
            width=145,
            command=lambda: self._submit(connect_now=False),
        )
        self.btn_add_only.pack(side="right", padx=6)

        self._on_modal_profile_changed(default_modal)

    def _append_deploy_log(self, text: str) -> None:
        self.deploy_log.configure(state="normal")
        self.deploy_log.insert("end", text + "\n")
        self.deploy_log.see("end")
        self.deploy_log.configure(state="disabled")

    def _on_modal_profile_changed(self, value: str) -> None:
        val = (value or "").strip()
        if not val or val == CUSTOM_MODAL_OPTION:
            if not self.name_var.get().strip():
                self.name_var.set(f"ModalCloud {len(self.existing_profiles) + 1}")
            if not self.local_dir_var.get().strip():
                self.local_dir_var.set(_suggest_local_dir(self.existing_profiles, self.name_var.get()))
            return

        self.name_var.set(val)
        self.local_dir_var.set(_suggest_local_dir(self.existing_profiles, val))
        self.url_var.set(f"https://{val}--modalcloud-web.us-east.modal.run")

    def _toggle_pw(self) -> None:
        self._show_pw = not self._show_pw
        self.pw_entry.configure(show="" if self._show_pw else "*")
        self.btn_pw.configure(text="Скрыть" if self._show_pw else "Показать")

    def _browse_dir(self) -> None:
        chosen = filedialog.askdirectory(initialdir=self.local_dir_var.get() or str(Path.home()))
        if chosen:
            self.local_dir_var.set(str(Path(chosen)))

    def _deploy_clicked(self) -> None:
        mp = self.modal_profile_var.get().strip()
        if not mp or mp == CUSTOM_MODAL_OPTION:
            messagebox.showwarning("Развёртывание Modal", "Выберите профиль из ~/.modal.toml (например usgoogl202612).", parent=self)
            return

        self.btn_deploy.configure(state="disabled", text="Развёртывание...")
        self.btn_add_only.configure(state="disabled")
        self.btn_add_connect.configure(state="disabled")

        def work() -> None:
            try:
                url = deploy_modal_profile(
                    self.parent_app.project_root,
                    mp,
                    on_log=lambda line: self.after(0, self._append_deploy_log, line),
                )
                self.after(0, self._on_deploy_ok, mp, url)
            except Exception as exc:
                self.after(0, self._on_deploy_err, str(exc))

        threading.Thread(target=work, daemon=True).start()

    def _on_deploy_ok(self, mp: str, url: str) -> None:
        self.url_var.set(url)
        self._append_deploy_log(f"Готово! Сервер развёрнут: {url}")
        self.btn_deploy.configure(state="normal", text="Развернуть на Modal")
        self.btn_add_only.configure(state="normal")
        self.btn_add_connect.configure(state="normal")

    def _on_deploy_err(self, err: str) -> None:
        self._append_deploy_log(f"ОШИБКА: {err}")
        self.btn_deploy.configure(state="normal", text="Развернуть на Modal")
        self.btn_add_only.configure(state="normal")
        self.btn_add_connect.configure(state="normal")
        messagebox.showerror("Ошибка развёртывания", err, parent=self)

    def _submit(self, *, connect_now: bool) -> None:
        name = self.name_var.get().strip() or "ModalCloud"
        url = self.url_var.get().strip().rstrip("/")
        local_dir = self.local_dir_var.get().strip()
        password = self.password_var.get()
        mp = self.modal_profile_var.get().strip()
        if mp == CUSTOM_MODAL_OPTION:
            mp = infer_modal_profile_from_url(url)

        if not url:
            messagebox.showerror("Добавление сервера", "Укажите URL сервера ModalCloud (или нажмите «Развернуть на Modal»).", parent=self)
            return
        if not local_dir:
            messagebox.showerror("Добавление сервера", "Выберите локальную папку на компьютере.", parent=self)
            return
        if connect_now and not password:
            messagebox.showerror("Добавление сервера", "Введите мастер-пароль для подключения диска.", parent=self)
            return

        norm_local = str(Path(local_dir).resolve())
        for ex in self.existing_profiles:
            if str(Path(ex.local_dir).resolve()).lower() == norm_local.lower():
                messagebox.showerror(
                    "Конфликт папки",
                    f"Папка «{norm_local}» уже используется сервером «{ex.name}».\nВыберите отдельную папку для нового тома.",
                    parent=self,
                )
                return

        drive_letter = self.drive_letter_var.get() if self.use_drive_var.get() else ""
        if drive_letter and drive_letter != "AUTO":
            for ex in self.existing_profiles:
                if (ex.drive_letter or "").upper() == drive_letter.upper():
                    messagebox.showerror(
                        "Конфликт буквы диска",
                        f"Буква {drive_letter} уже назначена серверу «{ex.name}».\nВыберите другую свободную букву или AUTO.",
                        parent=self,
                    )
                    return

        pw_token = ""
        if self.remember_pw_var.get() and password and IS_WINDOWS:
            try:
                pw_token = dpapi_encrypt(password)
            except Exception:
                pw_token = ""

        pid = make_profile_id(url, norm_local, "")
        profile = VaultProfile(
            profile_id=pid,
            name=name,
            server_url=url,
            local_dir=norm_local,
            cloud_base="",
            drive_letter=drive_letter,
            modal_profile=mp,
            pin_explorer=True,
            status="detached",
            saved_password_dpapi=pw_token,
        )
        self.result = (profile, password, connect_now)
        self.destroy()


class _LockPasswordDialog(ctk.CTkToplevel):
    """Модальный диалог задания, снятия или ввода пароля для защищённых объектов на Modal."""

    def __init__(self, parent: "ModalCloudDriveApp", *, mode: str, target_name: str):
        super().__init__(parent)
        self.mode = mode
        self.result: Optional[tuple[str, str]] = None  # (password, action)

        titles = {
            "set": "Защитить паролем на Modal",
            "unlock": "Снять защиту паролем",
            "access": "Доступ к защищённому файлу",
        }
        descriptions = {
            "set": (
                f"«{target_name}» будет зашифрован отдельным паролем и сохранён только на Modal.\n"
                "Дерево папок и имён останется видимым, а локальная открытая копия на ПК будет удалена.\n"
                "Внимание: при утере этого пароля данные невозможно восстановить."
            ),
            "unlock": (
                f"Введите отдельный пароль, которым защищён «{target_name}»,\n"
                "чтобы расшифровать его и перевести в другой режим."
            ),
            "access": f"Введите пароль для расшифровки файла «{target_name}» с Modal.",
        }

        self.title(titles.get(mode, "Пароль"))
        self.geometry("500x310" if mode == "set" else "470x235")
        self.resizable(False, False)
        self.transient(parent)
        self.grab_set()
        self.grid_columnconfigure(0, weight=1)

        box = ctk.CTkFrame(self, corner_radius=10)
        box.grid(row=0, column=0, padx=16, pady=(16, 10), sticky="nsew")
        box.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(
            box,
            text=descriptions.get(mode, ""),
            justify="left",
            wraplength=440,
            text_color="#d1d5db",
        ).grid(row=0, column=0, columnspan=2, padx=12, pady=(12, 10), sticky="w")

        ctk.CTkLabel(box, text="Пароль:").grid(row=1, column=0, padx=12, pady=6, sticky="w")
        self.pw_var = tk.StringVar()
        self.pw_entry = ctk.CTkEntry(box, textvariable=self.pw_var, show="*")
        self.pw_entry.grid(row=1, column=1, padx=(4, 12), pady=6, sticky="ew")

        self.pw2_var = tk.StringVar()
        self.pw2_entry: Optional[ctk.CTkEntry] = None
        next_row = 2
        if mode == "set":
            ctk.CTkLabel(box, text="Повторите:").grid(row=2, column=0, padx=12, pady=6, sticky="w")
            self.pw2_entry = ctk.CTkEntry(box, textvariable=self.pw2_var, show="*")
            self.pw2_entry.grid(row=2, column=1, padx=(4, 12), pady=6, sticky="ew")
            next_row = 3

        self.show_var = tk.BooleanVar(value=False)
        ctk.CTkCheckBox(
            box,
            text="Показать пароль",
            variable=self.show_var,
            command=self._toggle_show,
        ).grid(row=next_row, column=1, padx=(4, 12), pady=(4, 10), sticky="w")

        btns = ctk.CTkFrame(self, fg_color="transparent")
        btns.grid(row=1, column=0, padx=16, pady=(0, 14), sticky="ew")
        btns.grid_columnconfigure(0, weight=1)

        ctk.CTkButton(btns, text="Отмена", fg_color="#374151", width=110, command=self._cancel).grid(
            row=0, column=1, padx=(0, 8)
        )
        if mode == "access":
            ctk.CTkButton(
                btns,
                text="Сохранить как…",
                fg_color="#1f6f50",
                width=130,
                command=lambda: self._submit("save"),
            ).grid(row=0, column=2, padx=(0, 8))
            ctk.CTkButton(
                btns,
                text="Открыть",
                fg_color="#5b21b6",
                hover_color="#6d28d9",
                width=110,
                command=lambda: self._submit("open"),
            ).grid(row=0, column=3)
        else:
            ok_text = "Зашифровать" if mode == "set" else "Продолжить"
            ctk.CTkButton(
                btns,
                text=ok_text,
                fg_color="#5b21b6" if mode == "set" else "#059669",
                hover_color="#6d28d9" if mode == "set" else "#047857",
                width=130,
                command=lambda: self._submit(mode),
            ).grid(row=0, column=2)

        self.bind("<Return>", lambda _e: self._submit("open" if mode == "access" else mode))
        self.bind("<Escape>", lambda _e: self._cancel())
        self.after(50, self.pw_entry.focus_set)

    def _toggle_show(self) -> None:
        ch = "" if self.show_var.get() else "*"
        self.pw_entry.configure(show=ch)
        if self.pw2_entry is not None:
            self.pw2_entry.configure(show=ch)

    def _submit(self, action: str) -> None:
        pw = self.pw_var.get()
        if not pw:
            messagebox.showerror("Пароль", "Введите пароль.", parent=self)
            return
        if self.mode == "set" and pw != self.pw2_var.get():
            messagebox.showerror("Пароль", "Введённые пароли не совпадают.", parent=self)
            return
        self.result = (pw, action)
        self.destroy()

    def _cancel(self) -> None:
        self.result = None
        self.destroy()


class ModalCloudDriveApp(ctk.CTk):
    """Главное окно управления ModalCloud Drive с поддержкой множества серверов и томов."""

    def __init__(self, project_root: Path, reconnect_profile_ids: Optional[list[str]] = None):
        set_process_app_user_model_id()
        super().__init__()
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("green")

        self.project_root = Path(project_root).resolve()
        self.app_dir = default_app_dir()
        self.icon_path = ensure_icon_file(self.app_dir)
        self.store = ProfileStore(self.app_dir)

        self.title("ModalCloud Drive — Проводник Windows")
        self.geometry("1220x740")
        self.minsize(1060, 620)
        try:
            self.iconbitmap(str(self.icon_path))
            self.wm_iconbitmap(default=str(self.icon_path))
        except Exception:
            pass

        self.profiles: dict[str, VaultProfile] = {}
        self.engines: dict[str, SyncEngine] = {}
        self.selected_profile_id: Optional[str] = None
        self._profile_statuses: dict[str, str] = {}
        self._profile_stats: dict[str, dict] = {}
        self._connecting_ids: set[str] = set()
        self._cached_passwords: dict[str, str] = {}
        self._sidebar_cards: dict[str, ctk.CTkFrame] = {}

        self._tray_icon = None
        self._tray_thread: Optional[threading.Thread] = None
        self._is_quitting = False
        self._tree_entries: list[TreeEntryView] = []
        self._expanded_dirs: dict[str, set[str]] = {}
        self._tree_visible_limit: int = 400
        self._tree_refresh_in_flight: bool = False
        self._tree_refresh_pending: bool = False
        self._tree_refresh_pending_force: bool = False
        self._tree_refresh_profile_id: Optional[str] = None
        self._search_debounce_job: Optional[str] = None
        self._temp_decrypted_files: list[Path] = []
        self._pending_reconnect_ids: list[str] = list(
            dict.fromkeys(str(p).strip() for p in (reconnect_profile_ids or []) if str(p).strip())
        )
        self._ui_queue: "queue.Queue[tuple[Callable[[], None], Optional[threading.Event]]]" = queue.Queue()

        self._modal_profiles, self._active_modal_profile = list_modal_profiles()

        self.ipc = LocalIpcServer(self.app_dir, self._handle_ipc)
        self.ipc.start()

        self._build_ui()
        self._load_initial_profiles()
        self._start_tray()
        self.protocol("WM_DELETE_WINDOW", self._on_window_close)
        self.after(120, self._poll_ui_queue)
        if self._pending_reconnect_ids:
            self.after(250, self._run_pending_reconnects)

    @property
    def engine(self) -> Optional[SyncEngine]:
        """Текущий выбранный в UI движок (для совместимости и удобства)."""
        if self.selected_profile_id:
            return self.engines.get(self.selected_profile_id)
        return None

    # ================= Построение UI =================

    def _build_ui(self) -> None:
        self.grid_columnconfigure(0, weight=0)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(1, weight=1)

        # ----- Верхняя панель -----
        header = ctk.CTkFrame(self, corner_radius=10)
        header.grid(row=0, column=0, columnspan=2, padx=14, pady=(12, 6), sticky="ew")
        header.grid_columnconfigure(1, weight=1)

        title_lbl = ctk.CTkLabel(
            header,
            text="ModalCloud Drive",
            font=ctk.CTkFont(size=20, weight="bold"),
        )
        title_lbl.grid(row=0, column=0, padx=(14, 10), pady=10, sticky="w")

        status_wrap = ctk.CTkFrame(header, fg_color="transparent")
        status_wrap.grid(row=0, column=1, padx=6, pady=8, sticky="w")

        self.status_var = tk.StringVar(value="Не подключено")
        self.status_badge = ctk.CTkLabel(
            status_wrap,
            textvariable=self.status_var,
            fg_color="#2a2f2b",
            corner_radius=8,
            padx=12,
            pady=4,
            font=ctk.CTkFont(size=12, weight="bold"),
        )
        self.status_badge.pack(side="left", padx=(0, 8))

        self.summary_var = tk.StringVar(value="Подключено томов: 0")
        ctk.CTkLabel(
            status_wrap,
            textvariable=self.summary_var,
            text_color="#9ca3af",
            font=ctk.CTkFont(size=12),
        ).pack(side="left")

        btn_bar = ctk.CTkFrame(header, fg_color="transparent")
        btn_bar.grid(row=0, column=2, padx=10, pady=8, sticky="e")

        self.btn_open_explorer = ctk.CTkButton(
            btn_bar, text="Открыть в Проводнике", width=165, command=self._open_explorer_clicked
        )
        self.btn_open_explorer.pack(side="left", padx=4)

        self.btn_sync_now = ctk.CTkButton(
            btn_bar, text="Синхронизировать", width=140, command=self._sync_now_clicked, state="disabled"
        )
        self.btn_sync_now.pack(side="left", padx=4)

        self.btn_connect_toggle = ctk.CTkButton(
            btn_bar,
            text="Подключить диск",
            width=185,
            fg_color="#10b981",
            hover_color="#059669",
            command=self._toggle_connection_clicked,
        )
        self.btn_connect_toggle.pack(side="left", padx=4)

        self.btn_restart = ctk.CTkButton(
            btn_bar,
            text="Перезагрузить",
            width=125,
            fg_color="#374151",
            hover_color="#4b5563",
            command=self._restart_app,
        )
        self.btn_restart.pack(side="left", padx=4)

        # ----- Левая боковая панель серверов/томов -----
        sidebar = ctk.CTkFrame(self, width=265, corner_radius=10)
        sidebar.grid(row=1, column=0, padx=(14, 6), pady=(4, 12), sticky="nsw")
        sidebar.grid_propagate(False)
        sidebar.grid_columnconfigure(0, weight=1)
        sidebar.grid_rowconfigure(2, weight=1)

        ctk.CTkLabel(
            sidebar,
            text="Серверы и тома",
            font=ctk.CTkFont(size=15, weight="bold"),
        ).grid(row=0, column=0, padx=12, pady=(12, 6), sticky="w")

        ctk.CTkButton(
            sidebar,
            text="+ Добавить сервер",
            fg_color="#10b981",
            hover_color="#059669",
            command=self._open_add_server_dialog,
        ).grid(row=1, column=0, padx=10, pady=(0, 8), sticky="ew")

        self.profiles_scroll = ctk.CTkScrollableFrame(sidebar, corner_radius=8)
        self.profiles_scroll.grid(row=2, column=0, padx=8, pady=(0, 8), sticky="nsew")
        self.profiles_scroll.grid_columnconfigure(0, weight=1)

        side_actions = ctk.CTkFrame(sidebar, fg_color="transparent")
        side_actions.grid(row=3, column=0, padx=10, pady=(0, 10), sticky="ew")
        side_actions.grid_columnconfigure(0, weight=1)
        side_actions.grid_columnconfigure(1, weight=1)

        ctk.CTkButton(
            side_actions,
            text="Подключить все",
            height=30,
            fg_color="#1f6f50",
            hover_color="#16573d",
            command=self._connect_all_clicked,
        ).grid(row=0, column=0, padx=(0, 4), pady=(0, 6), sticky="ew")

        ctk.CTkButton(
            side_actions,
            text="Отсоединить все",
            height=30,
            fg_color="#78350f",
            hover_color="#92400e",
            command=self._detach_all_clicked,
        ).grid(row=0, column=1, padx=(4, 0), pady=(0, 6), sticky="ew")

        self.btn_delete_profile = ctk.CTkButton(
            side_actions,
            text="Удалить выбранный сервер",
            height=28,
            fg_color="#374151",
            hover_color="#7f1d1d",
            command=self._delete_selected_profile_clicked,
        )
        self.btn_delete_profile.grid(row=1, column=0, columnspan=2, sticky="ew")

        # ----- Правая область: вкладки -----
        self.tabs = ctk.CTkTabview(self)
        self.tabs.grid(row=1, column=1, padx=(6, 14), pady=(4, 12), sticky="nsew")

        self.tab_connect = self.tabs.add("Диск и подключение")
        self.tab_files = self.tabs.add("Файлы и размещение")
        self.tab_settings = self.tabs.add("Журнал и настройки")

        self._build_connect_tab()
        self._build_files_tab()
        self._build_settings_tab()

    def _build_connect_tab(self) -> None:
        tab = self.tab_connect
        tab.grid_columnconfigure(0, weight=1)

        form = ctk.CTkFrame(tab, corner_radius=10)
        form.grid(row=0, column=0, padx=10, pady=10, sticky="new")
        form.grid_columnconfigure(1, weight=1)

        # Имя сервера / тома
        ctk.CTkLabel(form, text="Имя сервера / тома:").grid(row=0, column=0, padx=14, pady=(12, 5), sticky="w")
        self.profile_name_var = tk.StringVar(value="ModalCloud")
        self.profile_name_entry = ctk.CTkEntry(form, textvariable=self.profile_name_var)
        self.profile_name_entry.grid(row=0, column=1, columnspan=2, padx=(6, 14), pady=(12, 5), sticky="ew")

        # Профиль Modal + кнопка деплоя
        ctk.CTkLabel(form, text="Профиль Modal:").grid(row=1, column=0, padx=14, pady=5, sticky="w")
        mp_values = ([CUSTOM_MODAL_OPTION] + self._modal_profiles) if self._modal_profiles else [CUSTOM_MODAL_OPTION]
        self.modal_profile_var = tk.StringVar(value=CUSTOM_MODAL_OPTION)
        self.modal_profile_combo = ctk.CTkComboBox(form, values=mp_values, variable=self.modal_profile_var)
        self.modal_profile_combo.grid(row=1, column=1, padx=(6, 6), pady=5, sticky="ew")
        self.btn_deploy_selected = ctk.CTkButton(
            form,
            text="Развернуть на Modal",
            width=155,
            fg_color="#2563eb",
            hover_color="#1d4ed8",
            command=self._deploy_selected_modal_clicked,
        )
        self.btn_deploy_selected.grid(row=1, column=2, padx=(0, 14), pady=5)

        # URL
        ctk.CTkLabel(form, text="URL сервера ModalCloud:").grid(row=2, column=0, padx=14, pady=5, sticky="w")
        self.url_var = tk.StringVar(value=DEFAULT_SERVER_URL)
        self.url_entry = ctk.CTkEntry(form, textvariable=self.url_var)
        self.url_entry.grid(row=2, column=1, columnspan=2, padx=(6, 14), pady=5, sticky="ew")

        # Мастер-пароль
        ctk.CTkLabel(form, text="Мастер-пароль:").grid(row=3, column=0, padx=14, pady=5, sticky="w")
        self.password_var = tk.StringVar()
        self.password_entry = ctk.CTkEntry(form, textvariable=self.password_var, show="*")
        self.password_entry.grid(row=3, column=1, padx=(6, 6), pady=5, sticky="ew")

        self._show_pw = False
        self.btn_show_pw = ctk.CTkButton(form, text="Показать", width=155, command=self._toggle_show_password)
        self.btn_show_pw.grid(row=3, column=2, padx=(0, 14), pady=5)

        self.remember_pw_var = tk.BooleanVar(value=True)
        ctk.CTkCheckBox(
            form,
            text="Запомнить пароль (шифруется Windows DPAPI под вашу учётную запись)",
            variable=self.remember_pw_var,
        ).grid(row=4, column=1, columnspan=2, padx=6, pady=(2, 6), sticky="w")

        # Локальная папка
        ctk.CTkLabel(form, text="Папка на компьютере:").grid(row=5, column=0, padx=14, pady=5, sticky="w")
        self.local_dir_var = tk.StringVar(value=str(Path.home() / "ModalCloud"))
        self.local_dir_entry = ctk.CTkEntry(form, textvariable=self.local_dir_var)
        self.local_dir_entry.grid(row=5, column=1, padx=(6, 6), pady=5, sticky="ew")
        self.btn_browse_dir = ctk.CTkButton(form, text="Выбрать...", width=155, command=self._browse_local_dir)
        self.btn_browse_dir.grid(row=5, column=2, padx=(0, 14), pady=5)

        # Облачный базовый каталог
        ctk.CTkLabel(form, text="Папка в облаке (пусто = корень):").grid(row=6, column=0, padx=14, pady=5, sticky="w")
        self.cloud_base_var = tk.StringVar(value="")
        self.cloud_base_entry = ctk.CTkEntry(
            form, textvariable=self.cloud_base_var, placeholder_text="Оставьте пустым для всего диска ModalCloud"
        )
        self.cloud_base_entry.grid(row=6, column=1, columnspan=2, padx=(6, 14), pady=5, sticky="ew")

        # Буква диска в Проводнике
        drive_row = ctk.CTkFrame(form, fg_color="transparent")
        drive_row.grid(row=7, column=1, columnspan=2, padx=6, pady=(6, 10), sticky="ew")
        self.use_drive_letter_var = tk.BooleanVar(value=True)
        self.chk_drive_letter = ctk.CTkCheckBox(
            drive_row,
            text="Подключить в «Этот компьютер» как диск:",
            variable=self.use_drive_letter_var,
        )
        self.chk_drive_letter.pack(side="left", padx=(0, 10))
        self.drive_letter_var = tk.StringVar(value="M:")
        self.drive_letter_menu = ctk.CTkOptionMenu(
            drive_row,
            values=DRIVE_LETTER_OPTIONS,
            variable=self.drive_letter_var,
            width=95,
        )
        self.drive_letter_menu.pack(side="left")

        ctk.CTkButton(
            drive_row,
            text="Сохранить профиль",
            width=155,
            fg_color="#374151",
            command=self._save_settings_clicked,
        ).pack(side="right", padx=(8, 8))

        # Интеграция с Проводником Windows
        explorer_box = ctk.CTkFrame(tab, corner_radius=10)
        explorer_box.grid(row=1, column=0, padx=10, pady=(4, 10), sticky="new")
        explorer_box.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            explorer_box,
            text="Интеграция с Проводником Windows",
            font=ctk.CTkFont(size=14, weight="bold"),
        ).grid(row=0, column=0, padx=14, pady=(10, 4), sticky="w")

        exp_btns = ctk.CTkFrame(explorer_box, fg_color="transparent")
        exp_btns.grid(row=1, column=0, padx=14, pady=(4, 12), sticky="ew")

        self.btn_nav_pane = ctk.CTkButton(exp_btns, text="", width=270, command=self._toggle_nav_pane)
        self.btn_nav_pane.pack(side="left", padx=(0, 10))

        self.btn_ctx_menu = ctk.CTkButton(exp_btns, text="", width=290, command=self._toggle_context_menu)
        self.btn_ctx_menu.pack(side="left", padx=(0, 10))
        self._refresh_windows_reg_buttons()

        # Инфо-карточка и прогресс
        info_box = ctk.CTkFrame(tab, corner_radius=10)
        info_box.grid(row=2, column=0, padx=10, pady=(0, 10), sticky="ew")
        info_box.grid_columnconfigure(0, weight=1)

        self.quota_var = tk.StringVar(value="Хранилище Modal: подключите диск для проверки квоты.")
        ctk.CTkLabel(info_box, textvariable=self.quota_var, anchor="w").grid(
            row=0, column=0, padx=14, pady=(10, 4), sticky="ew"
        )

        self.detach_info_var = tk.StringVar(
            value="Можно одновременно подшить несколько серверов под разными буквами дисков (M:, N:, O: ...). "
                  "При временном отсоединении файлы сохраняются на Modal и в локальной папке."
        )
        ctk.CTkLabel(info_box, textvariable=self.detach_info_var, anchor="w", text_color="#a3b3a6", wraplength=820).grid(
            row=1, column=0, padx=14, pady=(0, 8), sticky="ew"
        )

        self.progress_label_var = tk.StringVar(value="")
        ctk.CTkLabel(info_box, textvariable=self.progress_label_var, anchor="w", font=ctk.CTkFont(size=12)).grid(
            row=2, column=0, padx=14, pady=(2, 2), sticky="ew"
        )
        self.progress_bar = ctk.CTkProgressBar(info_box)
        self.progress_bar.set(0)
        self.progress_bar.grid(row=3, column=0, padx=14, pady=(0, 12), sticky="ew")

    def _build_files_tab(self) -> None:
        tab = self.tab_files
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(1, weight=1)

        toolbar = ctk.CTkFrame(tab, corner_radius=8)
        toolbar.grid(row=0, column=0, padx=8, pady=(8, 4), sticky="ew")
        toolbar.grid_columnconfigure(0, weight=1)

        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *_: self._schedule_search_render())
        ctk.CTkEntry(
            toolbar, textvariable=self.search_var, placeholder_text="Поиск файла или папки..."
        ).grid(row=0, column=0, padx=(10, 6), pady=8, sticky="ew")

        self.filter_var = tk.StringVar(value="Все")
        ctk.CTkOptionMenu(
            toolbar,
            values=["Все", "Оба (ПК + Облако)", "Только в облаке", "В облаке под паролем", "Только на ПК"],
            variable=self.filter_var,
            command=lambda *_: self._render_tree(reset_scroll=True),
            width=185,
        ).grid(row=0, column=1, padx=4, pady=8)

        ctk.CTkButton(toolbar, text="Развернуть", width=95, command=self._expand_all_dirs).grid(
            row=0, column=2, padx=4, pady=8
        )
        ctk.CTkButton(toolbar, text="Свернуть", width=85, command=self._collapse_all_dirs).grid(
            row=0, column=3, padx=4, pady=8
        )
        ctk.CTkButton(
            toolbar,
            text="Обновить дерево",
            width=130,
            command=lambda: self._refresh_tree_async(force=True),
        ).grid(row=0, column=4, padx=(4, 10), pady=8)

        self.tree_scroll = ctk.CTkScrollableFrame(tab, corner_radius=8)
        self.tree_scroll.grid(row=1, column=0, padx=8, pady=(4, 8), sticky="nsew")
        self.tree_scroll.grid_columnconfigure(0, weight=1)

        hint = ctk.CTkLabel(
            tab,
            text="Здесь можно в один клик оставить файл или папку в обоих местах, только в облаке Modal, "
                 "в облаке под отдельным паролем (дерево видно, содержимое зашифровано) или только на ПК.",
            text_color="#9ca3af",
            font=ctk.CTkFont(size=12),
        )
        hint.grid(row=2, column=0, padx=12, pady=(0, 6), sticky="w")

    def _build_settings_tab(self) -> None:
        tab = self.tab_settings
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(1, weight=1)

        cfg_frame = ctk.CTkFrame(tab, corner_radius=10)
        cfg_frame.grid(row=0, column=0, padx=8, pady=(8, 6), sticky="ew")
        cfg_frame.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(cfg_frame, text="Интервал проверки облака (сек, 0 = вручную):").grid(
            row=0, column=0, padx=12, pady=(10, 4), sticky="w"
        )
        self.poll_var = tk.StringVar(value="15")
        ctk.CTkEntry(cfg_frame, textvariable=self.poll_var, width=80).grid(row=0, column=1, padx=6, pady=(10, 4), sticky="w")

        self.trash_cloud_var = tk.BooleanVar(value=True)
        ctk.CTkCheckBox(
            cfg_frame,
            text="При удалении в облаке (или переводе в «Только на ПК») перемещать в корзину Modal",
            variable=self.trash_cloud_var,
        ).grid(row=1, column=0, columnspan=2, padx=12, pady=4, sticky="w")

        self.trash_local_var = tk.BooleanVar(value=True)
        ctk.CTkCheckBox(
            cfg_frame,
            text="При удалении с ПК (из-за удаления в облаке) отправлять в Корзину Windows",
            variable=self.trash_local_var,
        ).grid(row=2, column=0, columnspan=2, padx=12, pady=4, sticky="w")

        self.clear_pw_detach_var = tk.BooleanVar(value=False)
        ctk.CTkCheckBox(
            cfg_frame,
            text="Забывать сохранённый пароль при временном отсоединении (повышенная безопасность)",
            variable=self.clear_pw_detach_var,
        ).grid(row=3, column=0, columnspan=2, padx=12, pady=(4, 10), sticky="w")

        ctk.CTkButton(cfg_frame, text="Сохранить настройки", width=170, command=self._save_settings_clicked).grid(
            row=0, column=2, rowspan=2, padx=12, pady=10, sticky="e"
        )

        self.log_box = ctk.CTkTextbox(tab, wrap="word", font=ctk.CTkFont(family="Consolas", size=12))
        self.log_box.grid(row=1, column=0, padx=8, pady=(4, 8), sticky="nsew")
        self.log_box.configure(state="disabled")

    # ================= Управление списком профилей и движков =================

    def _ensure_engine(self, profile: VaultProfile) -> SyncEngine:
        pid = profile.profile_id
        eng = self.engines.get(pid)
        if eng is not None:
            eng.profile = profile
            return eng

        eng = SyncEngine(
            profile,
            self.store,
            on_log=lambda msg, p=pid: self.after(0, self._on_engine_log, p, msg),
            on_status=lambda txt, p=pid: self.after(0, self._on_engine_status, p, txt),
            on_progress=lambda lbl, d, t, p=pid: self.after(0, self._on_engine_progress, p, lbl, d, t),
            on_sync_done=lambda rep, p=pid: self.after(0, self._on_sync_completed, p, rep),
        )
        self.engines[pid] = eng
        return eng

    def _load_initial_profiles(self) -> None:
        loaded = self.store.list_profiles()
        for prof in loaded:
            if not prof.modal_profile:
                inferred = infer_modal_profile_from_url(prof.server_url)
                if inferred:
                    prof.modal_profile = inferred
            if not prof.name or prof.name == "ModalCloud":
                if prof.modal_profile:
                    prof.name = prof.modal_profile
            self.profiles[prof.profile_id] = prof
            self._profile_statuses[prof.profile_id] = "Отсоединён"
            self._ensure_engine(prof)

        active = self.store.get_active_profile()
        if active and active.profile_id in self.profiles:
            self._select_profile(active.profile_id)
        elif self.profiles:
            self._select_profile(next(iter(self.profiles)))
        else:
            self._render_sidebar()
            self._update_summary_header()

    def _select_profile(self, profile_id: str) -> None:
        prof = self.profiles.get(profile_id)
        if not prof:
            return
        self.selected_profile_id = profile_id
        self.store.set_active_profile(profile_id)

        self.profile_name_var.set(prof.name or "ModalCloud")
        mp = prof.modal_profile or infer_modal_profile_from_url(prof.server_url)
        self.modal_profile_var.set(mp if mp else CUSTOM_MODAL_OPTION)
        self.url_var.set(prof.server_url)
        self.local_dir_var.set(prof.local_dir)
        self.cloud_base_var.set(prof.cloud_base)
        self.use_drive_letter_var.set(bool(prof.drive_letter))
        self.drive_letter_var.set(prof.drive_letter if prof.drive_letter else "M:")
        self.poll_var.set(str(prof.poll_interval_sec))
        self.trash_cloud_var.set(prof.trash_on_cloud_delete)
        self.trash_local_var.set(prof.trash_on_local_delete)
        self.clear_pw_detach_var.set(prof.clear_saved_password_on_detach)

        pw = self._cached_passwords.get(profile_id, "")
        if not pw and prof.saved_password_dpapi:
            try:
                pw = dpapi_decrypt(prof.saved_password_dpapi)
                self._cached_passwords[profile_id] = pw
            except Exception:
                pw = ""
        self.password_var.set(pw)
        self.remember_pw_var.set(bool(prof.saved_password_dpapi) or not pw)

        self._sync_ui_for_selected_profile()
        if set(self._sidebar_cards.keys()) == set(self.profiles.keys()):
            self._update_sidebar_selection()
        else:
            self._render_sidebar()
        self._tree_entries = []
        self._tree_visible_limit = 400
        self._refresh_tree_async(force=True)

    def _sync_ui_for_selected_profile(self) -> None:
        pid = self.selected_profile_id
        eng = self.engines.get(pid) if pid else None
        prof = self.profiles.get(pid) if pid else None
        is_conn = bool(eng and eng.is_connected)
        is_busy = bool(pid and pid in self._connecting_ids)

        if is_busy:
            self.btn_connect_toggle.configure(state="disabled", text="Подключение...")
            self.btn_sync_now.configure(state="disabled")
            self._set_inputs_enabled(False)
        elif is_conn:
            self.btn_connect_toggle.configure(
                state="normal",
                text="Отсоединить диск (временно)",
                fg_color="#b45309",
                hover_color="#92400e",
            )
            self.btn_sync_now.configure(state="normal")
            self._set_inputs_enabled(False)
        else:
            self.btn_connect_toggle.configure(
                state="normal",
                text="Подключить диск",
                fg_color="#10b981",
                hover_color="#059669",
            )
            self.btn_sync_now.configure(state="disabled")
            self._set_inputs_enabled(True)

        status_txt = self._profile_statuses.get(pid, "Не подключено") if pid else "Не подключено"
        self._set_status_badge(status_txt)

        stats = self._profile_stats.get(pid) if pid else None
        if stats:
            used = format_bytes(stats.get("used_bytes"))
            quota = format_bytes(stats.get("quota_bytes"))
            pct = stats.get("percent", 0)
            self.quota_var.set(
                f"Хранилище Modal ({prof.name if prof else ''}): занято {used} из {quota} ({pct}%) | "
                f"Файлов в облаке: {stats.get('file_count', 0)}"
            )
        else:
            self.quota_var.set("Хранилище Modal: подключите диск для проверки квоты.")

        if prof and eng:
            self._update_detach_banner(prof, eng)
        self._update_summary_header()

    def _update_sidebar_selection(self) -> None:
        """Обновляет подсветку выбранной карточки без пересоздания виджетов (чтобы работал двойной клик)."""
        for pid, card in list(self._sidebar_cards.items()):
            if not card.winfo_exists():
                continue
            is_selected = pid == self.selected_profile_id
            card.configure(
                fg_color="#1e3a2f" if is_selected else "#181d1a",
                border_color="#10b981" if is_selected else "#2a312d",
            )

    def _on_sidebar_card_click(self, profile_id: str) -> None:
        if profile_id != self.selected_profile_id:
            self._select_profile(profile_id)

    def _open_modal_storage_in_browser(self, profile_id: str) -> None:
        prof = self.profiles.get(profile_id)
        if not prof:
            return
        modal_profile = (
            prof.modal_profile
            or infer_modal_profile_from_url(prof.server_url)
            or prof.name
            or ""
        ).strip()
        url = build_modal_storage_url(modal_profile, prof.cloud_base)
        if not url:
            messagebox.showwarning(
                "Открытие в браузере",
                f"Не удалось определить профиль Modal для «{prof.name}».",
                parent=self,
            )
            return

        ok, msg = open_url_in_browser_profile(url, modal_profile)
        self._append_log(f"[{prof.name}] {msg}")
        if not ok:
            messagebox.showerror("Открытие в браузере", msg, parent=self)

    def _render_sidebar(self) -> None:
        self._sidebar_cards.clear()
        for w in self.profiles_scroll.winfo_children():
            w.destroy()

        if not self.profiles:
            ctk.CTkLabel(
                self.profiles_scroll,
                text="Нет добавленных серверов.\nНажмите «+ Добавить сервер».",
                text_color="#9ca3af",
                justify="center",
            ).grid(row=0, column=0, padx=10, pady=24)
            return

        for idx, (pid, prof) in enumerate(self.profiles.items()):
            eng = self.engines.get(pid)
            is_selected = pid == self.selected_profile_id
            is_conn = bool(eng and eng.is_connected)
            is_busy = pid in self._connecting_ids

            bg = "#1e3a2f" if is_selected else "#181d1a"
            border = "#10b981" if is_selected else "#2a312d"
            card = ctk.CTkFrame(
                self.profiles_scroll,
                fg_color=bg,
                border_width=1,
                border_color=border,
                corner_radius=8,
                cursor="hand2",
            )
            card.grid(row=idx, column=0, padx=3, pady=3, sticky="ew")
            card.grid_columnconfigure(1, weight=1)
            self._sidebar_cards[pid] = card

            if is_busy:
                dot_color = "#38bdf8"
                state_short = "Подключение..."
            elif is_conn:
                dot_color = "#10b981"
                drv = eng.mounted_drive if eng and eng.mounted_drive else (prof.drive_letter or "папка")
                state_short = f"Подключён • {drv}"
            else:
                dot_color = "#f59e0b" if "Ошибка" not in self._profile_statuses.get(pid, "") else "#ef4444"
                drv = prof.drive_letter or "без буквы"
                state_short = f"Отсоединён • {drv}"

            dot = ctk.CTkLabel(
                card, text="●", text_color=dot_color, font=ctk.CTkFont(size=14), width=18, cursor="hand2"
            )
            dot.grid(row=0, column=0, rowspan=2, padx=(8, 4), pady=6, sticky="n")

            title = prof.name or prof.modal_profile or "ModalCloud"
            lbl_name = ctk.CTkLabel(
                card,
                text=title,
                anchor="w",
                font=ctk.CTkFont(size=13, weight="bold"),
                cursor="hand2",
            )
            lbl_name.grid(row=0, column=1, padx=(2, 8), pady=(6, 0), sticky="ew")

            lbl_sub = ctk.CTkLabel(
                card,
                text=state_short,
                anchor="w",
                text_color="#9ca3af",
                font=ctk.CTkFont(size=11),
                cursor="hand2",
            )
            lbl_sub.grid(row=1, column=1, padx=(2, 8), pady=(0, 6), sticky="ew")

            for widget in (card, dot, lbl_name, lbl_sub):
                widget.bind("<Button-1>", lambda _e, target_pid=pid: self._on_sidebar_card_click(target_pid))
                widget.bind(
                    "<Double-Button-1>",
                    lambda _e, target_pid=pid: self._open_modal_storage_in_browser(target_pid),
                )

    def _update_summary_header(self) -> None:
        mounted = []
        connected_count = 0
        for pid, eng in self.engines.items():
            if eng.is_connected:
                connected_count += 1
                prof = self.profiles.get(pid)
                label = eng.mounted_drive or (prof.name if prof else pid[:6])
                mounted.append(label)
        if connected_count:
            self.summary_var.set(f"Подключено томов: {connected_count} ({', '.join(mounted)})")
        else:
            self.summary_var.set(f"Серверов: {len(self.profiles)} • Подключено томов: 0")

    # ================= Добавление, редактирование и удаление профилей =================

    def _open_add_server_dialog(self) -> None:
        self._modal_profiles, self._active_modal_profile = list_modal_profiles()
        dlg = AddServerDialog(
            self,
            self._modal_profiles,
            self._active_modal_profile,
            list(self.profiles.values()),
        )
        self.wait_window(dlg)
        if not dlg.result:
            return

        profile, password, connect_now = dlg.result
        self.store.upsert_profile(profile, set_active=True)
        self.profiles[profile.profile_id] = profile
        self._profile_statuses[profile.profile_id] = "Отсоединён"
        if password:
            self._cached_passwords[profile.profile_id] = password
        self._ensure_engine(profile)
        self._select_profile(profile.profile_id)
        self._append_log(f"Добавлен сервер «{profile.name}» ({profile.server_url}, том {profile.drive_letter or 'без буквы'}).")

        if connect_now:
            self._connect_profile_async(profile.profile_id, password)

    def _delete_selected_profile_clicked(self) -> None:
        pid = self.selected_profile_id
        if not pid or pid not in self.profiles:
            return
        prof = self.profiles[pid]
        eng = self.engines.get(pid)
        if eng and eng.is_connected:
            messagebox.showwarning(
                "Удаление сервера",
                f"Сначала отсоедините диск «{prof.name}», затем его можно удалить из списка.",
            )
            return

        ok = messagebox.askyesno(
            "Удалить сервер из списка",
            f"Удалить профиль «{prof.name}» ({prof.server_url}) из списка ModalCloud Drive?\n\n"
            "Файлы на компьютере и в облаке Modal НЕ будут удалены.",
        )
        if not ok:
            return

        if eng:
            try:
                eng.close()
            except Exception:
                pass
            self.engines.pop(pid, None)
        self.profiles.pop(pid, None)
        self._profile_statuses.pop(pid, None)
        self._profile_stats.pop(pid, None)
        self._cached_passwords.pop(pid, None)
        self._expanded_dirs.pop(pid, None)
        self.store.remove_profile(pid, delete_db=False)
        self._append_log(f"Профиль «{prof.name}» удалён из списка.")

        if self.profiles:
            self._select_profile(next(iter(self.profiles)))
        else:
            self.selected_profile_id = None
            self._render_sidebar()
            self._sync_ui_for_selected_profile()

    def _build_profile_from_form(self) -> VaultProfile:
        name = self.profile_name_var.get().strip() or "ModalCloud"
        url = self.url_var.get().strip().rstrip("/")
        local_dir = self.local_dir_var.get().strip()
        cloud_base = normalize_rel_path(self.cloud_base_var.get())
        mp = self.modal_profile_var.get().strip()
        if mp == CUSTOM_MODAL_OPTION:
            mp = infer_modal_profile_from_url(url)

        if not url:
            raise ValueError("Укажите URL сервера ModalCloud.")
        if not local_dir:
            raise ValueError("Выберите папку на компьютере.")

        norm_dir = str(Path(local_dir).resolve())
        pid = make_profile_id(url, norm_dir, cloud_base)
        existing = self.profiles.get(pid) or self.store.get_profile(pid)

        drive_letter = self.drive_letter_var.get() if self.use_drive_letter_var.get() else ""
        pw_token = ""
        if self.remember_pw_var.get() and self.password_var.get() and IS_WINDOWS:
            try:
                pw_token = dpapi_encrypt(self.password_var.get())
            except Exception:
                pw_token = ""

        try:
            poll_sec = max(0, int(self.poll_var.get().strip() or "15"))
        except ValueError:
            poll_sec = 15

        return VaultProfile(
            profile_id=pid,
            name=name,
            server_url=url,
            local_dir=norm_dir,
            cloud_base=cloud_base,
            drive_letter=drive_letter,
            modal_profile=mp,
            pin_explorer=True,
            trash_on_cloud_delete=self.trash_cloud_var.get(),
            trash_on_local_delete=self.trash_local_var.get(),
            clear_saved_password_on_detach=self.clear_pw_detach_var.get(),
            poll_interval_sec=poll_sec,
            status=existing.status if existing else "detached",
            saved_password_dpapi=pw_token,
            last_connected_at=existing.last_connected_at if existing else 0,
            last_detached_at=existing.last_detached_at if existing else 0,
        )

    def _save_form_to_selected_profile(self) -> VaultProfile:
        old_pid = self.selected_profile_id
        profile = self._build_profile_from_form()

        # Если пользователь отредактировал URL/папку у отсоединённого профиля, заменяем старую запись.
        if old_pid and old_pid != profile.profile_id:
            old_eng = self.engines.get(old_pid)
            if old_eng and not old_eng.is_connected:
                old_eng.close()
                self.engines.pop(old_pid, None)
                self.profiles.pop(old_pid, None)
                self.store.remove_profile(old_pid, delete_db=False)

        self.store.upsert_profile(profile, set_active=True)
        self.profiles[profile.profile_id] = profile
        self.selected_profile_id = profile.profile_id
        self._ensure_engine(profile)
        self._render_sidebar()
        return profile

    def _deploy_selected_modal_clicked(self) -> None:
        mp = self.modal_profile_var.get().strip()
        if not mp or mp == CUSTOM_MODAL_OPTION:
            messagebox.showwarning("Развёртывание Modal", "Выберите профиль Modal в выпадающем списке.")
            return

        self.btn_deploy_selected.configure(state="disabled", text="Развёртывание...")
        self._append_log(f"[{mp}] Запуск modal deploy modal_app.py...")

        def work() -> None:
            try:
                url = deploy_modal_profile(
                    self.project_root,
                    mp,
                    on_log=lambda line: self.after(0, self._append_log, f"[{mp}] {line}"),
                )
                self.after(0, self._on_inline_deploy_ok, mp, url)
            except Exception as exc:
                self.after(0, self._on_inline_deploy_err, mp, str(exc))

        threading.Thread(target=work, daemon=True).start()

    def _on_inline_deploy_ok(self, mp: str, url: str) -> None:
        self.btn_deploy_selected.configure(state="normal", text="Развернуть на Modal")
        self.url_var.set(url)
        self._append_log(f"[{mp}] Сервер развёрнут: {url}")
        messagebox.showinfo("ModalCloud", f"Сервер успешно развёрнут на профиле «{mp}»:\n{url}")

    def _on_inline_deploy_err(self, mp: str, err: str) -> None:
        self.btn_deploy_selected.configure(state="normal", text="Развернуть на Modal")
        self._append_log(f"[{mp}] Ошибка деплоя: {err}")
        messagebox.showerror("Ошибка развёртывания", err)

    # ================= Подключение / Отсоединение (одновременно множество томов) =================

    def _validate_before_connect(self, profile: VaultProfile) -> Optional[str]:
        norm_dir = str(Path(profile.local_dir).resolve()).lower()
        want_drive = (profile.drive_letter or "").strip().upper()
        for other_id, other_eng in self.engines.items():
            if other_id == profile.profile_id or not other_eng.is_connected:
                continue
            other_prof = self.profiles.get(other_id)
            other_name = other_prof.name if other_prof else other_id
            if str(other_eng.local_root).lower() == norm_dir:
                return f"Папка «{profile.local_dir}» уже подключена к серверу «{other_name}»."
            other_drive = (other_eng.mounted_drive or (other_prof.drive_letter if other_prof else "")).upper()
            if want_drive and want_drive != "AUTO" and other_drive == want_drive:
                return (
                    f"Буква диска {want_drive} уже занята подключённым томом «{other_name}».\n"
                    "Выберите другую свободную букву (например N:, O:, P:) или AUTO."
                )
        return None

    def _toggle_connection_clicked(self) -> None:
        pid = self.selected_profile_id
        eng = self.engines.get(pid) if pid else None
        if eng and eng.is_connected:
            self._detach_profile_async(pid)  # type: ignore[arg-type]
            return

        try:
            profile = self._save_form_to_selected_profile()
        except ValueError as exc:
            messagebox.showerror("ModalCloud Drive", str(exc))
            return

        password = self.password_var.get()
        if not password:
            messagebox.showerror("ModalCloud Drive", "Введите мастер-пароль для подключения диска.")
            return
        self._cached_passwords[profile.profile_id] = password
        self._connect_profile_async(profile.profile_id, password)

    def _connect_profile_async(self, profile_id: str, password: str) -> None:
        profile = self.profiles.get(profile_id)
        if not profile:
            return
        if profile_id in self._connecting_ids:
            return

        err_msg = self._validate_before_connect(profile)
        if err_msg:
            messagebox.showerror("Конфликт подключения", err_msg)
            return

        eng = self._ensure_engine(profile)
        if eng.is_connected:
            return

        self._connecting_ids.add(profile_id)
        self._profile_statuses[profile_id] = "Подключение..."
        self._render_sidebar()
        if self.selected_profile_id == profile_id:
            self._sync_ui_for_selected_profile()

        def work() -> None:
            try:
                report = eng.connect(password, start_background=True, run_initial_sync=True)
                stats = None
                try:
                    stats = eng.client.get_stats()
                except Exception:
                    pass
                self.after(0, self._on_connected_ui, profile_id, report, stats)
            except ModalApiError as exc:
                if exc.status_code == 409 and "не инициализировано" in str(exc).lower():
                    self.after(0, self._offer_initialize_vault, profile_id, password)
                else:
                    self.after(0, self._on_connect_failed_ui, profile_id, str(exc))
            except Exception as exc:
                self.after(0, self._on_connect_failed_ui, profile_id, str(exc))

        threading.Thread(target=work, daemon=True).start()

    def _offer_initialize_vault(self, profile_id: str, password: str) -> None:
        self._connecting_ids.discard(profile_id)
        profile = self.profiles.get(profile_id)
        if not profile:
            return
        self._profile_statuses[profile_id] = "Требуется инициализация"
        self._render_sidebar()
        if self.selected_profile_id == profile_id:
            self._sync_ui_for_selected_profile()

        ok = messagebox.askyesno(
            "Инициализация нового хранилища",
            f"Хранилище на сервере «{profile.name}» ещё не инициализировано.\n\n"
            "Инициализировать его сейчас с введённым мастер-паролем?",
        )
        if not ok:
            return

        self._connecting_ids.add(profile_id)
        self._profile_statuses[profile_id] = "Инициализация..."
        self._render_sidebar()
        if self.selected_profile_id == profile_id:
            self._sync_ui_for_selected_profile()

        def fetch_and_init() -> None:
            code = None
            mp = profile.modal_profile or infer_modal_profile_from_url(profile.server_url)
            if mp:
                self.after(0, self._append_log, f"[{profile.name}] Получаю setup-код из Modal Volume ({mp})...")
                code = fetch_setup_code_from_volume(mp)
            self.after(0, self._finish_init_with_code, profile_id, password, code)

        threading.Thread(target=fetch_and_init, daemon=True).start()

    def _finish_init_with_code(self, profile_id: str, password: str, auto_code: Optional[str]) -> None:
        profile = self.profiles.get(profile_id)
        if not profile:
            self._connecting_ids.discard(profile_id)
            return

        code = auto_code
        if not code:
            code = simpledialog.askstring(
                "Код первичной настройки",
                f"Введите SETUP CODE из логов Modal для сервера «{profile.name}»:",
                parent=self,
            )
            if not code:
                self._connecting_ids.discard(profile_id)
                self._profile_statuses[profile_id] = "Отсоединён"
                self._render_sidebar()
                if self.selected_profile_id == profile_id:
                    self._sync_ui_for_selected_profile()
                return

        eng = self._ensure_engine(profile)

        def do_init() -> None:
            try:
                eng.client.init_vault(password, code)
                self.after(0, self._append_log, f"[{profile.name}] Хранилище инициализировано! Подключаю диск...")
                report = eng.connect(password, start_background=True, run_initial_sync=True)
                stats = None
                try:
                    stats = eng.client.get_stats()
                except Exception:
                    pass
                self.after(0, self._on_connected_ui, profile_id, report, stats)
            except Exception as exc:
                self.after(0, self._on_connect_failed_ui, profile_id, f"Ошибка инициализации: {exc}")

        threading.Thread(target=do_init, daemon=True).start()

    def _on_connected_ui(self, profile_id: str, report: SyncReport, stats: Optional[dict]) -> None:
        self._connecting_ids.discard(profile_id)
        eng = self.engines.get(profile_id)
        prof = self.profiles.get(profile_id)
        if stats:
            self._profile_stats[profile_id] = stats
        drive_suffix = f" ({eng.mounted_drive}\\)" if eng and eng.mounted_drive else ""
        self._profile_statuses[profile_id] = f"Подключён{drive_suffix}"

        tag = prof.name if prof else profile_id[:6]
        self._append_log(
            f"[{tag}] Подключено{drive_suffix}: без изменений={report.unchanged}, "
            f"скачано={report.downloaded}, загружено={report.uploaded}, ошибок={len(report.errors)}"
        )
        self._render_sidebar()
        if self.selected_profile_id == profile_id:
            self._sync_ui_for_selected_profile()
            self._refresh_tree_async()
        else:
            self._update_summary_header()

    def _on_connect_failed_ui(self, profile_id: str, err: str) -> None:
        self._connecting_ids.discard(profile_id)
        prof = self.profiles.get(profile_id)
        tag = prof.name if prof else profile_id[:6]
        self._profile_statuses[profile_id] = "Ошибка подключения"
        self._append_log(f"[{tag}] Ошибка подключения: {err}")
        self._render_sidebar()
        if self.selected_profile_id == profile_id:
            self._sync_ui_for_selected_profile()
        else:
            self._update_summary_header()
        messagebox.showerror(f"Ошибка подключения ({tag})", err)

    def _detach_profile_async(self, profile_id: str) -> None:
        eng = self.engines.get(profile_id)
        if not eng or not eng.is_connected:
            return
        self._profile_statuses[profile_id] = "Отсоединение..."
        self._render_sidebar()
        if self.selected_profile_id == profile_id:
            self.btn_connect_toggle.configure(state="disabled", text="Отсоединение...")
            self.btn_sync_now.configure(state="disabled")

        def work() -> None:
            eng.detach()
            self.after(0, self._on_detached_ui, profile_id)

        threading.Thread(target=work, daemon=True).start()

    def _on_detached_ui(self, profile_id: str) -> None:
        eng = self.engines.get(profile_id)
        prof = self.profiles.get(profile_id)
        self._profile_statuses[profile_id] = "Отсоединён"
        if eng and eng.profile.clear_saved_password_on_detach:
            self._cached_passwords.pop(profile_id, None)
            if self.selected_profile_id == profile_id:
                self.password_var.set("")
        if prof:
            self.profiles[profile_id] = eng.profile if eng else prof
        self._render_sidebar()
        if self.selected_profile_id == profile_id:
            self._sync_ui_for_selected_profile()
            self._refresh_tree_async()
        else:
            self._update_summary_header()

    def _connect_all_clicked(self) -> None:
        missing_pw: list[str] = []
        started = 0
        for pid, prof in list(self.profiles.items()):
            eng = self.engines.get(pid)
            if (eng and eng.is_connected) or pid in self._connecting_ids:
                continue
            pw = self._cached_passwords.get(pid, "")
            if not pw and prof.saved_password_dpapi:
                try:
                    pw = dpapi_decrypt(prof.saved_password_dpapi)
                    self._cached_passwords[pid] = pw
                except Exception:
                    pw = ""
            if not pw:
                missing_pw.append(prof.name)
                continue
            self._connect_profile_async(pid, pw)
            started += 1

        if missing_pw:
            messagebox.showinfo(
                "Подключить все",
                f"Запущено подключение томов: {started}.\n"
                f"Для серверов без сохранённого пароля введите пароль вручную: {', '.join(missing_pw)}",
            )

    def _run_pending_reconnects(self) -> None:
        pending = list(dict.fromkeys(self._pending_reconnect_ids))
        self._pending_reconnect_ids.clear()
        if not pending or self._is_quitting:
            return

        for pid in pending:
            prof = self.profiles.get(pid)
            eng = self.engines.get(pid)
            if not prof or not eng:
                continue
            if eng.is_connected or pid in self._connecting_ids:
                continue
            pw = self._cached_passwords.get(pid, "")
            if not pw and prof.saved_password_dpapi:
                try:
                    pw = dpapi_decrypt(prof.saved_password_dpapi)
                    self._cached_passwords[pid] = pw
                except Exception:
                    pw = ""
            if pw:
                self._connect_profile_async(pid, pw)
            else:
                self._append_log(
                    f"[{prof.name}] Автоподключение после перезагрузки пропущено (нет сохранённого пароля)."
                )

    def _detach_all_clicked(self) -> None:
        for pid, eng in list(self.engines.items()):
            if eng.is_connected:
                self._detach_profile_async(pid)

    def _update_detach_banner(self, profile: VaultProfile, eng: SyncEngine) -> None:
        items_count = len(eng.db.get_all_items())
        if profile.status == "detached" and profile.last_detached_at:
            ts = time.strftime("%d.%m.%Y %H:%M", time.localtime(profile.last_detached_at))
            self.detach_info_var.set(
                f"Том «{profile.name}» временно отсоединён {ts}. В локальном индексе: {items_count} файлов. "
                "При повторном подключении неизменившиеся файлы не скачиваются заново."
            )
        elif eng.is_connected:
            drv = f" ({eng.mounted_drive}\\)" if eng.mounted_drive else ""
            self.detach_info_var.set(
                f"Том «{profile.name}»{drv} подключён и синхронизируется с {profile.local_dir}. Индексировано файлов: {items_count}."
            )
        else:
            self.detach_info_var.set(
                f"Том «{profile.name}» готов к подключению ({profile.local_dir}). "
                "Другие серверы можно подключать одновременно под разными буквами дисков."
            )

    def _set_inputs_enabled(self, enabled: bool) -> None:
        state = "normal" if enabled else "disabled"
        self.profile_name_entry.configure(state=state)
        self.url_entry.configure(state=state)
        self.local_dir_entry.configure(state=state)
        self.cloud_base_entry.configure(state=state)
        self.btn_browse_dir.configure(state=state)
        self.chk_drive_letter.configure(state=state)
        self.drive_letter_menu.configure(state=state)

    def _sync_now_clicked(self) -> None:
        pid = self.selected_profile_id
        eng = self.engines.get(pid) if pid else None
        if not eng or not eng.is_connected:
            return
        self.btn_sync_now.configure(state="disabled")

        def work() -> None:
            try:
                eng.clear_decrypt_cache()
                eng.sync_once()
            except Exception as exc:
                self.after(0, self._on_engine_log, pid, f"Ошибка синхронизации: {exc}")
            finally:
                def restore() -> None:
                    cur = self.engine
                    self.btn_sync_now.configure(state="normal" if cur and cur.is_connected else "disabled")
                    if self.selected_profile_id == pid:
                        self._refresh_tree_async(force=False)
                self.after(0, restore)

        threading.Thread(target=work, daemon=True).start()

    def _on_engine_log(self, profile_id: str, message: str) -> None:
        prof = self.profiles.get(profile_id)
        tag = prof.name if prof else profile_id[:6]
        self._append_log(f"[{tag}] {message}")

    def _on_engine_status(self, profile_id: str, text: str) -> None:
        self._profile_statuses[profile_id] = text
        if self.selected_profile_id == profile_id:
            self._set_status_badge(text)

    def _on_engine_progress(self, profile_id: str, label: str, done: int, total: int) -> None:
        if self.selected_profile_id == profile_id:
            self._update_progress(label, done, total)

    def _on_sync_completed(self, profile_id: str, report: SyncReport) -> None:
        eng = self.engines.get(profile_id)
        prof = self.profiles.get(profile_id)
        has_changes = bool(
            report.uploaded
            or report.downloaded
            or report.deleted_local
            or report.deleted_remote
            or report.renamed_remote
            or report.conflicts
            or report.folders_created_remote
            or report.folders_created_local
        )
        if has_changes:
            tag = prof.name if prof else profile_id[:6]
            self._append_log(
                f"[{tag}] Синк завершён: ↑{report.uploaded}, ↓{report.downloaded}, "
                f"без изм.={report.unchanged}, конфликтов={report.conflicts}"
            )
        if self.selected_profile_id == profile_id:
            if eng and prof:
                self._update_detach_banner(prof, eng)
            if has_changes or not self._tree_entries:
                self._refresh_tree_async(force=False)

    # ================= Дерево файлов и управление режимами =================

    def _get_expanded_set(self, profile_id: Optional[str] = None) -> set[str]:
        pid = profile_id or self.selected_profile_id
        if not pid:
            return set()
        return self._expanded_dirs.setdefault(pid, set())

    def _toggle_dir_expanded(self, rel_path: str) -> None:
        expanded = self._get_expanded_set()
        if rel_path in expanded:
            expanded.discard(rel_path)
        else:
            expanded.add(rel_path)
        self._render_tree()

    def _expand_all_dirs(self) -> None:
        expanded = self._get_expanded_set()
        for entry in self._tree_entries:
            if entry.is_dir:
                expanded.add(entry.rel_path)
        self._render_tree()

    def _collapse_all_dirs(self) -> None:
        self._get_expanded_set().clear()
        self._tree_visible_limit = 400
        self._render_tree(reset_scroll=True)

    def _show_more_tree_rows(self) -> None:
        self._tree_visible_limit += 400
        self._render_tree()

    def _schedule_search_render(self) -> None:
        if self._search_debounce_job is not None:
            try:
                self.after_cancel(self._search_debounce_job)
            except Exception:
                pass
            self._search_debounce_job = None
        self._search_debounce_job = self.after(150, self._run_debounced_search_render)

    def _run_debounced_search_render(self) -> None:
        self._search_debounce_job = None
        self._tree_visible_limit = 400
        self._render_tree(reset_scroll=True)

    def _refresh_tree_async(self, *, force: bool = False) -> None:
        eng = self.engine
        pid = self.selected_profile_id
        if not eng or not pid:
            self._set_tree_entries([], force=True)
            return

        if self._tree_refresh_in_flight:
            self._tree_refresh_pending = True
            self._tree_refresh_pending_force = self._tree_refresh_pending_force or force
            self._tree_refresh_profile_id = pid
            return

        self._tree_refresh_in_flight = True
        self._tree_refresh_profile_id = pid
        req_force = force

        def work() -> None:
            entries: list[TreeEntryView] = []
            try:
                entries = eng.build_tree_view(include_remote=eng.is_connected)
            except Exception as exc:
                self.after(0, self._log_internal_error, "_refresh_tree_async", exc)

            def finish() -> None:
                self._tree_refresh_in_flight = False
                if self.selected_profile_id == pid:
                    self._set_tree_entries(entries, force=req_force)
                if self._tree_refresh_pending:
                    next_force = self._tree_refresh_pending_force
                    self._tree_refresh_pending = False
                    self._tree_refresh_pending_force = False
                    self._refresh_tree_async(force=next_force)

            self.after(0, finish)

        threading.Thread(target=work, daemon=True).start()

    def _set_tree_entries(self, entries: list[TreeEntryView], *, force: bool = False) -> None:
        if not force and entries == self._tree_entries:
            return
        self._tree_entries = entries
        self._render_tree()

    def _render_tree(self, *, reset_scroll: bool = False) -> None:
        canvas = getattr(self.tree_scroll, "_parent_canvas", None)
        prev_y: Optional[float] = None
        if not reset_scroll and canvas is not None:
            try:
                prev_y = float(canvas.yview()[0])
            except Exception:
                prev_y = None

        for widget in self.tree_scroll.winfo_children():
            widget.destroy()

        rows = build_visible_tree_rows(
            self._tree_entries,
            expanded_dirs=self._get_expanded_set(),
            search_query=self.search_var.get(),
            policy_filter=self.filter_var.get(),
        )

        if not rows:
            ctk.CTkLabel(
                self.tree_scroll,
                text="Нет объектов, подходящих под фильтр (подключите диск или добавьте файлы в папку).",
                text_color="#9ca3af",
            ).grid(row=0, column=0, padx=12, pady=20)
            return

        presence_map = {
            "both": ("ПК + Облако", "#10b981"),
            "cloud_only": ("Только в облаке", "#38bdf8"),
            "cloud_locked": ("В облаке под паролем", "#a78bfa"),
            "local_only": ("Только на ПК", "#f59e0b"),
        }

        shown_rows = rows[: self._tree_visible_limit]
        for row_idx, row_item in enumerate(shown_rows):
            entry = row_item.entry
            if entry.is_dir:
                bg_color = "#1d2520"
            else:
                bg_color = "#171c19" if row_idx % 2 == 0 else "#141916"

            row = ctk.CTkFrame(self.tree_scroll, fg_color=bg_color, corner_radius=6)
            row.grid(row=row_idx, column=0, padx=4, pady=2, sticky="ew")
            row.grid_columnconfigure(0, weight=1)

            left_box = ctk.CTkFrame(row, fg_color="transparent")
            left_pad = 8 + min(row_item.depth, 8) * 20
            left_box.grid(row=0, column=0, padx=(left_pad, 6), pady=4, sticky="ew")
            left_box.grid_columnconfigure(1, weight=1)

            is_locked = bool(entry.locked or entry.policy == "cloud_locked")
            if entry.is_dir:
                icon = "[🔒 Папка]" if is_locked else "[Папка]"
                if row_item.has_children:
                    chevron_txt = "▾" if row_item.is_expanded else "▸"
                    btn_toggle = ctk.CTkButton(
                        left_box,
                        text=chevron_txt,
                        width=24,
                        height=24,
                        fg_color="#26302a",
                        hover_color="#334139",
                        font=ctk.CTkFont(size=13, weight="bold"),
                        command=lambda p=entry.rel_path: self._toggle_dir_expanded(p),
                    )
                    btn_toggle.grid(row=0, column=0, padx=(0, 6), pady=0)
                else:
                    ctk.CTkLabel(
                        left_box,
                        text="·",
                        width=24,
                        text_color="#6b7280",
                        font=ctk.CTkFont(size=13, weight="bold"),
                    ).grid(row=0, column=0, padx=(0, 6), pady=0)

                count_txt = _format_dir_count(row_item.subfolder_count, row_item.file_count)
                dir_title_box = ctk.CTkFrame(left_box, fg_color="transparent")
                dir_title_box.grid(row=0, column=1, sticky="w")
                name_lbl = ctk.CTkLabel(
                    dir_title_box,
                    text=f"{icon} {entry.name}",
                    anchor="w",
                    font=ctk.CTkFont(size=13, weight="bold"),
                    cursor="hand2" if row_item.has_children else "arrow",
                )
                name_lbl.pack(side="left")
                cnt_lbl = ctk.CTkLabel(
                    dir_title_box,
                    text=f"  ({count_txt})",
                    anchor="w",
                    text_color="#9ca3af",
                    font=ctk.CTkFont(size=12),
                    cursor="hand2" if row_item.has_children else "arrow",
                )
                cnt_lbl.pack(side="left")
                if row_item.has_children:
                    name_lbl.bind("<Button-1>", lambda _ev, p=entry.rel_path: self._toggle_dir_expanded(p))
                    cnt_lbl.bind("<Button-1>", lambda _ev, p=entry.rel_path: self._toggle_dir_expanded(p))
            else:
                icon = "[🔒 Файл]" if is_locked else "[Файл]"
                branch_txt = "└" if row_item.depth > 0 else " "
                ctk.CTkLabel(
                    left_box,
                    text=branch_txt,
                    width=24,
                    text_color="#4b5563",
                    font=ctk.CTkFont(size=13),
                ).grid(row=0, column=0, padx=(0, 6), pady=0)
                name_lbl = ctk.CTkLabel(
                    left_box,
                    text=f"{icon} {entry.name}",
                    anchor="w",
                    font=ctk.CTkFont(size=13, weight="normal"),
                )
                name_lbl.grid(row=0, column=1, sticky="ew")

            pres_text, pres_color = presence_map.get(entry.presence, (entry.presence, "#9ca3af"))
            if entry.is_dir:
                info_text = pres_text
            elif entry.presence in ("cloud_only", "cloud_locked"):
                cloud_sz = format_bytes(entry.cloud_size if entry.cloud_size is not None else entry.local_size)
                info_text = f"{pres_text} • 0 Б на ПК / {cloud_sz}"
            else:
                size_text = format_bytes(entry.local_size if entry.local_size is not None else entry.cloud_size)
                info_text = f"{pres_text} • {size_text}"
            ctk.CTkLabel(row, text=info_text, text_color=pres_color, width=250, anchor="e").grid(
                row=0, column=1, padx=8, pady=5
            )

            if not entry.is_dir and is_locked:
                ctk.CTkButton(
                    row,
                    text="Открыть…",
                    width=88,
                    fg_color="#5b21b6",
                    hover_color="#6d28d9",
                    command=lambda e=entry: self._open_locked_entry(e),
                ).grid(row=0, column=2, padx=(4, 4), pady=4)

            pol_var = tk.StringVar(value=POLICY_TO_LABEL.get(entry.policy, "Оба (ПК + Облако)"))
            menu = ctk.CTkOptionMenu(
                row,
                values=list(POLICY_TO_LABEL.values()),
                variable=pol_var,
                width=195,
                command=lambda choice, e=entry: self._change_entry_policy(e, choice),
            )
            menu.grid(row=0, column=3, padx=(4, 8), pady=4)

        if len(rows) > len(shown_rows):
            ctk.CTkButton(
                self.tree_scroll,
                text=f"Показать ещё… (показано {len(shown_rows)} из {len(rows)})",
                fg_color="#2a312d",
                hover_color="#374151",
                command=self._show_more_tree_rows,
            ).grid(row=len(shown_rows), column=0, padx=8, pady=(8, 10))

        if reset_scroll and canvas is not None:
            self.after_idle(lambda c=canvas: c.yview_moveto(0.0) if c.winfo_exists() else None)
        elif prev_y is not None and prev_y > 0.0 and canvas is not None:
            self.after_idle(lambda c=canvas, y=prev_y: c.yview_moveto(y) if c.winfo_exists() else None)

    def _open_locked_entry(self, entry: TreeEntryView) -> None:
        eng = self.engine
        if not eng or not eng.is_connected:
            messagebox.showerror("Доступ к файлу", "Сначала подключите сервер (диск), чтобы скачать и расшифровать файл.")
            return

        dlg = _LockPasswordDialog(self, mode="access", target_name=entry.name)
        self.wait_window(dlg)
        if not dlg.result:
            return
        password, action = dlg.result

        save_to: Optional[Path] = None
        if action == "save":
            chosen = filedialog.asksaveasfilename(
                title="Сохранить расшифрованный файл",
                initialfile=entry.name,
            )
            if not chosen:
                return
            save_to = Path(chosen)

        def work() -> None:
            try:
                if save_to is not None:
                    _data, orig_name = eng.decrypt_locked_file(entry.rel_path, password, dest_path=save_to)
                    self.after(0, self._append_log, f"Файл «{orig_name}» расшифрован и сохранён: {save_to}")
                    self.after(
                        0,
                        messagebox.showinfo,
                        "Файл расшифрован",
                        f"Файл «{orig_name}» сохранён в:\n{save_to}",
                    )
                else:
                    data, orig_name = eng.decrypt_locked_file(entry.rel_path, password)
                    tmp_dir = Path(tempfile.mkdtemp(prefix="modalcloud_dec_"))
                    safe_name = Path(orig_name or entry.name).name or "decrypted_file"
                    tmp_file = tmp_dir / safe_name
                    tmp_file.write_bytes(data)
                    self._temp_decrypted_files.append(tmp_dir)
                    self.after(0, self._append_log, f"Открыт расшифрованный файл во временной папке: {safe_name}")
                    if IS_WINDOWS:
                        os.startfile(str(tmp_file))  # type: ignore[attr-defined]
                    else:
                        open_in_explorer(tmp_dir)
            except Exception as exc:
                self.after(0, messagebox.showerror, "Ошибка расшифровки", str(exc))

        threading.Thread(target=work, daemon=True).start()

    def _change_entry_policy(self, entry: TreeEntryView, label_choice: str) -> None:
        eng = self.engine
        if not eng:
            return
        new_policy = LABEL_TO_POLICY.get(label_choice, "both")
        if new_policy == entry.policy and entry.explicit_policy == new_policy:
            return

        is_currently_locked = bool(entry.locked or entry.policy == "cloud_locked")
        lock_password: Optional[str] = None
        unlock_password: Optional[str] = None

        if new_policy == "cloud_locked":
            if not eng.is_connected:
                messagebox.showerror(
                    "Защита паролем",
                    "Подключите сервер (диск), чтобы зашифровать и перенести файлы на Modal.",
                )
                self._render_tree()
                return
            dlg = _LockPasswordDialog(self, mode="set", target_name=entry.rel_path)
            self.wait_window(dlg)
            if not dlg.result:
                self._render_tree()
                return
            lock_password, _ = dlg.result
        elif is_currently_locked:
            if not eng.is_connected:
                messagebox.showerror(
                    "Снятие защиты паролем",
                    "Подключите сервер (диск), чтобы расшифровать защищённые файлы с Modal.",
                )
                self._render_tree()
                return
            dlg = _LockPasswordDialog(self, mode="unlock", target_name=entry.rel_path)
            self.wait_window(dlg)
            if not dlg.result:
                self._render_tree()
                return
            unlock_password, _ = dlg.result
        elif new_policy == "local_only" and entry.presence in ("both", "cloud_only"):
            mode_txt = "перемещена в корзину Modal" if eng.profile.trash_on_cloud_delete else "удалена с Modal"
            ok = messagebox.askyesno(
                "Оставить только на компьютере",
                f"Объект «{entry.rel_path}» останется на вашем ПК, а его облачная копия будет {mode_txt}.\nПродолжить?",
            )
            if not ok:
                self._render_tree()
                return

        def work() -> None:
            try:
                if unlock_password is not None:
                    eng.unlock_to_policy(
                        entry.rel_path,
                        new_policy,
                        unlock_password,
                        is_dir=entry.is_dir,
                        apply_recursive=True,
                    )
                else:
                    eng.set_policy(
                        entry.rel_path,
                        new_policy,
                        is_dir=entry.is_dir,
                        apply_recursive=True,
                        sync_immediately=eng.is_connected,
                        lock_password=lock_password,
                    )
            except Exception as exc:
                self.after(0, messagebox.showerror, "Ошибка смены режима", str(exc))
            finally:
                self.after(0, lambda: self._refresh_tree_async(force=True))

        threading.Thread(target=work, daemon=True).start()

    # ================= Интеграция с Windows и настройки =================

    def _refresh_windows_reg_buttons(self) -> None:
        if is_explorer_nav_pane_registered():
            self.btn_nav_pane.configure(text="Убрать значок из панели Проводника", fg_color="#374151")
        else:
            self.btn_nav_pane.configure(text="Добавить в левую панель Проводника", fg_color="#1f6f50")

        if is_context_menu_registered():
            self.btn_ctx_menu.configure(text="Убрать из контекстного меню Проводника", fg_color="#374151")
        else:
            self.btn_ctx_menu.configure(text="Добавить в контекстное меню Проводника", fg_color="#1f6f50")

    def _toggle_nav_pane(self) -> None:
        local_dir = Path(self.local_dir_var.get().strip() or str(Path.home() / "ModalCloud"))
        if is_explorer_nav_pane_registered():
            ok, msg = unregister_explorer_nav_pane()
        else:
            ok, msg = register_explorer_nav_pane(local_dir, self.icon_path)
        self._append_log(msg)
        self._refresh_windows_reg_buttons()
        if not ok:
            messagebox.showerror("Проводник Windows", msg)

    def _toggle_context_menu(self) -> None:
        if is_context_menu_registered():
            ok, msg = unregister_context_menu()
        else:
            ok, msg = register_context_menu(self.project_root, self.icon_path)
        self._append_log(msg)
        self._refresh_windows_reg_buttons()
        if not ok:
            messagebox.showerror("Проводник Windows", msg)

    def _open_explorer_clicked(self) -> None:
        eng = self.engine
        if eng and eng.mounted_drive:
            open_in_explorer(f"{eng.mounted_drive}\\")
            return
        local_dir = Path(self.local_dir_var.get().strip() or str(Path.home() / "ModalCloud"))
        local_dir.mkdir(parents=True, exist_ok=True)
        open_in_explorer(local_dir)

    def _browse_local_dir(self) -> None:
        chosen = filedialog.askdirectory(initialdir=self.local_dir_var.get() or str(Path.home()))
        if chosen:
            self.local_dir_var.set(str(Path(chosen)))

    def _toggle_show_password(self) -> None:
        self._show_pw = not self._show_pw
        self.password_entry.configure(show="" if self._show_pw else "*")
        self.btn_show_pw.configure(text="Скрыть" if self._show_pw else "Показать")

    def _save_settings_clicked(self) -> None:
        try:
            profile = self._save_form_to_selected_profile()
            if self.password_var.get():
                self._cached_passwords[profile.profile_id] = self.password_var.get()
            self._append_log(f"[{profile.name}] Настройки профиля сохранены.")
        except Exception as exc:
            messagebox.showerror("Настройки", str(exc))

    # ================= IPC (работает для всех подключённых томов), трей и логирование =================

    def _find_engine_for_path(self, raw_path: Path) -> tuple[Optional[SyncEngine], Optional[str]]:
        # Сначала проверяем подключённые движки, потом остальные.
        ordered = sorted(self.engines.values(), key=lambda e: (0 if e.is_connected else 1))
        for eng in ordered:
            rel = resolve_profile_rel_path(
                eng.local_root,
                raw_path,
                eng.mounted_drive or eng.profile.drive_letter,
            )
            if rel is not None:
                return eng, rel
        return None, None

    def _enqueue_ui(
        self,
        fn: Callable[[], None],
        done: Optional[threading.Event] = None,
    ) -> None:
        """Потокобезопасно планирует выполнение колбэка в главном потоке Tk."""
        self._ui_queue.put((fn, done))

    def _poll_ui_queue(self) -> None:
        if self._is_quitting:
            return
        while True:
            try:
                fn, done = self._ui_queue.get_nowait()
            except queue.Empty:
                break
            try:
                fn()
            except Exception as exc:
                self._log_internal_error("_poll_ui_queue", exc)
            finally:
                if done is not None:
                    done.set()
        if not self._is_quitting:
            self.after(120, self._poll_ui_queue)

    def _log_internal_error(self, where: str, exc: Exception) -> None:
        try:
            import traceback

            log_path = self.app_dir / "gui_error.log"
            with log_path.open("a", encoding="utf-8") as fh:
                fh.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {where}: {exc}\n")
                fh.write(traceback.format_exc() + "\n")
        except Exception:
            pass

    def _handle_ipc(self, req: dict) -> dict:
        action = req.get("action")
        if action == "show":
            if self._is_quitting:
                return {"ok": False, "error": "quitting"}
            done = threading.Event()
            result: dict = {"ok": False}

            def do_show() -> None:
                self._restore_from_tray()
                try:
                    exists = bool(self.winfo_exists())
                    st = self.state()
                    hwnd = 0
                    vis = False
                    if IS_WINDOWS and exists:
                        hwnd = ctypes.windll.user32.GetParent(self.winfo_id()) or self.winfo_id()
                        vis = bool(ctypes.windll.user32.IsWindowVisible(hwnd))
                    result.update({"ok": exists and (vis or not IS_WINDOWS), "state": st, "hwnd": hwnd, "visible": vis})
                except Exception as exc:
                    self._log_internal_error("ipc.show.check", exc)
                    result.update({"ok": False, "error": str(exc)})

            self._enqueue_ui(do_show, done)
            if done.wait(timeout=1.5):
                return result
            return {"ok": False, "error": "ui_unresponsive"}
        if action == "restart":
            if self._is_quitting:
                return {"ok": False, "error": "quitting"}
            self._enqueue_ui(self._restart_app)
            return {"ok": True}
        if action == "get_policy":
            raw_path = Path(str(req.get("path") or ""))
            eng, rel = self._find_engine_for_path(raw_path)
            if not eng or rel is None:
                return {"ok": True, "in_vault": False}
            from .state_db import resolve_effective_policy

            policies = eng.db.get_policies()
            eff = resolve_effective_policy(rel, policies)
            return {"ok": True, "in_vault": True, "rel_path": rel, "policy": eff}
        if action == "set_policy":
            raw_path = Path(str(req.get("path") or ""))
            policy = str(req.get("policy") or "")
            eng, rel = self._find_engine_for_path(raw_path)
            if not eng or rel is None:
                return {"ok": False, "error": "Выбранный объект находится вне папок ModalCloud Drive."}
            is_dir = raw_path.is_dir()
            from .state_db import resolve_effective_policy

            current_pol = resolve_effective_policy(rel, eng.db.get_policies())
            if policy == "cloud_locked" or current_pol == "cloud_locked":
                def prompt_locked() -> None:
                    self._restore_from_tray()
                    if self.selected_profile_id != eng.profile.profile_id:
                        self._select_profile(eng.profile.profile_id)
                    synthetic = TreeEntryView(
                        rel_path=rel,
                        name=rel.split("/")[-1] if rel else eng.profile.name,
                        is_dir=is_dir,
                        policy=current_pol,
                        explicit_policy=current_pol,
                        presence="cloud_locked" if current_pol == "cloud_locked" else "both",
                        local_size=None,
                        cloud_size=None,
                        cloud_path=None,
                        locked=(current_pol == "cloud_locked"),
                    )
                    self._change_entry_policy(synthetic, POLICY_TO_LABEL.get(policy, "Оба (ПК + Облако)"))

                self._enqueue_ui(prompt_locked)
                return {"ok": True, "rel_path": rel, "policy": policy, "prompted": True}

            def run_apply() -> None:
                eng.set_policy(rel, policy, is_dir=is_dir, sync_immediately=eng.is_connected)
                self._enqueue_ui(self._refresh_tree_async)

            threading.Thread(target=run_apply, daemon=True).start()
            return {"ok": True, "rel_path": rel, "policy": policy}
        return {"ok": False, "error": "unknown_action"}

    def _append_log(self, message: str) -> None:
        stamp = time.strftime("%H:%M:%S")
        self.log_box.configure(state="normal")
        self.log_box.insert("end", f"[{stamp}] {message}\n")
        self.log_box.see("end")
        self.log_box.configure(state="disabled")

    def _set_status_badge(self, text: str) -> None:
        self.status_var.set(text)
        if "Подключён" in text:
            self.status_badge.configure(fg_color="#065f46")
        elif "Ошибка" in text:
            self.status_badge.configure(fg_color="#7f1d1d")
        elif "Отсоединён" in text or "Нет связи" in text or "ожидание" in text.lower():
            self.status_badge.configure(fg_color="#78350f")
        else:
            self.status_badge.configure(fg_color="#1e3a8a")

    def _update_progress(self, label: str, done: int, total: int) -> None:
        self.progress_label_var.set(label)
        if total > 0:
            self.progress_bar.set(min(1.0, max(0.0, done / total)))
        else:
            self.progress_bar.set(0)

    def _start_tray(self) -> None:
        try:
            import pystray
        except Exception:
            return

        image = create_modalcloud_icon_image(64)
        menu = pystray.Menu(
            pystray.MenuItem("Открыть ModalCloud Drive", lambda: self._enqueue_ui(self._restore_from_tray), default=True),
            pystray.MenuItem("Открыть выбранный в Проводнике", lambda: self._enqueue_ui(self._open_explorer_clicked)),
            pystray.MenuItem("Подключить все диски", lambda: self._enqueue_ui(self._connect_all_clicked)),
            pystray.MenuItem("Отсоединить все диски", lambda: self._enqueue_ui(self._detach_all_clicked)),
            pystray.MenuItem("Перезагрузить", lambda: self._enqueue_ui(self._restart_app)),
            pystray.MenuItem("Выход", lambda: self._enqueue_ui(self._quit_completely)),
        )
        self._tray_icon = pystray.Icon("ModalCloudDrive", image, "ModalCloud Drive", menu)
        self._tray_thread = threading.Thread(target=self._tray_icon.run, daemon=True)
        self._tray_thread.start()

    def _restore_from_tray(self) -> None:
        try:
            self.deiconify()
            if self.state() == "iconic":
                self.state("normal")
            self.update_idletasks()
            self.lift()
            self.attributes("-topmost", True)
            self.after(150, lambda: self.attributes("-topmost", False))
            self.focus_force()
            if IS_WINDOWS:
                hwnd = ctypes.windll.user32.GetParent(self.winfo_id()) or self.winfo_id()
                ctypes.windll.user32.ShowWindow(hwnd, 9)  # SW_RESTORE
                ctypes.windll.user32.SetForegroundWindow(hwnd)
        except Exception as exc:
            self._log_internal_error("_restore_from_tray", exc)

    def _on_window_close(self) -> None:
        if self._tray_icon is not None and not self._is_quitting:
            self.withdraw()
            return
        self._quit_completely()

    def _shutdown_resources(self) -> None:
        try:
            self.ipc.stop()
        except Exception:
            pass
        for eng in list(self.engines.values()):
            try:
                eng.close()
            except Exception:
                pass
        self.engines.clear()
        for tmp_dir in self._temp_decrypted_files:
            try:
                import shutil
                shutil.rmtree(tmp_dir, ignore_errors=True)
            except Exception:
                pass
        self._temp_decrypted_files.clear()
        if self._tray_icon is not None:
            try:
                self._tray_icon.stop()
            except Exception:
                pass

    def _quit_completely(self) -> None:
        if self._is_quitting:
            return
        self._is_quitting = True
        self._shutdown_resources()
        self.destroy()

    def _restart_app(self) -> None:
        if self._is_quitting:
            return
        self._is_quitting = True

        connected_ids = [pid for pid, eng in self.engines.items() if eng.is_connected]
        try:
            if hasattr(self, "btn_restart"):
                self.btn_restart.configure(state="disabled", text="Перезагрузка...")
            if hasattr(self, "status_badge"):
                self._set_status_badge("Перезагрузка приложения...")
            if hasattr(self, "log_box"):
                self._append_log("Перезагрузка ModalCloud Drive...")
            self.update_idletasks()
        except Exception:
            pass

        self._shutdown_resources()

        try:
            spawn_restart_process(
                self.project_root,
                wait_pid=os.getpid(),
                reconnect_profile_ids=connected_ids,
            )
        except Exception as exc:
            self._log_internal_error("_restart_app", exc)
            try:
                messagebox.showerror("Перезагрузка", f"Не удалось перезапустить приложение:\n{exc}")
            except Exception:
                pass

        self.destroy()
