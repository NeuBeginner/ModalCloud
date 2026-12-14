"""Графический интерфейс и системный трей ModalCloud Drive (Windows).

Поддерживает одновременную работу с несколькими серверами/профилями ModalCloud,
подшитыми под разными буквами дисков (томами) в Проводнике Windows.
"""

from __future__ import annotations

import base64
import ctypes
import os
import queue
import re
import secrets
import tempfile
import threading
import time
import tkinter as tk
import webbrowser
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog
from typing import Callable, Optional

import customtkinter as ctk
import httpx
from PIL import ImageTk

from .api_client import ModalApiError, ModalCloudClient
from .crypto_container import derive_encryption_key, normalize_rel_path
from .gdrive_oauth import (
    GDRIVE_FOLDER_MIME,
    GDRIVE_SHORTCUT_MIME,
    authenticate_google_drive,
    compute_drive_folder_size,
    create_drive_folder,
    effective_drive_id,
    is_drive_folder,
    is_drive_shortcut,
    list_drive_files,
    list_drive_folder_items,
    list_drive_folders,
    load_gdrive_settings,
    refresh_google_access_token,
    remove_gdrive_account,
    save_gdrive_settings,
    save_gdrive_ui_state,
    upsert_gdrive_account,
)
from .modal_profiles import (
    build_modal_storage_url,
    deploy_modal_profile,
    fetch_setup_code_from_volume,
    get_modal_profile_credentials,
    infer_modal_profile_from_url,
    list_modal_profiles,
    resolve_modal_web_url,
)
from .state_db import ProfileStore, VaultProfile, default_app_dir, make_profile_id
from .sync_engine import SyncEngine, SyncReport, TreeEntryView
from .windows_integration import (
    IS_WINDOWS,
    LocalIpcServer,
    apply_window_icon,
    create_modalcloud_icon_image,
    dpapi_decrypt,
    dpapi_encrypt,
    ensure_icon_file,
    ensure_launcher_executable,
    ensure_start_menu_shortcut,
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
DEFAULT_COMPUTE_MODAL_PROFILE = "ju-1"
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


def _format_ts(ts: object) -> str:
    """Форматирует Unix timestamp в локальную дату и время ДД.ММ.ГГГГ ЧЧ:ММ:СС."""
    if ts is None or isinstance(ts, bool):
        return ""
    try:
        val = float(ts)
    except (TypeError, ValueError):
        return ""
    if val <= 0:
        return ""
    try:
        return datetime.fromtimestamp(val).strftime("%d.%m.%Y %H:%M:%S")
    except (OSError, OverflowError, ValueError):
        return ""


def format_job_timestamps(job: dict) -> str:
    """Возвращает строку с датой и временем начала и завершения задачи."""
    status = str(job.get("status") or "")
    started_raw = job.get("started_at")
    created_raw = job.get("created_at")
    start_ts = started_raw if started_raw else created_raw
    start_str = _format_ts(start_ts)

    finished_raw = job.get("finished_at")
    if not finished_raw and status in ("done", "error", "cancelled"):
        finished_raw = job.get("updated_at")
    end_str = _format_ts(finished_raw) if status in ("done", "error", "cancelled") else ""

    parts: list[str] = []
    if start_str:
        label = "В очереди с" if (status == "queued" and not started_raw) else "Начало"
        parts.append(f"{label}: {start_str}")
    if end_str:
        parts.append(f"Завершение: {end_str}")
    elif status in ("queued", "running") and start_str:
        parts.append("Завершение: —")
    return "  ·  ".join(parts)


def extract_job_failed_files(job: dict) -> list[str]:
    """Извлекает непустые строки из поля failed_files задачи."""
    raw = job.get("failed_files")
    if not isinstance(raw, (list, tuple)):
        return []
    return [str(item).strip() for item in raw if str(item).strip()]


def format_job_warning_text(warning: str, failed_files: list[str], max_inline_len: int = 220) -> str:
    """Формирует текст предупреждения задачи с кратким указанием первой ошибки."""
    base = (warning or "").strip()
    if not failed_files:
        return base
    if not base:
        base = f"Ошибок при передаче файлов: {len(failed_files)}."
    first = failed_files[0]
    if len(first) > max_inline_len:
        first = first[: max_inline_len - 1].rstrip() + "…"
    if len(failed_files) == 1:
        return f"{base} — {first}"
    return f"{base} Первая ошибка: {first}"


def _extract_modal_dir_items(data: dict) -> tuple[list[dict], list[dict]]:
    """Извлекает списки папок (с размером и числом файлов) и файлов из ответа /api/files."""
    folders = []
    for f in (data.get("folders") or []):
        fpath = str(f.get("path") or "").strip("/")
        if not fpath:
            continue
        item = {
            "path": fpath,
            "name": str(f.get("name") or fpath.split("/")[-1]),
        }
        if f.get("size") is not None:
            item["size"] = int(f.get("size") or 0)
        if f.get("count") is not None:
            item["count"] = int(f.get("count") or 0)
        if f.get("file_count") is not None:
            item["file_count"] = int(f.get("file_count") or 0)
        folders.append(item)

    files = [
        {
            "path": str(f.get("path") or "").strip("/"),
            "name": str(f.get("name") or ""),
            "size": int(f.get("size") or 0),
        }
        for f in (data.get("files") or [])
        if str(f.get("path") or "").strip("/")
    ]
    return folders, files


class _ModalFileBrowser(ctk.CTkFrame):
    """Удобный файловый браузер Modal с навигацией по папкам, поиском и множественным выбором."""

    def __init__(
        self,
        master: tk.Misc,
        *,
        on_open_folder: Callable[[str], None],
        on_refresh: Callable[[str], None],
        on_selection_changed: Optional[Callable[[], None]] = None,
        on_move_folders: Optional[Callable[[list[str]], None]] = None,
        on_delete_folders: Optional[Callable[[list[str]], None]] = None,
        height: int = 160,
        empty_text: str = "В этой папке нет файлов (или нажмите «Обновить»).",
    ) -> None:
        super().__init__(master, fg_color="transparent")
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)
        self._on_open_folder = on_open_folder
        self._on_refresh = on_refresh
        self._on_selection_changed = on_selection_changed
        self._on_move_folders = on_move_folders
        self._on_delete_folders = on_delete_folders
        self._empty_text = empty_text
        self.current_folder: str = ""
        self._folders: list[dict] = []
        self._files: list[dict] = []
        self._selected_vars: dict[str, tuple[bool, dict, tk.BooleanVar]] = {}

        nav = ctk.CTkFrame(self, fg_color="transparent")
        nav.grid(row=0, column=0, pady=(0, 4), sticky="ew")
        nav.grid_columnconfigure(2, weight=1)

        self.btn_up = ctk.CTkButton(
            nav,
            text="<- Назад",
            width=78,
            height=28,
            state="disabled",
            command=self._go_up,
        )
        self.btn_up.grid(row=0, column=0, padx=(0, 6))

        self.crumb_var = tk.StringVar(value="Папка: /")
        ctk.CTkLabel(nav, textvariable=self.crumb_var).grid(row=0, column=1, padx=(0, 8), sticky="w")

        self.search_var = tk.StringVar(value="")
        self.search_var.trace_add("write", lambda *_: self._render())
        ctk.CTkEntry(
            nav,
            textvariable=self.search_var,
            placeholder_text="Фильтр в папке...",
            height=28,
        ).grid(row=0, column=2, padx=4, sticky="ew")

        self.btn_select_all = ctk.CTkButton(
            nav,
            text="Выбрать все",
            width=100,
            height=28,
            fg_color="#334155",
            hover_color="#475569",
            command=self._toggle_select_all,
        )
        self.btn_select_all.grid(row=0, column=3, padx=(4, 4))

        self.btn_refresh = ctk.CTkButton(
            nav,
            text="Обновить",
            width=90,
            height=28,
            fg_color="#374151",
            hover_color="#4b5563",
            command=lambda: self._on_refresh(self.current_folder),
        )
        self.btn_refresh.grid(row=0, column=4, padx=(0, 0))

        self.list_frame = ctk.CTkScrollableFrame(self, height=height, corner_radius=8)
        self.list_frame.grid(row=1, column=0, sticky="nsew")
        self.list_frame.grid_columnconfigure(1, weight=1)

        self.summary_var = tk.StringVar(value="Ничего не выбрано")
        bottom_bar = ctk.CTkFrame(self, fg_color="transparent")
        bottom_bar.grid(row=2, column=0, pady=(4, 0), sticky="ew")
        bottom_bar.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            bottom_bar,
            textvariable=self.summary_var,
            text_color="#9ca3af",
            font=ctk.CTkFont(size=12),
            anchor="w",
        ).grid(row=0, column=0, sticky="w")

        self.btn_move_folders: Optional[ctk.CTkButton] = None
        self.btn_delete_folders: Optional[ctk.CTkButton] = None
        btn_col = 1
        if self._on_move_folders is not None:
            self.btn_move_folders = ctk.CTkButton(
                bottom_bar,
                text="Переместить папку",
                width=135,
                height=24,
                fg_color="#334155",
                hover_color="#475569",
                state="disabled",
                command=self._trigger_move_folders,
            )
            self.btn_move_folders.grid(row=0, column=btn_col, padx=(6, 0), sticky="e")
            btn_col += 1
        if self._on_delete_folders is not None:
            self.btn_delete_folders = ctk.CTkButton(
                bottom_bar,
                text="Удалить папку",
                width=115,
                height=24,
                fg_color="#7f1d1d",
                hover_color="#991b1b",
                state="disabled",
                command=self._trigger_delete_folders,
            )
            self.btn_delete_folders.grid(row=0, column=btn_col, padx=(6, 0), sticky="e")

        self._render()

    def _go_up(self) -> None:
        if not self.current_folder:
            return
        parts = [p for p in self.current_folder.split("/") if p]
        parent = "/".join(parts[:-1])
        self._on_open_folder(parent)

    def set_loading(self, text: str = "Загрузка списка...") -> None:
        for child in self.list_frame.winfo_children():
            child.destroy()
        ctk.CTkLabel(self.list_frame, text=text, text_color="#9ca3af").grid(
            row=0, column=0, columnspan=3, padx=10, pady=16, sticky="w"
        )

    def set_message(self, folder: str, text: str) -> None:
        self.current_folder = (folder or "").strip("/")
        self._folders = []
        self._files = []
        self._selected_vars.clear()
        self.crumb_var.set(f"Папка: /{' / '.join(self.current_folder.split('/'))}" if self.current_folder else "Папка: /")
        self.btn_up.configure(state="normal" if self.current_folder else "disabled")
        for child in self.list_frame.winfo_children():
            child.destroy()
        ctk.CTkLabel(
            self.list_frame,
            text=text,
            text_color="#f59e0b",
            wraplength=680,
            justify="left",
        ).grid(row=0, column=0, columnspan=3, padx=10, pady=16, sticky="w")
        self._update_summary()

    def set_items(self, folder: str, folders: list[dict], files: list[dict]) -> None:
        self.current_folder = (folder or "").strip("/")
        self._folders = sorted(folders, key=lambda x: str(x.get("name") or x.get("path") or "").lower())
        self._files = sorted(files, key=lambda x: str(x.get("name") or x.get("path") or "").lower())
        self.crumb_var.set(f"Папка: /{' / '.join(self.current_folder.split('/'))}" if self.current_folder else "Папка: /")
        self.btn_up.configure(state="normal" if self.current_folder else "disabled")
        self._render()

    def _visible_rows(self) -> tuple[list[dict], list[dict]]:
        needle = (self.search_var.get() or "").strip().lower()
        if not needle:
            return self._folders, self._files
        vis_folders = [f for f in self._folders if needle in str(f.get("name") or f.get("path") or "").lower()]
        vis_files = [f for f in self._files if needle in str(f.get("name") or f.get("path") or "").lower()]
        return vis_folders, vis_files

    def _render(self) -> None:
        prev_checked = {k: var.get() for k, (_, _, var) in self._selected_vars.items()}
        self._selected_vars.clear()
        for child in self.list_frame.winfo_children():
            child.destroy()

        vis_folders, vis_files = self._visible_rows()
        if not vis_folders and not vis_files:
            msg = "По фильтру ничего не найдено." if (self.search_var.get() or "").strip() else self._empty_text
            ctk.CTkLabel(self.list_frame, text=msg, text_color="#9ca3af").grid(
                row=0, column=0, columnspan=3, padx=10, pady=16, sticky="w"
            )
            self._update_summary()
            return

        row_idx = 0
        for item in vis_folders:
            path = str(item.get("path") or "").strip("/")
            name = str(item.get("name") or path.split("/")[-1])
            var = tk.BooleanVar(value=prev_checked.get(f"d:{path}", False))
            self._selected_vars[f"d:{path}"] = (True, item, var)

            left = ctk.CTkFrame(self.list_frame, fg_color="transparent")
            left.grid(row=row_idx, column=0, padx=(6, 4), pady=2, sticky="w")
            ctk.CTkCheckBox(
                left, text="", width=24, variable=var, command=self._on_check_changed
            ).pack(side="left", padx=(4, 2))
            ctk.CTkButton(
                left,
                text="Открыть",
                width=64,
                height=22,
                fg_color="#334155",
                hover_color="#475569",
                command=lambda p=path: self._on_open_folder(p),
            ).pack(side="left", padx=(2, 0))

            ctk.CTkLabel(self.list_frame, text=f"[Папка] {name}", anchor="w").grid(
                row=row_idx, column=1, padx=4, pady=2, sticky="ew"
            )
            ctk.CTkLabel(self.list_frame, text=self._format_folder_meta(item), text_color="#9ca3af").grid(
                row=row_idx, column=2, padx=(6, 10), pady=2, sticky="e"
            )
            row_idx += 1

        for item in vis_files:
            path = str(item.get("path") or "").strip("/")
            name = str(item.get("name") or path.split("/")[-1])
            size = int(item.get("size") or 0)
            var = tk.BooleanVar(value=prev_checked.get(f"f:{path}", False))
            self._selected_vars[f"f:{path}"] = (False, item, var)

            ctk.CTkCheckBox(
                self.list_frame, text="", width=24, variable=var, command=self._on_check_changed
            ).grid(row=row_idx, column=0, padx=(10, 4), pady=2, sticky="w")
            ctk.CTkLabel(self.list_frame, text=name, anchor="w").grid(
                row=row_idx, column=1, padx=4, pady=2, sticky="ew"
            )
            ctk.CTkLabel(
                self.list_frame, text=format_bytes(size) if size > 0 else "0 B", text_color="#9ca3af"
            ).grid(row=row_idx, column=2, padx=(6, 10), pady=2, sticky="e")
            row_idx += 1

        self._update_summary()

    def _on_check_changed(self) -> None:
        self._update_summary()
        if self._on_selection_changed:
            self._on_selection_changed()

    def _toggle_select_all(self) -> None:
        if not self._selected_vars:
            return
        all_checked = all(var.get() for _, _, var in self._selected_vars.values())
        target = not all_checked
        for _, _, var in self._selected_vars.values():
            var.set(target)
        self._on_check_changed()

    def _trigger_move_folders(self) -> None:
        if not self._on_move_folders:
            return
        folders, _ = self.get_selected()
        if folders:
            self._on_move_folders(folders)

    def _trigger_delete_folders(self) -> None:
        if not self._on_delete_folders:
            return
        folders, _ = self.get_selected()
        if folders:
            self._on_delete_folders(folders)

    @staticmethod
    def _format_folder_meta(item: dict) -> str:
        raw_size = item.get("size")
        raw_fcount = item.get("file_count")
        raw_count = item.get("count")
        if raw_fcount is not None:
            fcount = int(raw_fcount)
            sz = int(raw_size or 0)
            if fcount == 0 and sz == 0 and int(raw_count or 0) == 0:
                return "Папка · пусто"
            return f"Папка · {format_bytes(sz)} ({fcount} ф.)"
        if raw_size is not None:
            sz = int(raw_size)
            cnt = int(raw_count) if raw_count is not None else None
            if sz == 0 and (cnt is None or cnt == 0):
                return "Папка · пусто"
            if cnt is not None:
                return f"Папка · {format_bytes(sz)} ({cnt} об.)"
            return f"Папка · {format_bytes(sz)}"
        return "Папка"

    def _update_summary(self) -> None:
        folders, files = self.get_selected()
        folder_btn_state = "normal" if folders else "disabled"
        if self.btn_move_folders is not None:
            self.btn_move_folders.configure(state=folder_btn_state)
        if self.btn_delete_folders is not None:
            self.btn_delete_folders.configure(state=folder_btn_state)
        if not folders and not files:
            self.summary_var.set("Ничего не выбрано")
            self.btn_select_all.configure(text="Выбрать все")
            return
        parts = []
        if folders:
            folder_items = [
                item for is_dir, item, var in self._selected_vars.values()
                if is_dir and var.get()
            ]
            if folder_items and all(it.get("size") is not None for it in folder_items):
                total_f_sz = sum(int(it.get("size") or 0) for it in folder_items)
                if all(it.get("file_count") is not None for it in folder_items):
                    total_f_cnt = sum(int(it.get("file_count") or 0) for it in folder_items)
                    parts.append(f"папок: {len(folders)} ({format_bytes(total_f_sz)}, {total_f_cnt} ф.)")
                else:
                    parts.append(f"папок: {len(folders)} ({format_bytes(total_f_sz)})")
            else:
                parts.append(f"папок: {len(folders)}")
        if files:
            total_sz = sum(int(f.get("size") or 0) for f in files)
            parts.append(f"файлов: {len(files)} ({format_bytes(total_sz)})")
        self.summary_var.set("Выбрано: " + ", ".join(parts))
        all_checked = bool(self._selected_vars) and all(var.get() for _, _, var in self._selected_vars.values())
        self.btn_select_all.configure(text="Снять все" if all_checked else "Выбрать все")

    def get_selected(self) -> tuple[list[str], list[dict]]:
        sel_folders: list[str] = []
        sel_files: list[dict] = []
        for is_dir, item, var in self._selected_vars.values():
            if not var.get():
                continue
            if is_dir:
                sel_folders.append(str(item.get("path") or "").strip("/"))
            else:
                sel_files.append(item)
        return sel_folders, sel_files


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


def sort_modal_profile_values(modal_profiles: list[str], include_custom: bool = True) -> list[str]:
    """Сортирует профили Modal по алфавиту, сохраняя CUSTOM_MODAL_OPTION первым."""
    seen: set[str] = set()
    cleaned: list[str] = []
    for item in modal_profiles or []:
        name = (item or "").strip()
        if not name or name == CUSTOM_MODAL_OPTION or name in seen:
            continue
        seen.add(name)
        cleaned.append(name)
    cleaned.sort(key=str.casefold)
    if include_custom:
        return [CUSTOM_MODAL_OPTION] + cleaned
    return cleaned


class SearchableComboBox(ctk.CTkFrame):
    """Выпадающий список с полем поиска и прокруткой для длинных списков."""

    def __init__(
        self,
        master: tk.Misc,
        values: Optional[list[str]] = None,
        variable: Optional[tk.StringVar] = None,
        command: Optional[Callable[[str], None]] = None,
        search_placeholder: str = "Поиск профиля...",
        **kwargs,
    ):
        kwargs.setdefault("fg_color", "transparent")
        super().__init__(master, **kwargs)
        self.grid_columnconfigure(0, weight=1)

        self._values: list[str] = list(values or [])
        self._filtered_values: list[str] = list(self._values)
        self._variable = variable if variable is not None else tk.StringVar(
            value=self._values[0] if self._values else ""
        )
        self._command = command
        self._search_placeholder = search_placeholder
        self._state = "normal"

        self._popup: Optional[ctk.CTkToplevel] = None
        self._search_var: Optional[tk.StringVar] = None
        self._search_entry: Optional[ctk.CTkEntry] = None
        self._listbox: Optional[tk.Listbox] = None
        self._prev_grab: Optional[tk.Misc] = None
        self._last_close_ts: float = 0.0

        self._display_entry = ctk.CTkEntry(
            self,
            textvariable=self._variable,
            state="readonly",
        )
        self._display_entry.grid(row=0, column=0, sticky="ew")

        self._arrow_btn = ctk.CTkButton(
            self,
            text="▾",
            width=30,
            fg_color=("#d1d5db", "#3b3b3b"),
            hover_color=("#9ca3af", "#4b5563"),
            text_color=("#111827", "#f3f4f6"),
            command=self._toggle_popup,
        )
        self._arrow_btn.grid(row=0, column=1, padx=(4, 0))

        self._display_entry.bind("<Button-1>", lambda _e: self._toggle_popup())
        self._display_entry.bind("<Down>", lambda _e: self._open_popup())
        self._display_entry.bind("<Return>", lambda _e: self._open_popup())
        self._display_entry.bind("<space>", lambda _e: self._open_popup())

    def get(self) -> str:
        return self._variable.get()

    def set(self, value: str) -> None:
        self._variable.set(value)

    def cget(self, attribute_name: str):
        if attribute_name == "values":
            return list(self._values)
        if attribute_name == "state":
            return self._state
        return super().cget(attribute_name)

    def configure(self, require_redraw: bool = False, **kwargs):
        if "values" in kwargs:
            self._values = list(kwargs.pop("values") or [])
            self._filtered_values = list(self._values)
            if self._popup is not None and self._popup.winfo_exists():
                self._refresh_listbox()
        if "state" in kwargs:
            self._state = str(kwargs.pop("state"))
            btn_state = "disabled" if self._state == "disabled" else "normal"
            self._arrow_btn.configure(state=btn_state)
        if "command" in kwargs:
            self._command = kwargs.pop("command")
        if kwargs:
            super().configure(require_redraw=require_redraw, **kwargs)

    def filter_values(self, query: str) -> list[str]:
        q = (query or "").strip().casefold()
        if not q:
            return list(self._values)
        return [item for item in self._values if q in item.casefold()]

    def _toggle_popup(self) -> None:
        if self._popup is not None and self._popup.winfo_exists():
            self._close_popup()
        else:
            self._open_popup()

    def _open_popup(self) -> None:
        if self._state == "disabled" or not self._values:
            return
        if self._popup is not None and self._popup.winfo_exists():
            return
        if time.monotonic() - self._last_close_ts < 0.15:
            return

        self.update_idletasks()
        root = self.winfo_toplevel()
        self._prev_grab = self.grab_current()

        popup = ctk.CTkToplevel(self)
        popup.withdraw()
        popup.overrideredirect(True)
        popup.transient(root)
        popup.attributes("-topmost", True)
        self._popup = popup

        container = ctk.CTkFrame(
            popup,
            corner_radius=8,
            border_width=1,
            border_color="#4b5563",
            fg_color="#23272e",
        )
        container.pack(fill="both", expand=True)
        container.grid_columnconfigure(0, weight=1)
        container.grid_rowconfigure(1, weight=1)

        self._search_var = tk.StringVar()
        self._search_entry = ctk.CTkEntry(
            container,
            textvariable=self._search_var,
            placeholder_text=self._search_placeholder,
            height=30,
        )
        self._search_entry.grid(row=0, column=0, padx=8, pady=(8, 6), sticky="ew")

        list_frame = ctk.CTkFrame(container, fg_color="transparent")
        list_frame.grid(row=1, column=0, padx=8, pady=(0, 8), sticky="nsew")
        list_frame.grid_columnconfigure(0, weight=1)
        list_frame.grid_rowconfigure(0, weight=1)

        self._listbox = tk.Listbox(
            list_frame,
            bg="#2b2b2b",
            fg="#f3f4f6",
            selectbackground="#2563eb",
            selectforeground="#ffffff",
            activestyle="none",
            borderwidth=0,
            highlightthickness=0,
            exportselection=False,
            font=("Segoe UI", 11),
        )
        self._listbox.grid(row=0, column=0, sticky="nsew")

        scrollbar = ctk.CTkScrollbar(list_frame, command=self._listbox.yview)
        scrollbar.grid(row=0, column=1, padx=(4, 0), sticky="ns")
        self._listbox.configure(yscrollcommand=scrollbar.set)

        self._refresh_listbox()

        self._search_var.trace_add("write", lambda *_a: self._refresh_listbox())
        self._search_entry.bind("<Down>", self._on_search_down)
        self._search_entry.bind("<Up>", self._on_search_up)
        self._search_entry.bind("<Return>", self._on_confirm_selection)
        self._search_entry.bind("<Escape>", lambda _e: self._close_popup())

        self._listbox.bind("<ButtonRelease-1>", self._on_listbox_click)
        self._listbox.bind("<Return>", self._on_confirm_selection)
        self._listbox.bind("<Escape>", lambda _e: self._close_popup())

        popup.bind("<Button-1>", self._on_popup_outside_click)
        popup.bind("<Escape>", lambda _e: self._close_popup())
        popup.bind("<FocusOut>", self._on_popup_focus_out)

        popup_w = max(self.winfo_width(), 280)
        row_count = max(1, min(len(self._values), 11))
        popup_h = min(340, 58 + row_count * 24)
        x = self.winfo_rootx()
        y_below = self.winfo_rooty() + self.winfo_height() + 2
        y_above = self.winfo_rooty() - popup_h - 2
        screen_h = self.winfo_screenheight()
        screen_w = self.winfo_screenwidth()

        if x + popup_w > screen_w - 8:
            x = max(8, screen_w - popup_w - 8)
        y = y_above if (y_below + popup_h > screen_h - 40 and y_above >= 16) else y_below

        popup.update_idletasks()
        popup.geometry(f"{popup_w}x{popup_h}+{x}+{y}")
        popup.deiconify()
        popup.lift()
        popup.grab_set()
        self._search_entry.focus_set()

    def _refresh_listbox(self) -> None:
        if self._listbox is None or not self._listbox.winfo_exists():
            return
        query = self._search_var.get() if self._search_var is not None else ""
        self._filtered_values = self.filter_values(query)
        self._listbox.delete(0, tk.END)
        for item in self._filtered_values:
            self._listbox.insert(tk.END, item)

        if not self._filtered_values:
            return

        current = self._variable.get()
        if not query.strip() and current in self._filtered_values:
            idx = self._filtered_values.index(current)
        else:
            idx = 0
        self._listbox.selection_clear(0, tk.END)
        self._listbox.selection_set(idx)
        self._listbox.activate(idx)
        self._listbox.see(idx)

    def _move_selection(self, delta: int) -> str:
        if self._listbox is None or not self._filtered_values:
            return "break"
        sel = self._listbox.curselection()
        cur = sel[0] if sel else 0
        nxt = max(0, min(len(self._filtered_values) - 1, cur + delta))
        self._listbox.selection_clear(0, tk.END)
        self._listbox.selection_set(nxt)
        self._listbox.activate(nxt)
        self._listbox.see(nxt)
        return "break"

    def _on_search_down(self, _event: tk.Event) -> str:
        return self._move_selection(1)

    def _on_search_up(self, _event: tk.Event) -> str:
        return self._move_selection(-1)

    def _on_listbox_click(self, event: tk.Event) -> None:
        if self._listbox is None or not self._filtered_values:
            return
        idx = self._listbox.nearest(event.y)
        if 0 <= idx < len(self._filtered_values):
            self._select_value(self._filtered_values[idx])

    def _on_confirm_selection(self, _event: tk.Event) -> str:
        if self._listbox is None or not self._filtered_values:
            return "break"
        sel = self._listbox.curselection()
        idx = sel[0] if sel else 0
        if 0 <= idx < len(self._filtered_values):
            self._select_value(self._filtered_values[idx])
        return "break"

    def _select_value(self, value: str) -> None:
        self._variable.set(value)
        self._close_popup()
        if self._command is not None:
            self._command(value)

    def _on_popup_outside_click(self, event: tk.Event) -> None:
        if self._popup is None or not self._popup.winfo_exists():
            return
        px = self._popup.winfo_rootx()
        py = self._popup.winfo_rooty()
        pw = self._popup.winfo_width()
        ph = self._popup.winfo_height()
        if not (px <= event.x_root <= px + pw and py <= event.y_root <= py + ph):
            self._close_popup()

    def _on_popup_focus_out(self, _event: tk.Event) -> None:
        if self._popup is None or not self._popup.winfo_exists():
            return
        self.after(20, self._check_popup_focus)

    def _check_popup_focus(self) -> None:
        if self._popup is None or not self._popup.winfo_exists():
            return
        try:
            focused = self._popup.focus_get()
        except Exception:
            focused = None
        if focused is None:
            self._close_popup()
            return
        w: Optional[tk.Misc] = focused
        while w is not None:
            if w == self._popup:
                return
            w = w.master
        self._close_popup()

    def _close_popup(self) -> None:
        popup = self._popup
        self._popup = None
        self._search_var = None
        self._search_entry = None
        self._listbox = None
        self._last_close_ts = time.monotonic()

        if popup is not None and popup.winfo_exists():
            try:
                popup.grab_release()
            except Exception:
                pass
            try:
                popup.destroy()
            except Exception:
                pass

        prev = self._prev_grab
        self._prev_grab = None
        if prev is not None and prev != popup:
            try:
                if prev.winfo_exists():
                    prev.grab_set()
            except Exception:
                pass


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

        sorted_modal_profiles = sort_modal_profile_values(modal_profiles, include_custom=False)

        # Выбираем профиль по умолчанию: активный (если ещё не добавлен) или первый недобавленный.
        existing_modal_names = {
            (p.modal_profile or infer_modal_profile_from_url(p.server_url)).lower()
            for p in existing_profiles
        }
        default_modal = CUSTOM_MODAL_OPTION
        if active_modal_profile and active_modal_profile.lower() not in existing_modal_names:
            default_modal = active_modal_profile
        else:
            for mp in sorted_modal_profiles:
                if mp.lower() not in existing_modal_names:
                    default_modal = mp
                    break
            else:
                if active_modal_profile:
                    default_modal = active_modal_profile
                elif sorted_modal_profiles:
                    default_modal = sorted_modal_profiles[0]

        form = ctk.CTkFrame(self, corner_radius=10)
        form.grid(row=0, column=0, padx=14, pady=(14, 8), sticky="new")
        form.grid_columnconfigure(1, weight=1)

        # Профиль Modal
        ctk.CTkLabel(form, text="Профиль Modal (~/.modal.toml):").grid(
            row=0, column=0, padx=12, pady=(12, 6), sticky="w"
        )
        profile_values = sort_modal_profile_values(sorted_modal_profiles)
        self.modal_profile_var = tk.StringVar(value=default_modal)
        self.modal_combo = SearchableComboBox(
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


class ModalCreateFolderDialog(ctk.CTkToplevel):
    """Компактный диалог создания новой папки на Modal."""

    def __init__(self, parent: "ModalCloudDriveApp", base_folder: str = ""):
        super().__init__(parent)
        self.base_folder = normalize_rel_path(base_folder)
        self.result: Optional[str] = None

        self.title("Новая папка на Modal")
        self.geometry("500x200")
        self.resizable(False, False)
        if parent.winfo_viewable():
            self.transient(parent)
        self.grab_set()
        try:
            self.lift()
            self.attributes("-topmost", True)
            self.after(150, lambda: self.attributes("-topmost", False) if self.winfo_exists() else None)
        except Exception:
            pass
        self.grid_columnconfigure(0, weight=1)

        box = ctk.CTkFrame(self, corner_radius=10)
        box.grid(row=0, column=0, padx=16, pady=(16, 10), sticky="nsew")
        box.grid_columnconfigure(0, weight=1)

        if self.base_folder:
            prompt_text = (
                f"Родительская папка в Modal: «{self.base_folder}»\n"
                "(введите имя подпапки или начните путь с / для создания от корня)"
            )
        else:
            prompt_text = (
                "Введите имя или путь новой папки в корне хранилища Modal\n"
                "(например: Backups или Models/LoRA):"
            )

        ctk.CTkLabel(
            box,
            text=prompt_text,
            justify="left",
            wraplength=455,
            text_color="#d1d5db",
        ).grid(row=0, column=0, padx=12, pady=(12, 8), sticky="w")

        self.name_var = tk.StringVar()
        self.name_entry = ctk.CTkEntry(
            box,
            textvariable=self.name_var,
            placeholder_text="Имя папки или путь/подпапка",
        )
        self.name_entry.grid(row=1, column=0, padx=12, pady=(0, 12), sticky="ew")

        btns = ctk.CTkFrame(self, fg_color="transparent")
        btns.grid(row=1, column=0, padx=16, pady=(0, 14), sticky="ew")
        btns.grid_columnconfigure(0, weight=1)

        ctk.CTkButton(btns, text="Отмена", fg_color="#374151", width=110, command=self._cancel).grid(
            row=0, column=1, padx=(0, 8)
        )
        ctk.CTkButton(
            btns,
            text="Создать",
            fg_color="#10b981",
            hover_color="#059669",
            width=120,
            command=self._submit,
        ).grid(row=0, column=2)

        self.bind("<Return>", lambda _e: self._submit())
        self.bind("<Escape>", lambda _e: self._cancel())
        self.after(50, self.name_entry.focus_set)

    def _submit(self) -> None:
        raw = (self.name_var.get() or "").strip().replace("\\", "/")
        if not raw:
            messagebox.showerror("Новая папка", "Введите имя папки.", parent=self)
            return
        from_root = raw.startswith("/")
        clean = normalize_rel_path(raw) if (from_root or not self.base_folder) else normalize_rel_path(f"{self.base_folder}/{raw}")
        parts = [p for p in clean.split("/") if p]
        if not parts or any(p.startswith(".") for p in parts):
            messagebox.showerror("Новая папка", "Недопустимое имя папки (служебные имена с '.' запрещены).", parent=self)
            return
        self.result = clean
        self.destroy()

    def _cancel(self) -> None:
        self.result = None
        self.destroy()


class ModalMoveFolderDialog(ctk.CTkToplevel):
    """Компактный диалог выбора папки назначения при перемещении папок на Modal."""

    def __init__(
        self,
        parent: "ModalCloudDriveApp",
        folder_paths: list[str],
        available_folders: list[str],
    ):
        super().__init__(parent)
        self.folder_paths = [normalize_rel_path(p) for p in folder_paths if normalize_rel_path(p)]
        self.result: Optional[str] = None

        self.title("Переместить папку на Modal")
        self.geometry("520x210")
        self.resizable(False, False)
        if parent.winfo_viewable():
            self.transient(parent)
        self.grab_set()
        try:
            self.lift()
            self.attributes("-topmost", True)
            self.after(150, lambda: self.attributes("-topmost", False) if self.winfo_exists() else None)
        except Exception:
            pass
        self.grid_columnconfigure(0, weight=1)

        box = ctk.CTkFrame(self, corner_radius=10)
        box.grid(row=0, column=0, padx=16, pady=(16, 10), sticky="nsew")
        box.grid_columnconfigure(0, weight=1)

        if len(self.folder_paths) == 1:
            prompt_text = f"Куда переместить папку «{self.folder_paths[0]}»?\nВыберите существующую папку или введите путь (/ = корень):"
        else:
            prompt_text = f"Куда переместить выбранные папки ({len(self.folder_paths)} шт.)?\nВыберите существующую папку или введите путь (/ = корень):"

        ctk.CTkLabel(
            box,
            text=prompt_text,
            justify="left",
            wraplength=475,
            text_color="#d1d5db",
        ).grid(row=0, column=0, padx=12, pady=(12, 8), sticky="w")

        valid_targets: list[str] = ["/"]
        seen = {"/"}
        for raw in available_folders:
            norm = normalize_rel_path(raw)
            if not norm or norm in seen:
                continue
            # Нельзя переместить папку в саму себя или свою подпапку
            if any(norm == src or norm.startswith(src + "/") for src in self.folder_paths):
                continue
            seen.add(norm)
            valid_targets.append(norm)

        default_target = "/"
        if len(self.folder_paths) == 1 and "/" in self.folder_paths[0]:
            parent_dir = self.folder_paths[0].rsplit("/", 1)[0]
            if parent_dir in seen:
                default_target = parent_dir

        self.dest_var = tk.StringVar(value=default_target)
        self.dest_combo = ctk.CTkComboBox(
            box,
            variable=self.dest_var,
            values=valid_targets,
        )
        self.dest_combo.grid(row=1, column=0, padx=12, pady=(0, 12), sticky="ew")

        btns = ctk.CTkFrame(self, fg_color="transparent")
        btns.grid(row=1, column=0, padx=16, pady=(0, 14), sticky="ew")
        btns.grid_columnconfigure(0, weight=1)

        ctk.CTkButton(btns, text="Отмена", fg_color="#374151", width=110, command=self._cancel).grid(
            row=0, column=1, padx=(0, 8)
        )
        ctk.CTkButton(
            btns,
            text="Переместить",
            fg_color="#2563eb",
            hover_color="#1d4ed8",
            width=130,
            command=self._submit,
        ).grid(row=0, column=2)

        self.bind("<Return>", lambda _e: self._submit())
        self.bind("<Escape>", lambda _e: self._cancel())

    def _submit(self) -> None:
        raw = (self.dest_var.get() or "").strip().replace("\\", "/")
        clean = "" if raw in ("", "/") else normalize_rel_path(raw)
        if clean and any(clean == src or clean.startswith(src + "/") for src in self.folder_paths):
            messagebox.showerror("Перемещение папки", "Нельзя переместить папку внутрь самой себя.", parent=self)
            return
        self.result = clean
        self.destroy()

    def _cancel(self) -> None:
        self.result = None
        self.destroy()


class ModalCloudDriveApp(ctk.CTk):
    """Главное окно управления ModalCloud Drive с поддержкой множества серверов и томов."""

    _DEFAULT_WINDOW_WIDTH = 1220
    _DEFAULT_WINDOW_HEIGHT = 740
    _MIN_WINDOW_WIDTH = 1060
    _MIN_WINDOW_HEIGHT = 620

    def __init__(self, project_root: Path, reconnect_profile_ids: Optional[list[str]] = None):
        set_process_app_user_model_id()
        super().__init__()
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("green")

        self.project_root = Path(project_root).resolve()
        self.app_dir = default_app_dir()
        self.icon_path = ensure_icon_file(self.app_dir)
        ensure_launcher_executable(self.app_dir, self.icon_path, self.project_root)
        ensure_start_menu_shortcut(self.icon_path, self.project_root)
        self.store = ProfileStore(self.app_dir)

        self.title("ModalCloud Drive — Проводник Windows")
        self.minsize(self._MIN_WINDOW_WIDTH, self._MIN_WINDOW_HEIGHT)
        self._window_geometry_ready = False
        self._window_save_job: Optional[str] = None
        self._last_normal_geometry = f"{self._DEFAULT_WINDOW_WIDTH}x{self._DEFAULT_WINDOW_HEIGHT}"
        self._last_saved_window_state: Optional[dict] = None
        self._restore_window_geometry()
        self.bind("<Configure>", self._on_window_configure, add="+")
        self.after(250, self._mark_window_geometry_ready)
        self._tk_icon_applied = False
        self._apply_taskbar_icon()
        self.after(150, self._apply_taskbar_icon)
        self.after(350, self._apply_taskbar_icon)
        self.bind("<Map>", self._on_root_map, add="+")

        self.profiles: dict[str, VaultProfile] = {}
        self.engines: dict[str, SyncEngine] = {}
        self.selected_profile_id: Optional[str] = None
        self._profile_statuses: dict[str, str] = {}
        self._profile_stats: dict[str, dict] = {}
        self._connecting_ids: set[str] = set()
        self._restoring_ui_state: bool = False

        gd_cfg = load_gdrive_settings()
        self._gdrive_saved_client_id = gd_cfg.get("client_id", "")
        self._gdrive_saved_client_secret = gd_cfg.get("client_secret", "")
        self._gdrive_saved_accounts: dict[str, dict] = dict(gd_cfg.get("accounts") or {})
        self._gdrive_active_email: str = str(gd_cfg.get("active_email") or "")
        self._gdrive_ui_state: dict[str, Any] = dict(gd_cfg.get("ui_state") or {})
        saved_export_email = str(self._gdrive_ui_state.get("export_email") or "").strip().lower()
        if saved_export_email and saved_export_email in self._gdrive_saved_accounts:
            self._gdrive_export_email: str = saved_export_email
        elif self._gdrive_active_email in self._gdrive_saved_accounts:
            self._gdrive_export_email = self._gdrive_active_email
        else:
            self._gdrive_export_email = next(iter(self._gdrive_saved_accounts), "")
        self._gdrive_tokens: dict[str, dict] = {}
        saved_crumbs = self._gdrive_ui_state.get("crumbs")
        if (
            isinstance(saved_crumbs, list)
            and saved_crumbs
            and all(isinstance(c, (list, tuple)) and len(c) == 2 and c[0] for c in saved_crumbs)
        ):
            self._gdrive_crumbs: list[tuple[str, str]] = [(str(c[0]), str(c[1])) for c in saved_crumbs]
        else:
            self._gdrive_crumbs = [("root", "Мой диск")]
        saved_export_crumbs = self._gdrive_ui_state.get("export_crumbs")
        if (
            saved_export_email
            and saved_export_email == self._gdrive_export_email
            and isinstance(saved_export_crumbs, list)
            and saved_export_crumbs
            and all(isinstance(c, (list, tuple)) and len(c) == 2 and c[0] for c in saved_export_crumbs)
        ):
            self._gdrive_export_crumbs: list[tuple[str, str]] = [(str(c[0]), str(c[1])) for c in saved_export_crumbs]
        else:
            self._gdrive_export_crumbs = [("root", "Мой диск")]
        self._gdrive_export_folder_map: dict[str, tuple[str, str]] = {}
        self._gdrive_export_folder_gen: int = 0

        saved_d2d_email = str(self._gdrive_ui_state.get("d2d_email") or "").strip().lower()
        if saved_d2d_email and saved_d2d_email in self._gdrive_saved_accounts:
            self._gdrive_d2d_email: str = saved_d2d_email
        else:
            other_acc = next(
                (em for em in self._gdrive_saved_accounts if em != self._gdrive_active_email),
                "",
            )
            self._gdrive_d2d_email = other_acc or (
                self._gdrive_active_email if self._gdrive_active_email in self._gdrive_saved_accounts
                else next(iter(self._gdrive_saved_accounts), "")
            )
        saved_d2d_crumbs = self._gdrive_ui_state.get("d2d_crumbs")
        if (
            saved_d2d_email
            and saved_d2d_email == self._gdrive_d2d_email
            and isinstance(saved_d2d_crumbs, list)
            and saved_d2d_crumbs
            and all(isinstance(c, (list, tuple)) and len(c) == 2 and c[0] for c in saved_d2d_crumbs)
        ):
            self._gdrive_d2d_crumbs: list[tuple[str, str]] = [(str(c[0]), str(c[1])) for c in saved_d2d_crumbs]
        else:
            self._gdrive_d2d_crumbs = [("root", "Мой диск")]
        self._gdrive_d2d_folder_map: dict[str, tuple[str, str]] = {}
        self._gdrive_d2d_folder_gen: int = 0
        self._gdrive_d2d_items: list[dict] = []
        self._gdrive_d2d_folder_meta_labels: dict[str, ctk.CTkLabel] = {}
        self._gdrive_items: list[dict] = []
        self._gdrive_selected_vars: dict[str, tk.BooleanVar] = {}
        self._gdrive_folder_size_cache: dict[tuple[str, str], dict[str, int]] = {}
        self._gdrive_folder_meta_labels: dict[str, ctk.CTkLabel] = {}
        self._gdrive_list_gen: int = 0
        self._gdrive_jobs: list[dict] = []
        self._gdrive_job_speed_cache: dict[str, dict[str, float]] = {}
        self._gdrive_job_widgets: dict[str, dict] = {}
        self._gdrive_jobs_empty_lbl: Optional[ctk.CTkLabel] = None
        self._gdrive_font_bold = ctk.CTkFont(weight="bold")
        self._gdrive_font_small = ctk.CTkFont(size=11)
        self._gdrive_font_normal = ctk.CTkFont()
        self._gdrive_poll_scheduled = False
        self._gdrive_poll_errors = 0
        self._gdrive_completed_imports: set[str] = set()
        self._gdrive_completed_d2d: set[str] = set()
        self._gdrive_remote_folders: list[str] = []
        self._cached_passwords: dict[str, str] = {}
        self._sidebar_cards: dict[str, ctk.CTkFrame] = {}

        self._tray_icon = None
        self._tray_thread: Optional[threading.Thread] = None
        self._is_quitting = False
        self._tree_entries: list[TreeEntryView] = []
        self._expanded_dirs: dict[str, set[str]] = {}
        self._tree_visible_limit: int = 100
        self._tree_render_gen: int = 0
        self._tree_font_bold = ctk.CTkFont(size=13, weight="bold")
        self._tree_font_normal = ctk.CTkFont(size=13, weight="normal")
        self._tree_font_small = ctk.CTkFont(size=12)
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
        self._compute_modal_urls: dict[str, str] = {}

        self.ipc = LocalIpcServer(self.app_dir, self._handle_ipc)
        self.ipc.start()

        self._build_ui()
        self._load_initial_profiles()
        self._start_tray()
        self.protocol("WM_DELETE_WINDOW", self._on_window_close)
        self._main_thread_id = threading.get_ident()
        self.after(40, self._poll_ui_queue)
        if self._pending_reconnect_ids:
            self.after(250, self._run_pending_reconnects)

    def _on_root_map(self, event=None) -> None:
        if event is not None and getattr(event, "widget", None) is not self:
            return
        self._apply_taskbar_icon()

    @staticmethod
    def _parse_window_geometry(geom: str) -> Optional[tuple[int, int, Optional[int], Optional[int]]]:
        m = re.match(r"^(\d+)x(\d+)(?:([+-]-?\d+)([+-]-?\d+))?$", (geom or "").strip())
        if not m:
            return None
        w = int(m.group(1))
        h = int(m.group(2))
        raw_x, raw_y = m.group(3), m.group(4)
        x = int(raw_x[1:] if raw_x.startswith("+-") else raw_x) if raw_x is not None else None
        y = int(raw_y[1:] if raw_y.startswith("+-") else raw_y) if raw_y is not None else None
        return w, h, x, y

    def _restore_window_geometry(self) -> None:
        win_state = self.store.get_window_state()
        geom = f"{self._DEFAULT_WINDOW_WIDTH}x{self._DEFAULT_WINDOW_HEIGHT}"
        parsed = self._parse_window_geometry(str(win_state.get("geometry") or ""))
        if parsed is not None:
            w, h, x, y = parsed
            if w >= 200 and h >= 200:
                w = max(w, self._MIN_WINDOW_WIDTH)
                h = max(h, self._MIN_WINDOW_HEIGHT)
                geom = f"{w}x{h}{x:+d}{y:+d}" if (x is not None and y is not None) else f"{w}x{h}"
        self._last_normal_geometry = geom
        self._last_saved_window_state = {
            "geometry": geom,
            "maximized": bool(win_state.get("maximized")),
        }
        self.geometry(geom)
        if win_state.get("maximized"):
            self.after(50, self._restore_maximized_state)

    def _restore_maximized_state(self) -> None:
        if not getattr(self, "_is_quitting", False):
            try:
                self.state("zoomed")
            except Exception:
                pass

    def _mark_window_geometry_ready(self) -> None:
        self._window_geometry_ready = True

    def _on_window_configure(self, event=None) -> None:
        if event is not None and getattr(event, "widget", None) is not self:
            return
        if not getattr(self, "_window_geometry_ready", False) or getattr(self, "_is_quitting", False):
            return
        if self._window_save_job is not None:
            try:
                self.after_cancel(self._window_save_job)
            except Exception:
                pass
        self._window_save_job = self.after(350, self._save_window_geometry)

    def _save_window_geometry(self) -> None:
        if "store" not in self.__dict__:
            return
        save_job = self.__dict__.get("_window_save_job")
        if save_job is not None:
            try:
                self.after_cancel(save_job)
            except Exception:
                pass
            self._window_save_job = None
        try:
            st = self.state()
            if st in ("withdrawn", "iconic"):
                return
            is_zoomed = st == "zoomed"
            if not is_zoomed:
                geom = self.geometry()
                parsed = self._parse_window_geometry(geom)
                if parsed is not None and parsed[0] >= 200 and parsed[1] >= 200:
                    w = max(parsed[0], self._MIN_WINDOW_WIDTH)
                    h = max(parsed[1], self._MIN_WINDOW_HEIGHT)
                    x, y = parsed[2], parsed[3]
                    self._last_normal_geometry = (
                        f"{w}x{h}{x:+d}{y:+d}" if (x is not None and y is not None) else f"{w}x{h}"
                    )
            new_state = {
                "geometry": self._last_normal_geometry,
                "maximized": is_zoomed,
            }
            if new_state != self._last_saved_window_state:
                self.store.save_window_state(new_state)
                self._last_saved_window_state = dict(new_state)
        except Exception:
            pass

    def _apply_taskbar_icon(self) -> None:
        try:
            if not getattr(self, "_tk_icon_applied", False):
                self._tk_icon_applied = True
                self.iconbitmap(str(self.icon_path))
                self.wm_iconbitmap(default=str(self.icon_path))
                if not getattr(self, "_tk_icon_photos", None):
                    self._tk_icon_photos = [
                        ImageTk.PhotoImage(create_modalcloud_icon_image(sz))
                        for sz in (16, 32, 48, 64)
                    ]
                self.iconphoto(True, *self._tk_icon_photos)
            hwnd = 0
            try:
                frame_hex = self.wm_frame()
                if frame_hex:
                    hwnd = int(frame_hex, 16)
            except Exception:
                hwnd = 0
            if not hwnd:
                try:
                    hwnd = int(self.winfo_id())
                except Exception:
                    hwnd = 0
            if hwnd:
                apply_window_icon(hwnd, self.icon_path, project_root=self.project_root)
        except Exception:
            pass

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

        self.btn_stop_transfer = ctk.CTkButton(
            btn_bar,
            text="Остановить",
            width=110,
            fg_color="#dc2626",
            hover_color="#b91c1c",
            command=self._stop_transfer_clicked,
            state="disabled",
        )
        self.btn_stop_transfer.pack(side="left", padx=4)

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
        self.tabs = ctk.CTkTabview(self, command=self._on_tab_changed)
        self.tabs.grid(row=1, column=1, padx=(6, 14), pady=(4, 12), sticky="nsew")

        self.tab_connect = self.tabs.add("Диск и подключение")
        self.tab_files = self.tabs.add("Файлы и размещение")
        self.tab_settings = self.tabs.add("Журнал и настройки")
        self.tab_gdrive = self.tabs.add("Google Drive")
        self.tab_m2m = self.tabs.add("Modal <-> Modal")

        self._build_connect_tab()
        self._build_files_tab()
        self._build_settings_tab()
        self._build_gdrive_tab()
        self._build_modal_transfer_tab()

        saved_tab = str(self._gdrive_ui_state.get("active_tab") or "").strip()
        if saved_tab in ("Диск и подключение", "Файлы и размещение", "Журнал и настройки", "Google Drive", "Modal <-> Modal"):
            self._restoring_ui_state = True
            try:
                self.tabs.set(saved_tab)
            finally:
                self._restoring_ui_state = False
            if saved_tab == "Google Drive":
                self.after(300, self._gdrive_restore_session_data)
            elif saved_tab == "Modal <-> Modal":
                self.after(300, self._m2m_on_tab_shown)

    def _save_ui_session_state(self) -> None:
        if getattr(self, "_restoring_ui_state", False):
            return
        try:
            target_folder = (
                (self.gdrive_target_folder_var.get() or "/")
                if hasattr(self, "gdrive_target_folder_var")
                else None
            )
            target_folders = dict(self._gdrive_ui_state.get("target_folders") or {})
            if self.selected_profile_id and target_folder is not None:
                target_folders[self.selected_profile_id] = target_folder

            public_urls = (
                self.gdrive_public_urls_box.get("1.0", "end-1c")
                if hasattr(self, "gdrive_public_urls_box")
                else None
            )
            updates = {
                "active_tab": self.tabs.get() if "tabs" in self.__dict__ else None,
                "mode": self.gdrive_mode_var.get() if "gdrive_mode_var" in self.__dict__ else None,
                "jobs_collapsed": (
                    bool(self._gdrive_jobs_collapsed)
                    if "_gdrive_jobs_collapsed" in self.__dict__
                    else None
                ),
                "target_folder": target_folder,
                "target_folders": target_folders,
                "crumbs": [[cid, cname] for cid, cname in self._gdrive_crumbs] if self._gdrive_crumbs else None,
                "export_crumbs": (
                    [[cid, cname] for cid, cname in self._gdrive_export_crumbs]
                    if getattr(self, "_gdrive_export_crumbs", None)
                    else None
                ),
                "export_email": self._gdrive_export_email if hasattr(self, "_gdrive_export_email") else None,
                "d2d_crumbs": (
                    [[cid, cname] for cid, cname in self._gdrive_d2d_crumbs]
                    if getattr(self, "_gdrive_d2d_crumbs", None)
                    else None
                ),
                "d2d_email": self._gdrive_d2d_email if hasattr(self, "_gdrive_d2d_email") else None,
                "public_name": self.gdrive_public_name_var.get() if hasattr(self, "gdrive_public_name_var") else None,
                "public_urls": public_urls,
            }
            for k, v in updates.items():
                if v is not None:
                    self._gdrive_ui_state[k] = v
            save_gdrive_ui_state(**updates)
        except Exception:
            pass

    def _gdrive_restore_session_data(self) -> None:
        self._gdrive_fetch_remote_folders_async(quiet=True)
        self._gdrive_refresh_jobs_async(quiet=True)
        if self._gdrive_active_email and self._gdrive_saved_client_id:
            self._gdrive_refresh_drive_list()
        if self._gdrive_export_email and self._gdrive_saved_client_id:
            self._gdrive_refresh_export_drive_folders(quiet=True)
        if self._gdrive_d2d_email and self._gdrive_saved_client_id:
            self._gdrive_refresh_d2d_drive_folders(quiet=True)

    def _on_tab_changed(self) -> None:
        self._save_ui_session_state()
        cur_tab = self.tabs.get()
        if cur_tab == "Google Drive":
            self._gdrive_fetch_remote_folders_async(quiet=True)
            self._gdrive_refresh_export_choices()
            if (
                self._gdrive_export_email
                and self._gdrive_saved_client_id
                and not getattr(self, "_gdrive_export_folder_map", None)
            ):
                self._gdrive_refresh_export_drive_folders(quiet=True)
            if (
                self._gdrive_d2d_email
                and self._gdrive_saved_client_id
                and not getattr(self, "_gdrive_d2d_folder_map", None)
            ):
                self._gdrive_refresh_d2d_drive_folders(quiet=True)
        elif cur_tab == "Modal <-> Modal":
            self._m2m_on_tab_shown()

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
        mp_values = sort_modal_profile_values(self._modal_profiles)
        self.modal_profile_var = tk.StringVar(value=CUSTOM_MODAL_OPTION)
        self.modal_profile_combo = SearchableComboBox(form, values=mp_values, variable=self.modal_profile_var)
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
        self.poll_var = tk.StringVar(value="0")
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
        ).grid(row=3, column=0, columnspan=2, padx=12, pady=4, sticky="w")

        self.auto_cloud_only_var = tk.BooleanVar(value=True)
        ctk.CTkCheckBox(
            cfg_frame,
            text="Новые папки из облака — только в облаке (не скачивать на ПК автоматически)",
            variable=self.auto_cloud_only_var,
        ).grid(row=4, column=0, columnspan=2, padx=12, pady=(4, 10), sticky="w")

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
        self.auto_cloud_only_var.set(getattr(prof, "auto_cloud_only_new_folders", True))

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
        self._tree_visible_limit = 100
        self._refresh_tree_async(force=True)
        if hasattr(self, "gdrive_target_folder_var"):
            self._gdrive_remote_folders = []
            saved_map = self._gdrive_ui_state.get("target_folders")
            saved_for_profile = (
                str(saved_map.get(profile_id) or "").strip()
                if isinstance(saved_map, dict)
                else ""
            )
            restored_target = (
                saved_for_profile
                or str(self._gdrive_ui_state.get("target_folder") or "").strip()
                or normalize_rel_path(prof.cloud_base)
                or "/"
            )
            self._restoring_ui_state = True
            try:
                self.gdrive_target_folder_var.set(restored_target)
            finally:
                self._restoring_ui_state = False
            self._gdrive_refresh_folder_choices()
            self._gdrive_refresh_export_choices()
            self._gdrive_fetch_remote_folders_async(quiet=True)
            self._gdrive_refresh_jobs_async(quiet=True)

    def _sync_ui_for_selected_profile(self) -> None:
        pid = self.selected_profile_id
        eng = self.engines.get(pid) if pid else None
        prof = self.profiles.get(pid) if pid else None
        is_conn = bool(eng and eng.is_connected)
        is_busy = bool(pid and pid in self._connecting_ids)

        if is_busy:
            self.btn_connect_toggle.configure(state="disabled", text="Подключение...")
            self.btn_sync_now.configure(state="disabled")
            self.btn_stop_transfer.configure(state="disabled")
            self._set_inputs_enabled(False)
        elif is_conn:
            self.btn_connect_toggle.configure(
                state="normal",
                text="Отсоединить диск (временно)",
                fg_color="#b45309",
                hover_color="#92400e",
            )
            self.btn_sync_now.configure(state="normal")
            self.btn_stop_transfer.configure(state="normal")
            self._set_inputs_enabled(False)
        else:
            self.btn_connect_toggle.configure(
                state="normal",
                text="Подключить диск",
                fg_color="#10b981",
                hover_color="#059669",
            )
            self.btn_sync_now.configure(state="disabled")
            self.btn_stop_transfer.configure(state="disabled")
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
        if hasattr(self, "modal_profile_combo"):
            self.modal_profile_combo.configure(values=sort_modal_profile_values(self._modal_profiles))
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
            poll_sec = max(0, int(self.poll_var.get().strip() or "0"))
        except ValueError:
            poll_sec = 0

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
            auto_cloud_only_new_folders=self.auto_cloud_only_var.get(),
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
        clean_url = url.strip().rstrip("/")
        self._compute_modal_urls[mp.lower()] = clean_url
        cur_url_prof = infer_modal_profile_from_url(self.url_var.get())
        if not cur_url_prof or cur_url_prof.lower() == mp.lower():
            self.url_var.set(clean_url)
            self._append_log(f"[{mp}] Сервер развёрнут: {clean_url}")
            messagebox.showinfo("ModalCloud", f"Сервер успешно развёрнут на профиле «{mp}»:\n{clean_url}")
        else:
            self._append_log(
                f"[{mp}] Compute-сервер развёрнут: {clean_url} (URL тома «{cur_url_prof}» сохранён без изменений)"
            )
            messagebox.showinfo(
                "ModalCloud",
                f"Compute-сервер развёрнут на профиле «{mp}»:\n{clean_url}\n\n"
                f"URL целевого тома ({cur_url_prof}) оставлен без изменений — импорт из Google Drive будет "
                f"использовать вычислительные ресурсы «{mp}» и записывать файлы в Volume «{cur_url_prof}».",
            )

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
            self._gdrive_fetch_remote_folders_async(quiet=True)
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
            self._gdrive_fetch_remote_folders_async(quiet=True)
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

    def _stop_transfer_clicked(self) -> None:
        pid = self.selected_profile_id
        eng = self.engines.get(pid) if pid else None
        if not eng or not eng.is_connected:
            return
        eng.stop_transfers()
        self._set_status_badge("Остановка передачи...")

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
        self._tree_visible_limit = 100
        self._render_tree(reset_scroll=True)

    def _show_more_tree_rows(self) -> None:
        self._tree_visible_limit += 100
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
        self._tree_visible_limit = 100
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
        if hasattr(self, "gdrive_export_browser"):
            self._gdrive_refresh_export_choices()
        if hasattr(self, "gdrive_oauth_folder_combo") or hasattr(self, "gdrive_public_folder_combo"):
            self._gdrive_refresh_folder_choices()

    def _render_tree(self, *, reset_scroll: bool = False) -> None:
        self._tree_render_gen += 1
        render_gen = self._tree_render_gen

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
        policy_values = list(POLICY_TO_LABEL.values())
        batch_size = 25

        def render_batch(start_idx: int) -> None:
            if self._is_quitting or render_gen != self._tree_render_gen or not self.tree_scroll.winfo_exists():
                return

            end_idx = min(start_idx + batch_size, len(shown_rows))
            for row_idx in range(start_idx, end_idx):
                row_item = shown_rows[row_idx]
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
                            font=self._tree_font_bold,
                            command=lambda p=entry.rel_path: self._toggle_dir_expanded(p),
                        )
                        btn_toggle.grid(row=0, column=0, padx=(0, 6), pady=0)
                    else:
                        ctk.CTkLabel(
                            left_box,
                            text="·",
                            width=24,
                            text_color="#6b7280",
                            font=self._tree_font_bold,
                        ).grid(row=0, column=0, padx=(0, 6), pady=0)

                    count_txt = _format_dir_count(row_item.subfolder_count, row_item.file_count)
                    dir_title_box = ctk.CTkFrame(left_box, fg_color="transparent")
                    dir_title_box.grid(row=0, column=1, sticky="w")
                    name_lbl = ctk.CTkLabel(
                        dir_title_box,
                        text=f"{icon} {entry.name}",
                        anchor="w",
                        font=self._tree_font_bold,
                        cursor="hand2" if row_item.has_children else "arrow",
                    )
                    name_lbl.pack(side="left")
                    cnt_lbl = ctk.CTkLabel(
                        dir_title_box,
                        text=f"  ({count_txt})",
                        anchor="w",
                        text_color="#9ca3af",
                        font=self._tree_font_small,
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
                        font=self._tree_font_normal,
                    ).grid(row=0, column=0, padx=(0, 6), pady=0)
                    name_lbl = ctk.CTkLabel(
                        left_box,
                        text=f"{icon} {entry.name}",
                        anchor="w",
                        font=self._tree_font_normal,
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
                    values=policy_values,
                    variable=pol_var,
                    width=195,
                    command=lambda choice, e=entry: self._change_entry_policy(e, choice),
                )
                menu.grid(row=0, column=3, padx=(4, 8), pady=4)

            if end_idx < len(shown_rows):
                self.after(1, lambda: render_batch(end_idx))
                return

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

        render_batch(0)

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

    def after(self, ms, func=None, *args):
        """Потокобезопасная обёртка над Tk.after: вызовы из фоновых потоков идут через _ui_queue."""
        if (
            func is not None
            and hasattr(self, "_ui_queue")
            and getattr(self, "_main_thread_id", None) is not None
            and threading.get_ident() != self._main_thread_id
        ):
            if isinstance(ms, (int, float)) and ms <= 0:
                self._enqueue_ui(lambda f=func, a=args: f(*a))
                return ""
            self._enqueue_ui(lambda d=ms, f=func, a=args: super(ModalCloudDriveApp, self).after(d, f, *a))
            return ""
        return super().after(ms, func, *args)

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
            self.after(40, self._poll_ui_queue)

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
        try:
            line_count = int(self.log_box.index("end-1c").split(".")[0])
            if line_count > 1500:
                self.log_box.delete("1.0", f"{line_count - 1000}.0")
        except Exception:
            pass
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
            self._apply_taskbar_icon()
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
        self._save_window_geometry()
        self._save_ui_session_state()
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
        self._save_window_geometry()
        self._is_quitting = True
        self._shutdown_resources()
        self.destroy()
        os._exit(0)

    def _restart_app(self) -> None:
        if self._is_quitting:
            return
        self._save_window_geometry()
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
        os._exit(0)

    # ================= Вкладка Google Drive (прямой перенос без трафика через ПК) =================

    _GDRIVE_MODES = ("Drive -> Modal", "Modal -> Drive", "Drive -> Drive", "По ссылке")

    def _build_gdrive_tab(self) -> None:
        tab = self.tab_gdrive
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(2, weight=1)

        account_names = list(self._gdrive_saved_accounts.keys())
        saved_target = str(self._gdrive_ui_state.get("target_folder") or "/").strip() or "/"
        self.gdrive_target_folder_var = tk.StringVar(value=saved_target)
        self.gdrive_target_folder_var.trace_add("write", lambda *_: self._save_ui_session_state())

        saved_mode = str(self._gdrive_ui_state.get("mode") or "").strip()
        if saved_mode not in self._GDRIVE_MODES:
            saved_mode = self._GDRIVE_MODES[0]
        self.gdrive_mode_var = tk.StringVar(value=saved_mode)

        # ----- Row 0: Верхняя панель выбора направления и OAuth -----
        top_bar = ctk.CTkFrame(tab, corner_radius=10, fg_color="#1e293b")
        top_bar.grid(row=0, column=0, padx=6, pady=(6, 6), sticky="ew")
        top_bar.grid_columnconfigure(0, weight=1)

        self.gdrive_mode_switch = ctk.CTkSegmentedButton(
            top_bar,
            values=list(self._GDRIVE_MODES),
            variable=self.gdrive_mode_var,
            command=self._gdrive_on_mode_changed,
            height=32,
            font=ctk.CTkFont(size=12, weight="bold"),
        )
        self.gdrive_mode_switch.grid(row=0, column=0, padx=(10, 8), pady=8, sticky="w")

        top_actions = ctk.CTkFrame(top_bar, fg_color="transparent")
        top_actions.grid(row=0, column=1, padx=(0, 10), pady=8, sticky="e")

        self.btn_gdrive_oauth_toggle = ctk.CTkButton(
            top_actions,
            text="Настроить OAuth",
            width=145,
            height=30,
            command=self._gdrive_toggle_oauth_panel,
        )
        self.btn_gdrive_oauth_toggle.pack(side="left", padx=(0, 6))

        ctk.CTkButton(
            top_actions,
            text="Веб-версия",
            width=115,
            height=30,
            fg_color="#334155",
            hover_color="#475569",
            command=self._gdrive_open_web_clicked,
        ).pack(side="left")

        # ----- Row 1: Сворачиваемая панель OAuth 2.0 -----
        self.gdrive_oauth_panel = ctk.CTkFrame(tab, corner_radius=10, border_width=1, border_color="#334155")
        self.gdrive_oauth_panel.grid(row=1, column=0, padx=6, pady=(0, 6), sticky="ew")
        self.gdrive_oauth_panel.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(
            self.gdrive_oauth_panel,
            text="Прямой перенос между серверами Google и Modal без скачивания на ПК. Один OAuth Client ID работает со всеми вашими Google Дисками.",
            wraplength=860,
            justify="left",
            text_color="#dbeafe",
            font=ctk.CTkFont(size=12, weight="bold"),
        ).grid(row=0, column=0, columnspan=4, padx=12, pady=(8, 4), sticky="w")

        ctk.CTkLabel(self.gdrive_oauth_panel, text="Client ID:").grid(row=1, column=0, padx=(12, 6), pady=3, sticky="w")
        self.gdrive_client_id_var = tk.StringVar(value=self._gdrive_saved_client_id)
        ctk.CTkEntry(
            self.gdrive_oauth_panel,
            textvariable=self.gdrive_client_id_var,
            placeholder_text="xxxxx.apps.googleusercontent.com",
        ).grid(row=1, column=1, columnspan=2, padx=4, pady=3, sticky="ew")

        ctk.CTkButton(
            self.gdrive_oauth_panel,
            text="Инструкция",
            width=110,
            fg_color="#374151",
            hover_color="#4b5563",
            command=self._gdrive_show_guide,
        ).grid(row=1, column=3, padx=(4, 12), pady=3, sticky="e")

        ctk.CTkLabel(self.gdrive_oauth_panel, text="Client Secret:").grid(row=2, column=0, padx=(12, 6), pady=(3, 8), sticky="w")
        self.gdrive_client_secret_var = tk.StringVar(value=self._gdrive_saved_client_secret)
        ctk.CTkEntry(
            self.gdrive_oauth_panel,
            textvariable=self.gdrive_client_secret_var,
            show="*",
            placeholder_text="нужен для Desktop App OAuth в Google Cloud",
        ).grid(row=2, column=1, columnspan=2, padx=4, pady=(3, 8), sticky="ew")

        auth_btns = ctk.CTkFrame(self.gdrive_oauth_panel, fg_color="transparent")
        auth_btns.grid(row=2, column=3, padx=(4, 12), pady=(3, 8), sticky="e")
        self.btn_gdrive_login = ctk.CTkButton(
            auth_btns,
            text="+ Добавить аккаунт",
            width=145,
            fg_color="#10b981",
            hover_color="#059669",
            command=self._gdrive_oauth_login_clicked,
        )
        self.btn_gdrive_login.pack(side="left", padx=(0, 4))
        self.btn_gdrive_logout = ctk.CTkButton(
            auth_btns,
            text="Удалить",
            width=75,
            fg_color="#7f1d1d",
            hover_color="#991b1b",
            state="normal" if self._gdrive_saved_accounts else "disabled",
            command=self._gdrive_remove_account_clicked,
        )
        self.btn_gdrive_logout.pack(side="left")

        self._gdrive_oauth_open = not (bool(self._gdrive_saved_client_id.strip()) and bool(self._gdrive_saved_accounts))
        if not self._gdrive_oauth_open:
            self.gdrive_oauth_panel.grid_remove()
        self._gdrive_update_oauth_toggle_button()

        # ----- Row 2: Двухпанельная рабочая область (Откуда | Куда) -----
        workspace = ctk.CTkFrame(tab, fg_color="transparent")
        workspace.grid(row=2, column=0, padx=6, pady=(0, 6), sticky="nsew")
        workspace.grid_columnconfigure(0, weight=1, uniform="gd_pane")
        workspace.grid_columnconfigure(1, weight=1, uniform="gd_pane")
        workspace.grid_rowconfigure(0, weight=1)

        # ----- Левая панель 1: Источник — Google Drive -----
        self.gdrive_src_drive_panel = ctk.CTkFrame(workspace, corner_radius=10)
        self.gdrive_src_drive_panel.grid_columnconfigure(0, weight=1)
        self.gdrive_src_drive_panel.grid_rowconfigure(4, weight=1)

        ctk.CTkLabel(
            self.gdrive_src_drive_panel,
            text="1. Откуда — Google Drive",
            font=ctk.CTkFont(size=13, weight="bold"),
        ).grid(row=0, column=0, padx=12, pady=(10, 4), sticky="w")

        src_acc_bar = ctk.CTkFrame(self.gdrive_src_drive_panel, fg_color="transparent")
        src_acc_bar.grid(row=1, column=0, padx=12, pady=(0, 2), sticky="ew")
        src_acc_bar.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(src_acc_bar, text="Аккаунт:").grid(row=0, column=0, padx=(0, 6), sticky="w")
        self.gdrive_account_var = tk.StringVar(
            value=self._gdrive_active_email if self._gdrive_active_email in self._gdrive_saved_accounts else (account_names[0] if account_names else "")
        )
        self.gdrive_account_combo = ctk.CTkComboBox(
            src_acc_bar,
            variable=self.gdrive_account_var,
            values=account_names if account_names else ["(нет добавленных аккаунтов)"],
            state="readonly",
            command=self._gdrive_on_account_selected,
        )
        self.gdrive_account_combo.grid(row=0, column=1, padx=(0, 6), sticky="ew")

        ctk.CTkButton(
            src_acc_bar,
            text="+ Акк.",
            width=68,
            height=28,
            fg_color="#10b981",
            hover_color="#059669",
            command=self._gdrive_oauth_login_clicked,
        ).grid(row=0, column=2, sticky="e")

        init_status = (
            f"Выбран: {self.gdrive_account_var.get()} (нажмите «Обновить» или выберите аккаунт)"
            if self._gdrive_saved_accounts and self.gdrive_account_var.get()
            else "Нажмите «Настроить OAuth» или «+ Акк.» для входа в Google Диск"
        )
        self.gdrive_auth_status_var = tk.StringVar(value=init_status)
        ctk.CTkLabel(
            self.gdrive_src_drive_panel,
            textvariable=self.gdrive_auth_status_var,
            text_color="#9ca3af",
            font=self._gdrive_font_small,
            anchor="w",
        ).grid(row=2, column=0, padx=12, pady=(0, 4), sticky="ew")

        nav_bar = ctk.CTkFrame(self.gdrive_src_drive_panel, fg_color="transparent")
        nav_bar.grid(row=3, column=0, padx=12, pady=(0, 4), sticky="ew")
        nav_bar.grid_columnconfigure(2, weight=1)

        self.btn_gdrive_up = ctk.CTkButton(
            nav_bar,
            text="<- Назад",
            width=74,
            height=28,
            state="normal" if len(self._gdrive_crumbs) > 1 else "disabled",
            command=self._gdrive_go_up_clicked,
        )
        self.btn_gdrive_up.grid(row=0, column=0, padx=(0, 6))

        crumb_label = " / ".join(name for _, name in self._gdrive_crumbs)
        self.gdrive_crumb_var = tk.StringVar(value=f"Папка: {crumb_label}")
        ctk.CTkLabel(nav_bar, textvariable=self.gdrive_crumb_var).grid(row=0, column=1, padx=(0, 6), sticky="w")

        self.gdrive_search_var = tk.StringVar(value="")
        search_entry = ctk.CTkEntry(
            nav_bar,
            textvariable=self.gdrive_search_var,
            placeholder_text="Поиск...",
            height=28,
        )
        search_entry.grid(row=0, column=2, padx=4, sticky="ew")
        search_entry.bind("<Return>", lambda _e: self._gdrive_refresh_drive_list())

        self.btn_gdrive_refresh = ctk.CTkButton(
            nav_bar,
            text="Обновить",
            width=84,
            height=28,
            state="normal" if self._gdrive_active_email else "disabled",
            command=lambda: self._gdrive_refresh_drive_list(refresh_sizes=True),
        )
        self.btn_gdrive_refresh.grid(row=0, column=3, padx=(4, 0))

        self.gdrive_list_frame = ctk.CTkScrollableFrame(self.gdrive_src_drive_panel, corner_radius=8)
        self.gdrive_list_frame.grid(row=4, column=0, padx=12, pady=(2, 10), sticky="nsew")
        self.gdrive_list_frame.grid_columnconfigure(1, weight=1)

        # ----- Левая панель 2: Источник — ModalCloud -----
        self.gdrive_src_modal_panel = ctk.CTkFrame(workspace, corner_radius=10)
        self.gdrive_src_modal_panel.grid_columnconfigure(0, weight=1)
        self.gdrive_src_modal_panel.grid_rowconfigure(1, weight=1)

        ctk.CTkLabel(
            self.gdrive_src_modal_panel,
            text="1. Откуда — ModalCloud",
            font=ctk.CTkFont(size=13, weight="bold"),
        ).grid(row=0, column=0, padx=12, pady=(10, 6), sticky="w")

        self.gdrive_export_browser = _ModalFileBrowser(
            self.gdrive_src_modal_panel,
            on_open_folder=self._gdrive_export_open_folder,
            on_refresh=self._gdrive_fetch_remote_files_for_export,
            on_move_folders=self._gdrive_move_browser_folders_clicked,
            on_delete_folders=self._gdrive_delete_browser_folders_clicked,
            height=180,
            empty_text="В этой папке нет файлов (или нажмите «Обновить»).",
        )
        self.gdrive_export_browser.grid(row=1, column=0, padx=12, pady=(0, 10), sticky="nsew")

        # ----- Левая панель 3: Источник — Публичные ссылки -----
        self.gdrive_src_public_panel = ctk.CTkFrame(workspace, corner_radius=10)
        self.gdrive_src_public_panel.grid_columnconfigure(0, weight=1)
        self.gdrive_src_public_panel.grid_rowconfigure(2, weight=1)

        ctk.CTkLabel(
            self.gdrive_src_public_panel,
            text="1. Откуда — Публичные ссылки (без OAuth)",
            font=ctk.CTkFont(size=13, weight="bold"),
        ).grid(row=0, column=0, padx=12, pady=(10, 4), sticky="w")

        ctk.CTkLabel(
            self.gdrive_src_public_panel,
            text="Ссылки Google Drive / Google Docs (по одной на строке):",
            text_color="#9ca3af",
        ).grid(row=1, column=0, padx=12, pady=(0, 4), sticky="w")

        self.gdrive_public_urls_box = ctk.CTkTextbox(self.gdrive_src_public_panel, wrap="word")
        self.gdrive_public_urls_box.grid(row=2, column=0, padx=12, pady=(0, 10), sticky="nsew")
        saved_pub_urls = str(self._gdrive_ui_state.get("public_urls") or "")
        if saved_pub_urls:
            self.gdrive_public_urls_box.insert("1.0", saved_pub_urls)

        # ----- Правая панель 1: Получатель — ModalCloud (OAuth) -----
        self.gdrive_dst_modal_oauth_panel = ctk.CTkFrame(workspace, corner_radius=10)
        self.gdrive_dst_modal_oauth_panel.grid_columnconfigure(0, weight=1)
        self.gdrive_dst_modal_oauth_panel.grid_rowconfigure(3, weight=1)

        ctk.CTkLabel(
            self.gdrive_dst_modal_oauth_panel,
            text="2. Куда — ModalCloud",
            font=ctk.CTkFont(size=13, weight="bold"),
        ).grid(row=0, column=0, padx=12, pady=(10, 6), sticky="w")

        oauth_folder_row = ctk.CTkFrame(self.gdrive_dst_modal_oauth_panel, fg_color="transparent")
        oauth_folder_row.grid(row=1, column=0, padx=12, pady=(0, 6), sticky="ew")
        oauth_folder_row.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(oauth_folder_row, text="Папка в Modal:").grid(row=0, column=0, padx=(0, 6), sticky="w")
        self.gdrive_oauth_folder_combo = ctk.CTkComboBox(
            oauth_folder_row,
            variable=self.gdrive_target_folder_var,
            values=["/"],
        )
        self.gdrive_oauth_folder_combo.grid(row=0, column=1, sticky="ew")

        oauth_folder_btns = ctk.CTkFrame(self.gdrive_dst_modal_oauth_panel, fg_color="transparent")
        oauth_folder_btns.grid(row=2, column=0, padx=12, pady=(0, 6), sticky="ew")

        self.btn_gdrive_new_folder = ctk.CTkButton(
            oauth_folder_btns,
            text="+ Папка",
            width=84,
            height=28,
            fg_color="#334155",
            hover_color="#475569",
            command=self._gdrive_create_modal_folder_clicked,
        )
        self.btn_gdrive_new_folder.pack(side="left", padx=(0, 6))

        self.btn_gdrive_refresh_folders = ctk.CTkButton(
            oauth_folder_btns,
            text="Обновить",
            width=88,
            height=28,
            fg_color="#374151",
            hover_color="#4b5563",
            command=lambda: self._gdrive_fetch_remote_folders_async(quiet=False),
        )
        self.btn_gdrive_refresh_folders.pack(side="left", padx=(0, 6))

        ctk.CTkButton(
            oauth_folder_btns,
            text="Переместить",
            width=100,
            height=28,
            fg_color="#334155",
            hover_color="#475569",
            command=self._gdrive_move_target_folder_clicked,
        ).pack(side="left", padx=(0, 6))

        ctk.CTkButton(
            oauth_folder_btns,
            text="Удалить",
            width=78,
            height=28,
            fg_color="#7f1d1d",
            hover_color="#991b1b",
            command=self._gdrive_delete_target_folder_clicked,
        ).pack(side="left")

        oauth_footer = ctk.CTkFrame(self.gdrive_dst_modal_oauth_panel, fg_color="transparent")
        oauth_footer.grid(row=4, column=0, padx=12, pady=(6, 12), sticky="ew")
        oauth_footer.grid_columnconfigure(0, weight=1)

        self.gdrive_selected_summary_var = tk.StringVar(value="")
        ctk.CTkLabel(
            oauth_footer,
            textvariable=self.gdrive_selected_summary_var,
            text_color="#9ca3af",
            font=ctk.CTkFont(size=12),
            anchor="w",
        ).grid(row=0, column=0, pady=(0, 6), sticky="ew")

        self.btn_gdrive_import_selected = ctk.CTkButton(
            oauth_footer,
            text="Импортировать выбранные в Modal ->",
            height=36,
            fg_color="#2563eb",
            hover_color="#1d4ed8",
            state="disabled",
            command=self._gdrive_import_selected_clicked,
        )
        self.btn_gdrive_import_selected.grid(row=1, column=0, sticky="ew")

        # ----- Правая панель 2: Получатель — Google Drive (Экспорт Modal -> Drive) -----
        self.gdrive_dst_export_drive_panel = ctk.CTkFrame(workspace, corner_radius=10)
        self.gdrive_dst_export_drive_panel.grid_columnconfigure(1, weight=1)
        self.gdrive_dst_export_drive_panel.grid_rowconfigure(4, weight=1)

        ctk.CTkLabel(
            self.gdrive_dst_export_drive_panel,
            text="2. Куда — Google Drive",
            font=ctk.CTkFont(size=13, weight="bold"),
        ).grid(row=0, column=0, columnspan=3, padx=12, pady=(10, 6), sticky="w")

        ctk.CTkLabel(self.gdrive_dst_export_drive_panel, text="Аккаунт Google:").grid(row=1, column=0, padx=(12, 6), pady=3, sticky="w")
        export_acc_init = (
            self._gdrive_export_email
            if self._gdrive_export_email in self._gdrive_saved_accounts
            else (account_names[0] if account_names else "(нет добавленных аккаунтов)")
        )
        self.gdrive_export_account_var = tk.StringVar(value=export_acc_init)
        self.gdrive_export_account_combo = ctk.CTkComboBox(
            self.gdrive_dst_export_drive_panel,
            variable=self.gdrive_export_account_var,
            values=account_names if account_names else ["(нет добавленных аккаунтов)"],
            state="readonly",
            command=self._gdrive_on_export_account_selected,
        )
        self.gdrive_export_account_combo.grid(row=1, column=1, padx=(0, 6), pady=3, sticky="ew")

        self.btn_gdrive_export_add_acc = ctk.CTkButton(
            self.gdrive_dst_export_drive_panel,
            text="+ Акк.",
            width=72,
            height=28,
            fg_color="#10b981",
            hover_color="#059669",
            command=lambda: self._gdrive_oauth_login_clicked(target="export"),
        )
        self.btn_gdrive_export_add_acc.grid(row=1, column=2, padx=(0, 12), pady=3, sticky="e")

        ctk.CTkLabel(self.gdrive_dst_export_drive_panel, text="Папка:").grid(row=2, column=0, padx=(12, 6), pady=3, sticky="w")
        exp_folder_bar = ctk.CTkFrame(self.gdrive_dst_export_drive_panel, fg_color="transparent")
        exp_folder_bar.grid(row=2, column=1, columnspan=2, padx=(0, 12), pady=3, sticky="ew")
        exp_folder_bar.grid_columnconfigure(2, weight=1)

        self.btn_gdrive_export_up = ctk.CTkButton(
            exp_folder_bar,
            text="<-",
            width=36,
            height=28,
            state="normal" if len(self._gdrive_export_crumbs) > 1 else "disabled",
            command=self._gdrive_export_go_up_clicked,
        )
        self.btn_gdrive_export_up.grid(row=0, column=0, padx=(0, 4))

        self.btn_gdrive_export_root = ctk.CTkButton(
            exp_folder_bar,
            text="Корень",
            width=62,
            height=28,
            state="normal" if len(self._gdrive_export_crumbs) > 1 else "disabled",
            command=self._gdrive_export_go_root_clicked,
        )
        self.btn_gdrive_export_root.grid(row=0, column=1, padx=(0, 6))

        self.gdrive_export_subfolder_var = tk.StringVar(value="(нажмите «Обновить»)")
        self.gdrive_export_subfolder_combo = ctk.CTkComboBox(
            exp_folder_bar,
            variable=self.gdrive_export_subfolder_var,
            values=["(нажмите «Обновить»)"],
            state="readonly",
            command=self._gdrive_on_export_subfolder_selected,
        )
        self.gdrive_export_subfolder_combo.grid(row=0, column=2, padx=(0, 6), sticky="ew")

        self.btn_gdrive_export_new_folder = ctk.CTkButton(
            exp_folder_bar,
            text="+ Папка",
            width=74,
            height=28,
            fg_color="#334155",
            hover_color="#475569",
            state="normal" if self._gdrive_export_email else "disabled",
            command=self._gdrive_create_export_folder_clicked,
        )
        self.btn_gdrive_export_new_folder.grid(row=0, column=3, padx=(0, 4))

        self.btn_gdrive_export_refresh_folders = ctk.CTkButton(
            exp_folder_bar,
            text="Обновить",
            width=80,
            height=28,
            state="normal" if self._gdrive_export_email else "disabled",
            command=lambda: self._gdrive_refresh_export_drive_folders(quiet=False),
        )
        self.btn_gdrive_export_refresh_folders.grid(row=0, column=4)

        ctk.CTkLabel(self.gdrive_dst_export_drive_panel, text="Пароль файла:").grid(row=3, column=0, padx=(12, 6), pady=3, sticky="w")
        self.gdrive_export_pw_var = tk.StringVar(value="")
        ctk.CTkEntry(
            self.gdrive_dst_export_drive_panel,
            textvariable=self.gdrive_export_pw_var,
            show="*",
            placeholder_text="пусто = мастер-пароль профиля",
        ).grid(row=3, column=1, columnspan=2, padx=(0, 12), pady=3, sticky="ew")

        exp_footer = ctk.CTkFrame(self.gdrive_dst_export_drive_panel, fg_color="transparent")
        exp_footer.grid(row=5, column=0, columnspan=3, padx=12, pady=(6, 12), sticky="ew")
        exp_footer.grid_columnconfigure(0, weight=1)

        self.gdrive_export_dest_var = tk.StringVar(value="")
        ctk.CTkLabel(
            exp_footer,
            textvariable=self.gdrive_export_dest_var,
            text_color="#d1d5db",
            font=self._gdrive_font_small,
            wraplength=420,
            justify="left",
            anchor="w",
        ).grid(row=0, column=0, pady=(0, 6), sticky="ew")

        self.btn_gdrive_export = ctk.CTkButton(
            exp_footer,
            text="Отправить в Google Drive ->",
            height=36,
            fg_color="#059669",
            hover_color="#047857",
            command=self._gdrive_export_clicked,
        )
        self.btn_gdrive_export.grid(row=1, column=0, sticky="ew")
        self._gdrive_update_export_dest_label()

        # ----- Правая панель 3: Получатель — другой Google Drive (Drive -> Drive) -----
        self.gdrive_dst_d2d_drive_panel = ctk.CTkFrame(workspace, corner_radius=10)
        self.gdrive_dst_d2d_drive_panel.grid_columnconfigure(1, weight=1)
        self.gdrive_dst_d2d_drive_panel.grid_rowconfigure(4, weight=1)

        ctk.CTkLabel(
            self.gdrive_dst_d2d_drive_panel,
            text="2. Куда — другой Google Drive",
            font=ctk.CTkFont(size=13, weight="bold"),
        ).grid(row=0, column=0, columnspan=3, padx=12, pady=(10, 6), sticky="w")

        ctk.CTkLabel(self.gdrive_dst_d2d_drive_panel, text="Аккаунт Google:").grid(row=1, column=0, padx=(12, 6), pady=3, sticky="w")
        d2d_acc_init = (
            self._gdrive_d2d_email
            if self._gdrive_d2d_email in self._gdrive_saved_accounts
            else (account_names[0] if account_names else "(нет добавленных аккаунтов)")
        )
        self.gdrive_d2d_account_var = tk.StringVar(value=d2d_acc_init)
        self.gdrive_d2d_account_combo = ctk.CTkComboBox(
            self.gdrive_dst_d2d_drive_panel,
            variable=self.gdrive_d2d_account_var,
            values=account_names if account_names else ["(нет добавленных аккаунтов)"],
            state="readonly",
            command=self._gdrive_on_d2d_account_selected,
        )
        self.gdrive_d2d_account_combo.grid(row=1, column=1, padx=(0, 6), pady=3, sticky="ew")

        self.btn_gdrive_d2d_add_acc = ctk.CTkButton(
            self.gdrive_dst_d2d_drive_panel,
            text="+ Акк.",
            width=72,
            height=28,
            fg_color="#10b981",
            hover_color="#059669",
            command=lambda: self._gdrive_oauth_login_clicked(target="d2d"),
        )
        self.btn_gdrive_d2d_add_acc.grid(row=1, column=2, padx=(0, 12), pady=3, sticky="e")

        ctk.CTkLabel(self.gdrive_dst_d2d_drive_panel, text="Папка:").grid(row=2, column=0, padx=(12, 6), pady=3, sticky="w")
        d2d_folder_bar = ctk.CTkFrame(self.gdrive_dst_d2d_drive_panel, fg_color="transparent")
        d2d_folder_bar.grid(row=2, column=1, columnspan=2, padx=(0, 12), pady=3, sticky="ew")
        d2d_folder_bar.grid_columnconfigure(2, weight=1)

        self.btn_gdrive_d2d_up = ctk.CTkButton(
            d2d_folder_bar,
            text="<-",
            width=36,
            height=28,
            state="normal" if len(self._gdrive_d2d_crumbs) > 1 else "disabled",
            command=self._gdrive_d2d_go_up_clicked,
        )
        self.btn_gdrive_d2d_up.grid(row=0, column=0, padx=(0, 4))

        self.btn_gdrive_d2d_root = ctk.CTkButton(
            d2d_folder_bar,
            text="Корень",
            width=62,
            height=28,
            state="normal" if len(self._gdrive_d2d_crumbs) > 1 else "disabled",
            command=self._gdrive_d2d_go_root_clicked,
        )
        self.btn_gdrive_d2d_root.grid(row=0, column=1, padx=(0, 6))

        self.gdrive_d2d_subfolder_var = tk.StringVar(value="(нажмите «Обновить»)")
        self.gdrive_d2d_subfolder_combo = ctk.CTkComboBox(
            d2d_folder_bar,
            variable=self.gdrive_d2d_subfolder_var,
            values=["(нажмите «Обновить»)"],
            state="readonly",
            command=self._gdrive_on_d2d_subfolder_selected,
        )
        self.gdrive_d2d_subfolder_combo.grid(row=0, column=2, padx=(0, 6), sticky="ew")

        self.btn_gdrive_d2d_new_folder = ctk.CTkButton(
            d2d_folder_bar,
            text="+ Папка",
            width=74,
            height=28,
            fg_color="#334155",
            hover_color="#475569",
            state="normal" if self._gdrive_d2d_email else "disabled",
            command=self._gdrive_create_d2d_folder_clicked,
        )
        self.btn_gdrive_d2d_new_folder.grid(row=0, column=3, padx=(0, 4))

        self.btn_gdrive_d2d_refresh_folders = ctk.CTkButton(
            d2d_folder_bar,
            text="Обновить",
            width=80,
            height=28,
            state="normal" if self._gdrive_d2d_email else "disabled",
            command=lambda: self._gdrive_refresh_d2d_drive_folders(quiet=False),
        )
        self.btn_gdrive_d2d_refresh_folders.grid(row=0, column=4)

        ctk.CTkLabel(
            self.gdrive_dst_d2d_drive_panel,
            text="Гибридный перенос: сначала копирование внутри Google Drive, при необходимости — поток через сервер Modal без трафика через ПК.",
            text_color="#9ca3af",
            font=self._gdrive_font_small,
            wraplength=420,
            justify="left",
            anchor="w",
        ).grid(row=3, column=0, columnspan=3, padx=12, pady=(6, 0), sticky="ew")

        self.gdrive_d2d_list_frame = ctk.CTkScrollableFrame(self.gdrive_dst_d2d_drive_panel, corner_radius=8)
        self.gdrive_d2d_list_frame.grid(row=4, column=0, columnspan=3, padx=12, pady=(6, 4), sticky="nsew")
        self.gdrive_d2d_list_frame.grid_columnconfigure(1, weight=1)
        self._gdrive_render_d2d_items()

        d2d_footer = ctk.CTkFrame(self.gdrive_dst_d2d_drive_panel, fg_color="transparent")
        d2d_footer.grid(row=5, column=0, columnspan=3, padx=12, pady=(6, 12), sticky="ew")
        d2d_footer.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            d2d_footer,
            textvariable=self.gdrive_selected_summary_var,
            text_color="#9ca3af",
            font=ctk.CTkFont(size=12),
            anchor="w",
        ).grid(row=0, column=0, pady=(0, 2), sticky="ew")

        self.gdrive_d2d_dest_var = tk.StringVar(value="")
        ctk.CTkLabel(
            d2d_footer,
            textvariable=self.gdrive_d2d_dest_var,
            text_color="#d1d5db",
            font=self._gdrive_font_small,
            wraplength=420,
            justify="left",
            anchor="w",
        ).grid(row=1, column=0, pady=(0, 6), sticky="ew")

        self.btn_gdrive_d2d_transfer = ctk.CTkButton(
            d2d_footer,
            text="Перенести в Google Drive ->",
            height=36,
            fg_color="#059669",
            hover_color="#047857",
            state="disabled",
            command=self._gdrive_d2d_transfer_clicked,
        )
        self.btn_gdrive_d2d_transfer.grid(row=2, column=0, sticky="ew")
        self._gdrive_update_d2d_dest_label()

        # ----- Правая панель 4: Получатель — ModalCloud (По ссылке) -----
        self.gdrive_dst_modal_public_panel = ctk.CTkFrame(workspace, corner_radius=10)
        self.gdrive_dst_modal_public_panel.grid_columnconfigure(1, weight=1)
        self.gdrive_dst_modal_public_panel.grid_rowconfigure(3, weight=1)

        ctk.CTkLabel(
            self.gdrive_dst_modal_public_panel,
            text="2. Куда — ModalCloud",
            font=ctk.CTkFont(size=13, weight="bold"),
        ).grid(row=0, column=0, columnspan=2, padx=12, pady=(10, 6), sticky="w")

        ctk.CTkLabel(self.gdrive_dst_modal_public_panel, text="Папка в Modal:").grid(row=1, column=0, padx=(12, 6), pady=3, sticky="w")
        pub_folder_bar = ctk.CTkFrame(self.gdrive_dst_modal_public_panel, fg_color="transparent")
        pub_folder_bar.grid(row=1, column=1, padx=(0, 12), pady=3, sticky="ew")
        pub_folder_bar.grid_columnconfigure(0, weight=1)

        self.gdrive_public_folder_combo = ctk.CTkComboBox(
            pub_folder_bar,
            variable=self.gdrive_target_folder_var,
            values=["/"],
        )
        self.gdrive_public_folder_combo.grid(row=0, column=0, padx=(0, 6), sticky="ew")

        self.btn_gdrive_pub_new_folder = ctk.CTkButton(
            pub_folder_bar,
            text="+ Папка",
            width=78,
            height=28,
            fg_color="#334155",
            hover_color="#475569",
            command=self._gdrive_create_modal_folder_clicked,
        )
        self.btn_gdrive_pub_new_folder.grid(row=0, column=1, padx=(0, 4))

        ctk.CTkButton(
            pub_folder_bar,
            text="Обновить",
            width=82,
            height=28,
            fg_color="#374151",
            hover_color="#4b5563",
            command=lambda: self._gdrive_fetch_remote_folders_async(quiet=False),
        ).grid(row=0, column=2)

        ctk.CTkLabel(self.gdrive_dst_modal_public_panel, text="Своё имя:").grid(row=2, column=0, padx=(12, 6), pady=6, sticky="w")
        self.gdrive_public_name_var = tk.StringVar(value=str(self._gdrive_ui_state.get("public_name") or ""))
        ctk.CTkEntry(
            self.gdrive_dst_modal_public_panel,
            textvariable=self.gdrive_public_name_var,
            placeholder_text="необязательно (только для 1 ссылки)",
        ).grid(row=2, column=1, padx=(0, 12), pady=6, sticky="ew")

        pub_footer = ctk.CTkFrame(self.gdrive_dst_modal_public_panel, fg_color="transparent")
        pub_footer.grid(row=4, column=0, columnspan=2, padx=12, pady=(6, 12), sticky="ew")
        pub_footer.grid_columnconfigure(0, weight=1)

        self.btn_gdrive_public_import = ctk.CTkButton(
            pub_footer,
            text="Загрузить напрямую в Modal ->",
            height=36,
            fg_color="#2563eb",
            hover_color="#1d4ed8",
            command=self._gdrive_import_public_clicked,
        )
        self.btn_gdrive_public_import.grid(row=0, column=0, sticky="ew")

        self._gdrive_render_drive_items()
        self._gdrive_refresh_folder_choices()
        self._gdrive_apply_mode_panels(saved_mode)

        # ----- Row 3: Закреплённая сворачиваемая панель «Очередь задач» -----
        self.gdrive_jobs_box = ctk.CTkFrame(tab, corner_radius=10)
        self.gdrive_jobs_box.grid(row=3, column=0, padx=6, pady=(0, 6), sticky="ew")
        self.gdrive_jobs_box.grid_columnconfigure(0, weight=1)

        jobs_head = ctk.CTkFrame(self.gdrive_jobs_box, fg_color="transparent")
        jobs_head.grid(row=0, column=0, padx=10, pady=(6, 4), sticky="ew")
        jobs_head.grid_columnconfigure(0, weight=1)

        self._gdrive_jobs_collapsed = bool(self._gdrive_ui_state.get("jobs_collapsed", False))
        self.btn_gdrive_jobs_toggle = ctk.CTkButton(
            jobs_head,
            text="▾ Очередь задач",
            fg_color="transparent",
            hover_color="#334155",
            anchor="w",
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self._gdrive_toggle_jobs_panel,
        )
        self.btn_gdrive_jobs_toggle.grid(row=0, column=0, sticky="w")

        ctk.CTkButton(
            jobs_head,
            text="Очистить историю",
            width=140,
            height=26,
            fg_color="#475569",
            hover_color="#64748b",
            command=self._gdrive_clear_finished_jobs_async,
        ).grid(row=0, column=1, padx=(0, 6), sticky="e")

        ctk.CTkButton(
            jobs_head,
            text="Обновить статус",
            width=130,
            height=26,
            fg_color="#374151",
            hover_color="#4b5563",
            command=lambda: self._gdrive_refresh_jobs_async(quiet=False),
        ).grid(row=0, column=2, sticky="e")

        self.gdrive_jobs_body = ctk.CTkFrame(self.gdrive_jobs_box, fg_color="transparent")
        self.gdrive_jobs_body.grid(row=1, column=0, padx=8, pady=(0, 8), sticky="ew")
        self.gdrive_jobs_body.grid_columnconfigure(0, weight=1)

        self.gdrive_jobs_scroll = ctk.CTkScrollableFrame(self.gdrive_jobs_body, height=145, corner_radius=6)
        self.gdrive_jobs_scroll.grid(row=0, column=0, sticky="ew")
        self.gdrive_jobs_scroll.grid_columnconfigure(0, weight=1)

        self.gdrive_jobs_frame = ctk.CTkFrame(self.gdrive_jobs_scroll, fg_color="transparent")
        self.gdrive_jobs_frame.grid(row=0, column=0, sticky="ew")
        self.gdrive_jobs_frame.grid_columnconfigure(0, weight=1)

        if self._gdrive_jobs_collapsed:
            self.gdrive_jobs_body.grid_remove()
        self._gdrive_render_jobs()

    def _gdrive_apply_mode_panels(self, mode: str) -> None:
        all_left = (
            self.gdrive_src_drive_panel,
            self.gdrive_src_modal_panel,
            self.gdrive_src_public_panel,
        )
        all_right = (
            self.gdrive_dst_modal_oauth_panel,
            self.gdrive_dst_export_drive_panel,
            self.gdrive_dst_d2d_drive_panel,
            self.gdrive_dst_modal_public_panel,
        )
        mapping = {
            "Drive -> Modal": (self.gdrive_src_drive_panel, self.gdrive_dst_modal_oauth_panel),
            "Modal -> Drive": (self.gdrive_src_modal_panel, self.gdrive_dst_export_drive_panel),
            "Drive -> Drive": (self.gdrive_src_drive_panel, self.gdrive_dst_d2d_drive_panel),
            "По ссылке": (self.gdrive_src_public_panel, self.gdrive_dst_modal_public_panel),
        }
        left_panel, right_panel = mapping.get(mode, mapping["Drive -> Modal"])
        for panel in all_left:
            if panel is not left_panel:
                panel.grid_remove()
        for panel in all_right:
            if panel is not right_panel:
                panel.grid_remove()
        left_panel.grid(row=0, column=0, padx=(0, 5), sticky="nsew")
        right_panel.grid(row=0, column=1, padx=(5, 0), sticky="nsew")

    def _gdrive_on_mode_changed(self, mode: Optional[str] = None) -> None:
        mode_var = self.__dict__.get("gdrive_mode_var")
        chosen = (mode or (mode_var.get() if mode_var is not None else "") or "").strip()
        if chosen not in self._GDRIVE_MODES:
            chosen = self._GDRIVE_MODES[0]
        if "gdrive_src_drive_panel" in self.__dict__:
            self._gdrive_apply_mode_panels(chosen)
        if chosen == "Modal -> Drive":
            self._gdrive_refresh_export_choices()
            if (
                self.__dict__.get("_gdrive_export_email")
                and self.__dict__.get("_gdrive_saved_client_id")
                and not self.__dict__.get("_gdrive_export_folder_map")
            ):
                self._gdrive_refresh_export_drive_folders(quiet=True)
        elif chosen == "Drive -> Drive":
            if (
                self.__dict__.get("_gdrive_d2d_email")
                and self.__dict__.get("_gdrive_saved_client_id")
                and not self.__dict__.get("_gdrive_d2d_folder_map")
            ):
                self._gdrive_refresh_d2d_drive_folders(quiet=True)
        self._save_ui_session_state()

    def _gdrive_update_oauth_toggle_button(self) -> None:
        btn = self.__dict__.get("btn_gdrive_oauth_toggle")
        if btn is None:
            return
        cid_var = self.__dict__.get("gdrive_client_id_var")
        client_id = (
            cid_var.get()
            if cid_var is not None
            else (self.__dict__.get("_gdrive_saved_client_id") or "")
        ).strip()
        acc_count = len(self.__dict__.get("_gdrive_saved_accounts") or {})
        if not client_id or acc_count == 0:
            btn.configure(
                text="Настроить OAuth",
                fg_color="#d97706",
                hover_color="#b45309",
            )
        else:
            btn.configure(
                text=f"OAuth ({acc_count} акк.)",
                fg_color="#334155",
                hover_color="#475569",
            )

    def _gdrive_toggle_oauth_panel(self, force: Optional[bool] = None) -> None:
        panel = self.__dict__.get("gdrive_oauth_panel")
        if panel is None:
            return
        target_open = (not bool(self.__dict__.get("_gdrive_oauth_open", False))) if force is None else bool(force)
        self._gdrive_oauth_open = target_open
        if target_open:
            panel.grid(row=1, column=0, padx=6, pady=(0, 6), sticky="ew")
        else:
            panel.grid_remove()
        self._gdrive_update_oauth_toggle_button()

    def _gdrive_update_jobs_header(self) -> None:
        btn = self.__dict__.get("btn_gdrive_jobs_toggle")
        if btn is None:
            return
        collapsed = bool(self.__dict__.get("_gdrive_jobs_collapsed", False))
        arrow = "▸" if collapsed else "▾"
        jobs = self.__dict__.get("_gdrive_jobs") or []
        active_cnt = sum(1 for j in jobs if j.get("status") in ("queued", "running"))
        if active_cnt > 0:
            suffix = f" (активных: {active_cnt})"
        elif jobs:
            suffix = f" (всего: {len(jobs)})"
        else:
            suffix = ""
        btn.configure(text=f"{arrow} Очередь задач{suffix}")

    def _gdrive_toggle_jobs_panel(self, force_open: Optional[bool] = None) -> None:
        body = self.__dict__.get("gdrive_jobs_body")
        if body is None:
            return
        if force_open is None:
            new_collapsed = not bool(self.__dict__.get("_gdrive_jobs_collapsed", False))
        else:
            new_collapsed = not bool(force_open)
        self._gdrive_jobs_collapsed = new_collapsed
        if new_collapsed:
            body.grid_remove()
        else:
            body.grid(row=1, column=0, padx=8, pady=(0, 8), sticky="ew")
        self._gdrive_update_jobs_header()
        self._save_ui_session_state()

    def _gdrive_open_web_clicked(self) -> None:
        url = (self.url_var.get() or "").strip().rstrip("/")
        if not url and self.selected_profile_id and self.selected_profile_id in self.profiles:
            url = (self.profiles[self.selected_profile_id].server_url or "").strip().rstrip("/")
        if not url:
            messagebox.showwarning("Веб-версия", "Сначала укажите URL сервера ModalCloud.")
            return
        webbrowser.open(url)

    def _gdrive_show_guide(self) -> None:
        messagebox.showinfo(
            "Настройка Google OAuth для разных Google Дисков",
            "Один OAuth Client ID работает сразу со ВСЕМИ вашими Google Дисками:\n\n"
            "1. Откройте Google Cloud Console -> APIs & Services -> Library и включите Google Drive API.\n"
            "2. Откройте Credentials -> Create Credentials -> OAuth client ID (тип: Desktop app).\n"
            "3. Если приложение в статусе Testing: откройте OAuth consent screen -> Test users -> Add users "
            "и добавьте туда все нужные Gmail-адреса (например, neubeginner360@gmail.com и др.).\n"
            "4. Вставьте Client ID (и Client Secret, если показан) в поля выше.\n"
            "5. Нажмите «+ Добавить аккаунт» для каждого нужного Google Диска — "
            "далее переключайтесь между ними в 1 клик через список «Аккаунт Google».",
        )

    def _gdrive_get_profile_credentials(self) -> tuple[Optional[str], str, str]:
        pid = self.selected_profile_id
        prof = self.profiles.get(pid) if pid else None
        url = (self.url_var.get() or (prof.server_url if prof else "") or "").strip().rstrip("/")
        pw = self.password_var.get()
        if not pw and pid:
            pw = self._cached_passwords.get(pid, "")
        return pid, url, pw

    def _get_or_resolve_compute_url(self, compute_profile: str) -> str:
        prof = (compute_profile or "").strip()
        if not prof:
            return ""
        cached = self._compute_modal_urls.get(prof.lower())
        if cached:
            return cached
        for item in self.profiles.values():
            if infer_modal_profile_from_url(item.server_url).lower() == prof.lower():
                url = (item.server_url or "").strip().rstrip("/")
                if url:
                    self._compute_modal_urls[prof.lower()] = url
                    return url
        resolved = resolve_modal_web_url(prof)
        if resolved:
            self._compute_modal_urls[prof.lower()] = resolved
        return resolved

    def _gdrive_get_compute_target(
        self, pid: Optional[str], target_url: str
    ) -> tuple[str, Optional[dict[str, str]], Optional[str], Optional[str]]:
        """Возвращает (effective_url, extra_headers, target_tid, target_tsec) для compute-профиля."""
        target_profile = infer_modal_profile_from_url(target_url)
        if not target_profile:
            return target_url, None, None, None

        candidates: list[str] = []
        modal_var = self.__dict__.get("modal_profile_var")
        active_compute = (modal_var.get() or "").strip() if modal_var is not None else ""
        if active_compute and active_compute != CUSTOM_MODAL_OPTION:
            candidates.append(active_compute)
        if pid and pid in self.profiles:
            prof_mp = (self.profiles[pid].modal_profile or "").strip()
            if prof_mp:
                candidates.append(prof_mp)
        candidates.append(DEFAULT_COMPUTE_MODAL_PROFILE)

        compute_profile = next(
            (c for c in candidates if c and c.lower() != target_profile.lower()),
            "",
        )
        if not compute_profile:
            return target_url, None, None, None

        compute_url = self._get_or_resolve_compute_url(compute_profile)
        if not compute_url and compute_profile.lower() != DEFAULT_COMPUTE_MODAL_PROFILE:
            compute_profile = DEFAULT_COMPUTE_MODAL_PROFILE
            compute_url = self._get_or_resolve_compute_url(DEFAULT_COMPUTE_MODAL_PROFILE)

        if not compute_url:
            return target_url, None, None, None

        creds = get_modal_profile_credentials(target_profile)
        if creds is None:
            raise ValueError(
                f"Профиль Modal «{target_profile}» не найден в ~/.modal.toml — "
                f"нет токенов для доступа через compute-сервер «{compute_profile}»."
            )

        tid, tsec = creds
        headers = {
            "X-Modal-Target-Token-Id": tid,
            "X-Modal-Target-Token-Secret": tsec,
        }
        return compute_url, headers, tid, tsec

    def _with_modal_client(
        self,
        pid: Optional[str],
        url: str,
        password: str,
        fn: Callable[[ModalCloudClient], object],
        *,
        extra_headers: Optional[dict[str, str]] = None,
    ):
        eng = self.engines.get(pid) if pid else None
        if (
            not extra_headers
            and eng is not None
            and eng.is_connected
            and getattr(eng.client, "_auth_key", None)
            and eng.client.base_url.rstrip("/") == url.rstrip("/")
        ):
            return fn(eng.client)
        if not url:
            raise ValueError("Не указан URL сервера ModalCloud.")
        if not password:
            raise ValueError("Введите мастер-пароль (или подключите диск) для подписи запроса к Modal.")
        tmp_client = ModalCloudClient(url, extra_headers=extra_headers)
        try:
            tmp_client.unlock(password)
            return fn(tmp_client)
        finally:
            tmp_client.close()

    def _gdrive_format_api_error(self, exc: Exception) -> str:
        if isinstance(exc, ModalApiError) and exc.status_code == 404:
            detail = str(exc).strip()
            if detail and detail.upper() != "HTTP 404" and "not found" not in detail.lower():
                return detail
            modal_var = self.__dict__.get("modal_profile_var")
            active_compute = (modal_var.get() or "").strip() if modal_var is not None else ""
            compute_prof = (
                active_compute
                if active_compute and active_compute != CUSTOM_MODAL_OPTION
                else DEFAULT_COMPUTE_MODAL_PROFILE
            )
            return (
                f"Сервер или маршрут не найден (HTTP 404). "
                f"Проверьте, что сервер профиля «{compute_prof}» развёрнут "
                f"(modal deploy modal_app.py --profile {compute_prof}) "
                f"и целевой профиль есть в ~/.modal.toml."
            )
        return str(exc)

    def _gdrive_refresh_export_choices(self) -> None:
        if not hasattr(self, "gdrive_export_browser"):
            return
        cur_folder = self.gdrive_export_browser.current_folder.strip("/")
        dir_sizes: dict[str, int] = {}
        dir_file_counts: dict[str, int] = {}
        for entry in self._tree_entries:
            if entry.is_dir or entry.policy == "local_only":
                continue
            cp = (entry.cloud_path or "").strip("/")
            if not cp or "/" not in cp:
                continue
            sz = int(entry.cloud_size or 0)
            parts = cp.split("/")[:-1]
            acc = ""
            for part in parts:
                acc = f"{acc}/{part}" if acc else part
                dir_sizes[acc] = dir_sizes.get(acc, 0) + sz
                dir_file_counts[acc] = dir_file_counts.get(acc, 0) + 1

        folders: list[dict] = []
        files: list[dict] = []
        seen_f: set[str] = set()
        seen_d: set[str] = set()
        for entry in self._tree_entries:
            cp = (entry.cloud_path or "").strip("/")
            if not cp:
                continue
            parent = cp.rsplit("/", 1)[0] if "/" in cp else ""
            if parent != cur_folder:
                continue
            if entry.is_dir:
                if cp not in seen_d:
                    seen_d.add(cp)
                    folders.append({
                        "path": cp,
                        "name": cp.split("/")[-1],
                        "size": dir_sizes.get(cp, 0),
                        "file_count": dir_file_counts.get(cp, 0),
                    })
            else:
                if cp not in seen_f:
                    seen_f.add(cp)
                    files.append({"path": cp, "name": entry.name or cp.split("/")[-1], "size": int(entry.cloud_size or 0)})
        if folders or files:
            self.gdrive_export_browser.set_items(cur_folder, folders, files)

    def _gdrive_export_open_folder(self, folder: str) -> None:
        self.gdrive_export_browser.current_folder = (folder or "").strip("/")
        self._gdrive_fetch_remote_files_for_export(self.gdrive_export_browser.current_folder)

    def _gdrive_fetch_remote_files_for_export(self, folder: Optional[str] = None) -> None:
        target_folder = (self.gdrive_export_browser.current_folder if folder is None else folder).strip("/")
        pid, url, pw = self._gdrive_get_profile_credentials()
        self.gdrive_export_browser.set_loading("Загрузка папки Modal...")

        def work() -> None:
            try:
                eff_url, extra_headers, _, _ = self._gdrive_get_compute_target(pid, url)

                def run(client: ModalCloudClient) -> dict:
                    return client.list_dir(target_folder)

                data = self._with_modal_client(pid, eff_url, pw, run, extra_headers=extra_headers)
                folders, files = _extract_modal_dir_items(data)
                self.after(0, self._gdrive_apply_export_choices, target_folder, folders, files)
            except Exception as exc:
                self.after(0, self.gdrive_export_browser.set_items, target_folder, [], [])
                self.after(0, messagebox.showerror, "Список файлов Modal", self._gdrive_format_api_error(exc))

        threading.Thread(target=work, daemon=True).start()

    def _gdrive_apply_export_choices(self, folder: str, folders: list[dict], files: list[dict]) -> None:
        self.gdrive_export_browser.set_items(folder, folders, files)
        self._append_log(
            f"Google Drive: открыта папка Modal '/{folder}' (папок: {len(folders)}, файлов: {len(files)})."
        )

    def _gdrive_remember_target_folder(self, folder_path: str) -> None:
        norm = normalize_rel_path(folder_path)
        if not norm:
            return
        parts = norm.split("/")
        known = set(self._gdrive_remote_folders)
        changed = False
        for i in range(1, len(parts) + 1):
            prefix = "/".join(parts[:i])
            if prefix not in known:
                known.add(prefix)
                changed = True
        if changed:
            self._gdrive_remote_folders = sorted(known, key=str.lower)
            self._gdrive_refresh_folder_choices()

    def _gdrive_refresh_folder_choices(self) -> None:
        folders: set[str] = set()
        for entry in self._tree_entries:
            if entry.is_dir and entry.cloud_path:
                norm = normalize_rel_path(entry.cloud_path)
                if norm:
                    folders.add(norm)
        for p in self._gdrive_remote_folders:
            norm = normalize_rel_path(p)
            if norm:
                folders.add(norm)

        values = (["/"] + sorted(folders, key=str.lower))[:300]
        if hasattr(self, "gdrive_oauth_folder_combo"):
            self.gdrive_oauth_folder_combo.configure(values=values)
        if hasattr(self, "gdrive_public_folder_combo"):
            self.gdrive_public_folder_combo.configure(values=values)
        if hasattr(self, "gdrive_target_folder_var") and not (self.gdrive_target_folder_var.get() or "").strip():
            self.gdrive_target_folder_var.set("/")

    def _gdrive_fetch_remote_folders_async(self, *, quiet: bool = True) -> None:
        pid, url, pw = self._gdrive_get_profile_credentials()
        eng = self.engines.get(pid) if pid else None
        has_live_eng = bool(eng and eng.is_connected and getattr(eng.client, "_auth_key", None))
        if quiet and not has_live_eng and (not url or not pw):
            return

        def work() -> None:
            try:
                eff_url, extra_headers, _, _ = self._gdrive_get_compute_target(pid, url)
                folders = self._with_modal_client(
                    pid, eff_url, pw, lambda c: c.list_all_folders(), extra_headers=extra_headers
                )
                self.after(0, self._gdrive_on_remote_folders_loaded, pid, folders, quiet)
            except Exception as exc:
                err_msg = self._gdrive_format_api_error(exc)
                self.after(0, self._append_log, f"Google Drive: не удалось загрузить список папок Modal ({err_msg}).")
                if not quiet:
                    self.after(0, messagebox.showerror, "Папки Modal", err_msg)

        threading.Thread(target=work, daemon=True).start()

    def _gdrive_on_remote_folders_loaded(self, pid: Optional[str], folders: list[str], quiet: bool) -> None:
        if pid != self.selected_profile_id:
            return
        self._gdrive_remote_folders = list(folders)
        self._gdrive_refresh_folder_choices()
        if not quiet:
            self._append_log(f"Google Drive: обновлён список папок Modal ({len(folders)}).")

    def _gdrive_set_new_folder_buttons(self, *, busy: bool) -> None:
        state = "disabled" if busy else "normal"
        if hasattr(self, "btn_gdrive_new_folder"):
            self.btn_gdrive_new_folder.configure(state=state, text="Создание..." if busy else "+ Создать папку")
        if hasattr(self, "btn_gdrive_pub_new_folder"):
            self.btn_gdrive_pub_new_folder.configure(state=state, text="..." if busy else "+ Папка")

    def _gdrive_create_modal_folder_clicked(self) -> None:
        pid, url, pw = self._gdrive_get_profile_credentials()
        eng = self.engines.get(pid) if pid else None
        has_live_eng = bool(eng and eng.is_connected and getattr(eng.client, "_auth_key", None))
        if not has_live_eng and not pw:
            messagebox.showwarning("Мастер-пароль", "Введите мастер-пароль на вкладке «Диск и подключение».")
            return

        base_folder = normalize_rel_path(self.gdrive_target_folder_var.get())
        dlg = ModalCreateFolderDialog(self, base_folder=base_folder)
        self.wait_window(dlg)
        target_path = dlg.result
        if not target_path:
            return

        self._gdrive_set_new_folder_buttons(busy=True)

        def work() -> None:
            try:
                eff_url, extra_headers, _, _ = self._gdrive_get_compute_target(pid, url)
                res = self._with_modal_client(
                    pid, eff_url, pw, lambda c: c.create_folder(target_path), extra_headers=extra_headers
                )
                created = normalize_rel_path(str(res.get("path") or target_path)) or target_path
                existed = bool(res.get("existed"))
                self.after(0, self._gdrive_on_folder_created, pid, created, existed)
            except Exception as exc:
                self.after(0, self._gdrive_on_folder_create_err, self._gdrive_format_api_error(exc))

        threading.Thread(target=work, daemon=True).start()

    def _gdrive_on_folder_created(self, pid: Optional[str], created_path: str, existed: bool) -> None:
        self._gdrive_set_new_folder_buttons(busy=False)
        if pid != self.selected_profile_id:
            return
        self._gdrive_remember_target_folder(created_path)
        self.gdrive_target_folder_var.set(created_path)
        self._append_log(
            f"Папка в Modal уже существует и выбрана: {created_path}"
            if existed
            else f"Создана папка в Modal: {created_path}"
        )
        eng = self.engines.get(pid) if pid else None
        if eng and eng.is_connected:
            eng.trigger_sync()
        else:
            self._refresh_tree_async(force=True)

    def _gdrive_on_folder_create_err(self, err: str) -> None:
        self._gdrive_set_new_folder_buttons(busy=False)
        messagebox.showerror("Создание папки в Modal", err)

    def _gdrive_move_target_folder_clicked(self) -> None:
        folder = normalize_rel_path(self.gdrive_target_folder_var.get() or "")
        if not folder:
            messagebox.showwarning("Перемещение папки", "Нельзя переместить корневую папку «/».")
            return
        self._gdrive_move_browser_folders_clicked([folder])

    def _gdrive_delete_target_folder_clicked(self) -> None:
        folder = normalize_rel_path(self.gdrive_target_folder_var.get() or "")
        if not folder:
            messagebox.showwarning("Удаление папки", "Нельзя удалить корневую папку «/».")
            return
        self._gdrive_delete_browser_folders_clicked([folder])

    def _gdrive_move_browser_folders_clicked(self, folders: list[str]) -> None:
        clean_folders = [normalize_rel_path(f) for f in folders if normalize_rel_path(f)]
        if not clean_folders:
            return
        pid, url, pw = self._gdrive_get_profile_credentials()
        if not url or not pw:
            eng = self.engines.get(pid) if pid else None
            if not (eng and eng.is_connected):
                messagebox.showwarning("Мастер-пароль", "Введите мастер-пароль на вкладке «Диск и подключение».")
                return

        known_folders = list(getattr(self, "_gdrive_modal_folders", []) or [])
        dlg = ModalMoveFolderDialog(self, clean_folders, known_folders)
        self.wait_window(dlg)
        if dlg.result is None:
            return
        dest_folder = dlg.result

        def work() -> None:
            try:
                eff_url, extra_headers, _, _ = self._gdrive_get_compute_target(pid, url)
                moved_paths: list[str] = []
                for src in clean_folders:
                    res = self._with_modal_client(
                        pid,
                        eff_url,
                        pw,
                        lambda c, s=src: c.move_item(s, dest_folder),
                        extra_headers=extra_headers,
                    )
                    new_p = normalize_rel_path(str((res or {}).get("destination") or ""))
                    if not new_p:
                        leaf = src.rsplit("/", 1)[-1]
                        new_p = f"{dest_folder}/{leaf}" if dest_folder else leaf
                    moved_paths.append(new_p)

                def on_ok() -> None:
                    if len(clean_folders) == 1 and normalize_rel_path(self.gdrive_target_folder_var.get() or "") == clean_folders[0]:
                        self.gdrive_target_folder_var.set(moved_paths[0] or "/")
                    self._append_log(
                        f"[Google Drive] Перемещено папок в Modal: {len(moved_paths)} -> {dest_folder or '/'}"
                    )
                    self._gdrive_fetch_remote_folders_async(quiet=True)
                    self._gdrive_fetch_remote_files_for_export(self.gdrive_export_browser.current_folder)
                    eng = self.engines.get(pid) if pid else None
                    if eng and eng.is_connected:
                        eng.trigger_sync()
                    else:
                        self._refresh_tree_async(force=True)

                self.after(0, on_ok)
            except Exception as exc:
                self.after(0, messagebox.showerror, "Перемещение папки", self._gdrive_format_api_error(exc))

        threading.Thread(target=work, daemon=True).start()

    def _gdrive_delete_browser_folders_clicked(self, folders: list[str]) -> None:
        clean_folders = [normalize_rel_path(f) for f in folders if normalize_rel_path(f)]
        if not clean_folders:
            return
        pid, url, pw = self._gdrive_get_profile_credentials()
        if not url or not pw:
            eng = self.engines.get(pid) if pid else None
            if not (eng and eng.is_connected):
                messagebox.showwarning("Мастер-пароль", "Введите мастер-пароль на вкладке «Диск и подключение».")
                return

        if len(clean_folders) == 1:
            confirm_msg = f"Переместить папку «{clean_folders[0]}» со всем содержимым в корзину Modal?"
        else:
            confirm_msg = f"Переместить выбранные папки ({len(clean_folders)} шт.) со всем содержимым в корзину Modal?"
        if not messagebox.askyesno("Удаление папки", confirm_msg):
            return

        def work() -> None:
            try:
                eff_url, extra_headers, _, _ = self._gdrive_get_compute_target(pid, url)
                self._with_modal_client(
                    pid, eff_url, pw, lambda c: c.move_to_trash(clean_folders), extra_headers=extra_headers
                )

                def on_ok() -> None:
                    cur_target = normalize_rel_path(self.gdrive_target_folder_var.get() or "")
                    if cur_target and any(cur_target == d or cur_target.startswith(d + "/") for d in clean_folders):
                        self.gdrive_target_folder_var.set("/")
                    self._append_log(f"[Google Drive] Удалено в корзину папок Modal: {len(clean_folders)}")
                    self._gdrive_fetch_remote_folders_async(quiet=True)
                    self._gdrive_fetch_remote_files_for_export(self.gdrive_export_browser.current_folder)
                    eng = self.engines.get(pid) if pid else None
                    if eng and eng.is_connected:
                        eng.trigger_sync()
                    else:
                        self._refresh_tree_async(force=True)

                self.after(0, on_ok)
            except Exception as exc:
                self.after(0, messagebox.showerror, "Удаление папки", self._gdrive_format_api_error(exc))

        threading.Thread(target=work, daemon=True).start()

    def _gdrive_import_public_clicked(self) -> None:
        raw_text = self.gdrive_public_urls_box.get("1.0", "end").strip()
        urls = [line.strip() for line in raw_text.splitlines() if line.strip()]
        if not urls:
            messagebox.showwarning("Публичная ссылка", "Вставьте хотя бы одну ссылку Google Drive или Google Docs.")
            return

        pid, url, pw = self._gdrive_get_profile_credentials()
        if not pw:
            messagebox.showwarning("Мастер-пароль", "Введите мастер-пароль на вкладке «Диск и подключение».")
            return
        target_folder = normalize_rel_path(self.gdrive_target_folder_var.get())
        custom_name = (self.gdrive_public_name_var.get() or "").strip() if len(urls) == 1 else ""

        self.btn_gdrive_public_import.configure(state="disabled", text="Запуск...")

        def work() -> None:
            try:
                started_ids: list[str] = []
                eff_url, extra_headers, target_tid, target_tsec = self._gdrive_get_compute_target(pid, url)

                def run(client: ModalCloudClient) -> list[str]:
                    ids: list[str] = []
                    for link in urls:
                        salt = secrets.token_bytes(16)
                        key = derive_encryption_key(pw, salt)
                        res = client.start_gdrive_import(
                            "public",
                            base64.b64encode(key).decode("ascii"),
                            base64.b64encode(salt).decode("ascii"),
                            url=link,
                            target_folder=target_folder,
                            custom_name=custom_name or None,
                            target_modal_token_id=target_tid,
                            target_modal_token_secret=target_tsec,
                        )
                        ids.append(res["job_id"])
                    return ids

                started_ids = self._with_modal_client(pid, eff_url, pw, run, extra_headers=extra_headers)
                self.after(0, self._gdrive_on_import_queued, started_ids, True, target_folder)
            except Exception as exc:
                self.after(0, self._gdrive_on_public_import_error, self._gdrive_format_api_error(exc))

        threading.Thread(target=work, daemon=True).start()

    def _gdrive_on_import_queued(self, job_ids: list[str], clear_public: bool, target_folder: str = "") -> None:
        self.btn_gdrive_public_import.configure(state="normal", text="Загрузить напрямую в Modal ->")
        if clear_public:
            self.gdrive_public_urls_box.delete("1.0", "end")
            self.gdrive_public_name_var.set("")
        if target_folder:
            self._gdrive_remember_target_folder(target_folder)
        self._gdrive_toggle_jobs_panel(force_open=True)
        self._append_log(f"Запущен прямой импорт Google Drive -> Modal ({len(job_ids)} задач).")
        self._gdrive_refresh_jobs_async(quiet=True)

    def _gdrive_on_public_import_error(self, err: str) -> None:
        self.btn_gdrive_public_import.configure(state="normal", text="Загрузить напрямую в Modal ->")
        messagebox.showerror("Импорт из Google Drive", err)

    def _gdrive_oauth_refresh_credentials(self, email: str) -> dict[str, Optional[str]]:
        norm = (email or "").strip().lower()
        acc = self._gdrive_saved_accounts.get(norm)
        refresh_tok = str((acc or {}).get("refresh_token") or "").strip()
        client_id = (self.gdrive_client_id_var.get() or self._gdrive_saved_client_id or "").strip()
        client_secret = (self.gdrive_client_secret_var.get() or self._gdrive_saved_client_secret or "").strip()
        if not refresh_tok or not client_id:
            return {"refresh_token": None, "client_id": None, "client_secret": None}
        return {
            "refresh_token": refresh_tok,
            "client_id": client_id,
            "client_secret": client_secret or None,
        }

    def _gdrive_ensure_access_token_sync(self, email: str, *, min_ttl: float = 60.0) -> str:
        norm = (email or "").strip().lower()
        if not norm:
            raise ValueError("Сначала выберите или добавьте аккаунт Google.")
        cached = self._gdrive_tokens.get(norm)
        if cached and cached.get("access_token") and float(cached.get("expires_at") or 0) > time.time() + min_ttl:
            return str(cached["access_token"])

        acc = self._gdrive_saved_accounts.get(norm)
        refresh_tok = str((acc or {}).get("refresh_token") or "")
        if not refresh_tok:
            if cached and cached.get("access_token") and float(cached.get("expires_at") or 0) > time.time() + 60:
                return str(cached["access_token"])
            raise PermissionError(f"Сессия «{norm}» истекла — нажмите «+ Добавить аккаунт» для повторного входа.")

        client_id = (self.gdrive_client_id_var.get() or self._gdrive_saved_client_id or "").strip()
        client_secret = (self.gdrive_client_secret_var.get() or self._gdrive_saved_client_secret or "").strip()
        refreshed = refresh_google_access_token(client_id, refresh_tok, client_secret)
        self._gdrive_tokens[norm] = {
            "access_token": refreshed["access_token"],
            "expires_at": refreshed["expires_at"],
        }
        return str(refreshed["access_token"])

    def _gdrive_update_export_dest_label(self) -> None:
        dest_var = getattr(self, "gdrive_export_dest_var", None)
        crumbs = getattr(self, "_gdrive_export_crumbs", None) or [("root", "Мой диск")]
        email = (getattr(self, "_gdrive_export_email", "") or self._gdrive_active_email or "").strip()

        has_email = bool(email)
        at_sub = len(crumbs) > 1
        if hasattr(self, "btn_gdrive_export_up"):
            self.btn_gdrive_export_up.configure(state="normal" if (has_email and at_sub) else "disabled")
        if hasattr(self, "btn_gdrive_export_root"):
            self.btn_gdrive_export_root.configure(state="normal" if (has_email and at_sub) else "disabled")
        if hasattr(self, "btn_gdrive_export_new_folder"):
            self.btn_gdrive_export_new_folder.configure(state="normal" if has_email else "disabled")
        if hasattr(self, "btn_gdrive_export_refresh_folders"):
            self.btn_gdrive_export_refresh_folders.configure(state="normal" if has_email else "disabled")

        if dest_var is None:
            return
        if not email:
            dest_var.set("Куда отправится: сначала выберите или добавьте аккаунт Google")
            return
        folder_label = " / ".join(name for _, name in crumbs)
        dest_var.set(f"Куда отправится: {email}  →  {folder_label}")

    def _gdrive_set_add_account_buttons(self, *, state: str, text: str) -> None:
        compact_text = "+ Акк." if text == "+ Добавить аккаунт" else ("Вход..." if "Вход" in text else text)
        for attr in ("btn_gdrive_login", "btn_gdrive_export_add_acc", "btn_gdrive_d2d_add_acc"):
            btn = getattr(self, attr, None)
            if btn is not None:
                lbl = text if attr == "btn_gdrive_login" else compact_text
                btn.configure(state=state, text=lbl)

    def _gdrive_sync_account_combo(self) -> None:
        names = list(self._gdrive_saved_accounts.keys())
        combo_values = names if names else ["(нет добавленных аккаунтов)"]
        if names:
            if self._gdrive_active_email not in self._gdrive_saved_accounts:
                self._gdrive_active_email = names[0]
            active_val = self._gdrive_active_email
            if getattr(self, "_gdrive_export_email", "") not in self._gdrive_saved_accounts:
                self._gdrive_export_email = self._gdrive_active_email
                self._gdrive_export_crumbs = [("root", "Мой диск")]
                self._gdrive_export_folder_map = {}
            export_val = self._gdrive_export_email
            if getattr(self, "_gdrive_d2d_email", "") not in self._gdrive_saved_accounts:
                other_acc = next((em for em in names if em != self._gdrive_active_email), "")
                self._gdrive_d2d_email = other_acc or self._gdrive_active_email
                self._gdrive_d2d_crumbs = [("root", "Мой диск")]
                self._gdrive_d2d_folder_map = {}
            d2d_val = self._gdrive_d2d_email
            self.btn_gdrive_logout.configure(state="normal")
            self.btn_gdrive_refresh.configure(state="normal")
        else:
            self._gdrive_active_email = ""
            self._gdrive_export_email = ""
            self._gdrive_export_crumbs = [("root", "Мой диск")]
            self._gdrive_export_folder_map = {}
            self._gdrive_d2d_email = ""
            self._gdrive_d2d_crumbs = [("root", "Мой диск")]
            self._gdrive_d2d_folder_map = {}
            active_val = "(нет добавленных аккаунтов)"
            export_val = "(нет добавленных аккаунтов)"
            d2d_val = "(нет добавленных аккаунтов)"
            self.btn_gdrive_logout.configure(state="disabled")
            self.btn_gdrive_refresh.configure(state="disabled")

        if hasattr(self, "gdrive_account_combo"):
            self.gdrive_account_combo.configure(values=combo_values)
        self.gdrive_account_var.set(active_val)

        if hasattr(self, "gdrive_export_account_combo"):
            self.gdrive_export_account_combo.configure(values=combo_values)
        if hasattr(self, "gdrive_export_account_var"):
            self.gdrive_export_account_var.set(export_val)

        if hasattr(self, "gdrive_d2d_account_combo"):
            self.gdrive_d2d_account_combo.configure(values=combo_values)
        if hasattr(self, "gdrive_d2d_account_var"):
            self.gdrive_d2d_account_var.set(d2d_val)

        self._gdrive_update_export_dest_label()
        self._gdrive_update_d2d_dest_label()
        self._gdrive_update_oauth_toggle_button()

    def _gdrive_on_account_selected(self, chosen_email: str) -> None:
        clean = (chosen_email or "").strip().lower()
        if not clean or clean == "(нет добавленных аккаунтов)" or clean not in self._gdrive_saved_accounts:
            return
        self._gdrive_active_email = clean
        if hasattr(self, "gdrive_account_var"):
            self.gdrive_account_var.set(clean)
        if not getattr(self, "_gdrive_export_email", ""):
            self._gdrive_export_email = clean
            self._gdrive_export_crumbs = [("root", "Мой диск")]
            self._gdrive_export_folder_map = {}
            if hasattr(self, "gdrive_export_account_var"):
                self.gdrive_export_account_var.set(clean)
        save_gdrive_settings(
            self.gdrive_client_id_var.get(),
            self.gdrive_client_secret_var.get(),
            active_email=clean,
        )
        self._gdrive_crumbs = [("root", "Мой диск")]
        self.gdrive_search_var.set("")
        self._gdrive_update_export_dest_label()
        self._gdrive_refresh_drive_list()

    def _gdrive_on_export_account_selected(self, chosen_email: str) -> None:
        clean = (chosen_email or "").strip().lower()
        if not clean or clean == "(нет добавленных аккаунтов)" or clean not in self._gdrive_saved_accounts:
            return
        self._gdrive_export_email = clean
        if hasattr(self, "gdrive_export_account_var"):
            self.gdrive_export_account_var.set(clean)
        self._gdrive_export_crumbs = [("root", "Мой диск")]
        self._gdrive_export_folder_map = {}
        self._save_ui_session_state()
        self._gdrive_update_export_dest_label()
        self._gdrive_refresh_export_drive_folders(quiet=True)

    def _gdrive_export_go_up_clicked(self) -> None:
        if len(self._gdrive_export_crumbs) > 1:
            self._gdrive_export_crumbs.pop()
            self._save_ui_session_state()
            self._gdrive_update_export_dest_label()
            self._gdrive_refresh_export_drive_folders(quiet=True)

    def _gdrive_export_go_root_clicked(self) -> None:
        if len(self._gdrive_export_crumbs) > 1:
            self._gdrive_export_crumbs = [("root", "Мой диск")]
            self._save_ui_session_state()
            self._gdrive_update_export_dest_label()
            self._gdrive_refresh_export_drive_folders(quiet=True)

    def _gdrive_on_export_subfolder_selected(self, chosen_label: str) -> None:
        target = getattr(self, "_gdrive_export_folder_map", {}).get(chosen_label)
        if not target:
            return
        fid, fname = target
        self._gdrive_export_crumbs.append((fid, fname))
        self._save_ui_session_state()
        self._gdrive_update_export_dest_label()
        self._gdrive_refresh_export_drive_folders(quiet=True)

    def _gdrive_refresh_export_drive_folders(self, *, quiet: bool = True) -> None:
        email = (getattr(self, "_gdrive_export_email", "") or "").strip()
        if not email:
            return
        crumbs = getattr(self, "_gdrive_export_crumbs", None) or [("root", "Мой диск")]
        folder_id = crumbs[-1][0]
        self._gdrive_export_folder_gen = getattr(self, "_gdrive_export_folder_gen", 0) + 1
        gen = self._gdrive_export_folder_gen

        if hasattr(self, "gdrive_export_subfolder_combo"):
            self.gdrive_export_subfolder_combo.configure(values=["(загрузка папок...)"])
            self.gdrive_export_subfolder_var.set("(загрузка папок...)")
        if hasattr(self, "btn_gdrive_export_refresh_folders"):
            self.btn_gdrive_export_refresh_folders.configure(state="disabled")

        def work() -> None:
            try:
                token = self._gdrive_ensure_access_token_sync(email)
                folders = list_drive_folders(token, folder_id=folder_id)
                self.after(0, lambda: self._gdrive_on_export_folders_loaded(email, gen, folders))
            except Exception as exc:
                self.after(0, lambda e=exc: self._gdrive_on_export_folders_err(email, gen, str(e), quiet=quiet))

        threading.Thread(target=work, daemon=True).start()

    def _gdrive_on_export_folders_loaded(self, email: str, gen: int, folders: list[dict]) -> None:
        if gen != getattr(self, "_gdrive_export_folder_gen", 0) or email != getattr(self, "_gdrive_export_email", ""):
            return
        if hasattr(self, "btn_gdrive_export_refresh_folders"):
            self.btn_gdrive_export_refresh_folders.configure(state="normal")
        folder_map: dict[str, tuple[str, str]] = {}
        for item in folders:
            fid = effective_drive_id(item)
            fname = str(item.get("name") or "").strip() or fid
            if not fid:
                continue
            label = fname if fname not in folder_map else f"{fname} ({fid[:6]})"
            folder_map[label] = (fid, fname)
        self._gdrive_export_folder_map = folder_map
        if hasattr(self, "gdrive_export_subfolder_combo"):
            if folder_map:
                placeholder = "(открыть подпапку...)"
                values = [placeholder] + list(folder_map.keys())
            else:
                placeholder = "(подпапок нет)"
                values = [placeholder]
            self.gdrive_export_subfolder_combo.configure(values=values)
            self.gdrive_export_subfolder_var.set(placeholder)

    def _gdrive_on_export_folders_err(self, email: str, gen: int, err: str, *, quiet: bool = True) -> None:
        if gen != getattr(self, "_gdrive_export_folder_gen", 0) or email != getattr(self, "_gdrive_export_email", ""):
            return
        if hasattr(self, "btn_gdrive_export_refresh_folders"):
            self.btn_gdrive_export_refresh_folders.configure(state="normal")
        self._gdrive_export_folder_map = {}
        if hasattr(self, "gdrive_export_subfolder_combo"):
            self.gdrive_export_subfolder_combo.configure(values=["(ошибка загрузки — нажмите «Обновить»)"])
            self.gdrive_export_subfolder_var.set("(ошибка загрузки — нажмите «Обновить»)")
        if not quiet:
            messagebox.showerror("Папки Google Drive", err)

    def _gdrive_create_export_folder_clicked(self) -> None:
        email = (getattr(self, "_gdrive_export_email", "") or "").strip()
        if not email:
            messagebox.showwarning("Google Drive", "Сначала выберите или добавьте аккаунт Google.")
            return
        crumbs = getattr(self, "_gdrive_export_crumbs", None) or [("root", "Мой диск")]
        parent_id, parent_name = crumbs[-1]
        folder_name = simpledialog.askstring(
            "Новая папка на Google Диске",
            f"Создать папку внутри «{parent_name}» ({email}):",
            parent=self,
        )
        if not folder_name or not folder_name.strip():
            return
        clean_name = folder_name.strip()
        if hasattr(self, "btn_gdrive_export_new_folder"):
            self.btn_gdrive_export_new_folder.configure(state="disabled")

        def work() -> None:
            try:
                token = self._gdrive_ensure_access_token_sync(email)
                created = create_drive_folder(token, clean_name, parent_id=parent_id)
                self.after(0, lambda: self._gdrive_on_export_folder_created(email, created, clean_name))
            except Exception as exc:
                self.after(0, lambda e=exc: self._gdrive_on_export_folder_create_err(str(e)))

        threading.Thread(target=work, daemon=True).start()

    def _gdrive_on_export_folder_created(self, email: str, created: dict, fallback_name: str) -> None:
        if hasattr(self, "btn_gdrive_export_new_folder"):
            self.btn_gdrive_export_new_folder.configure(state="normal")
        new_id = str(created.get("id") or "").strip()
        new_name = str(created.get("name") or fallback_name).strip() or fallback_name
        if email == getattr(self, "_gdrive_export_email", "") and new_id:
            self._gdrive_export_crumbs.append((new_id, new_name))
            self._save_ui_session_state()
            self._gdrive_update_export_dest_label()
            self._gdrive_refresh_export_drive_folders(quiet=True)
        self._append_log(f"Создана папка Google Drive «{new_name}» в {email}")

    def _gdrive_on_export_folder_create_err(self, err: str) -> None:
        if hasattr(self, "btn_gdrive_export_new_folder"):
            self.btn_gdrive_export_new_folder.configure(state="normal")
        messagebox.showerror("Создание папки Google Drive", err)

    def _gdrive_update_d2d_dest_label(self) -> None:
        dest_var = getattr(self, "gdrive_d2d_dest_var", None)
        crumbs = getattr(self, "_gdrive_d2d_crumbs", None) or [("root", "Мой диск")]
        email = (getattr(self, "_gdrive_d2d_email", "") or "").strip()

        has_email = bool(email)
        at_sub = len(crumbs) > 1
        if hasattr(self, "btn_gdrive_d2d_up"):
            self.btn_gdrive_d2d_up.configure(state="normal" if (has_email and at_sub) else "disabled")
        if hasattr(self, "btn_gdrive_d2d_root"):
            self.btn_gdrive_d2d_root.configure(state="normal" if (has_email and at_sub) else "disabled")
        if hasattr(self, "btn_gdrive_d2d_new_folder"):
            self.btn_gdrive_d2d_new_folder.configure(state="normal" if has_email else "disabled")
        if hasattr(self, "btn_gdrive_d2d_refresh_folders"):
            self.btn_gdrive_d2d_refresh_folders.configure(state="normal" if has_email else "disabled")

        if dest_var is None:
            return
        if not email:
            dest_var.set("Куда перенесётся: сначала выберите или добавьте аккаунт Google")
            return
        folder_label = " / ".join(name for _, name in crumbs)
        dest_var.set(f"Куда перенесётся: {email}  →  {folder_label}")

    def _gdrive_on_d2d_account_selected(self, chosen_email: str) -> None:
        clean = (chosen_email or "").strip().lower()
        if not clean or clean == "(нет добавленных аккаунтов)" or clean not in self._gdrive_saved_accounts:
            return
        self._gdrive_d2d_email = clean
        if hasattr(self, "gdrive_d2d_account_var"):
            self.gdrive_d2d_account_var.set(clean)
        self._gdrive_d2d_crumbs = [("root", "Мой диск")]
        self._gdrive_d2d_folder_map = {}
        self._save_ui_session_state()
        self._gdrive_update_d2d_dest_label()
        self._gdrive_refresh_d2d_drive_folders(quiet=True)

    def _gdrive_d2d_go_up_clicked(self) -> None:
        if len(self._gdrive_d2d_crumbs) > 1:
            self._gdrive_d2d_crumbs.pop()
            self._save_ui_session_state()
            self._gdrive_update_d2d_dest_label()
            self._gdrive_refresh_d2d_drive_folders(quiet=True)

    def _gdrive_d2d_go_root_clicked(self) -> None:
        if len(self._gdrive_d2d_crumbs) > 1:
            self._gdrive_d2d_crumbs = [("root", "Мой диск")]
            self._save_ui_session_state()
            self._gdrive_update_d2d_dest_label()
            self._gdrive_refresh_d2d_drive_folders(quiet=True)

    def _gdrive_d2d_open_folder(self, folder_id: str, folder_name: str) -> None:
        fid = (folder_id or "").strip()
        if not fid:
            return
        crumbs = self.__dict__.get("_gdrive_d2d_crumbs")
        if not crumbs:
            crumbs = [("root", "Мой диск")]
            self._gdrive_d2d_crumbs = crumbs
        crumbs.append((fid, (folder_name or fid).strip() or fid))
        self._save_ui_session_state()
        self._gdrive_update_d2d_dest_label()
        self._gdrive_refresh_d2d_drive_folders(quiet=True)

    def _gdrive_on_d2d_subfolder_selected(self, chosen_label: str) -> None:
        target = (self.__dict__.get("_gdrive_d2d_folder_map") or {}).get(chosen_label)
        if not target:
            return
        fid, fname = target
        self._gdrive_d2d_open_folder(fid, fname)

    def _gdrive_render_d2d_items(self, *, loading: bool = False, error: str = "") -> None:
        list_frame = self.__dict__.get("gdrive_d2d_list_frame")
        if list_frame is None:
            return
        self._gdrive_d2d_folder_meta_labels = {}
        for child in list_frame.winfo_children():
            child.destroy()

        email = (self.__dict__.get("_gdrive_d2d_email") or "").strip()
        if not email:
            ctk.CTkLabel(
                list_frame,
                text="Выберите или добавьте аккаунт Google.",
                text_color="#9ca3af",
                wraplength=380,
                justify="left",
            ).grid(row=0, column=0, columnspan=3, padx=10, pady=14, sticky="w")
            return

        if loading:
            ctk.CTkLabel(
                list_frame,
                text="Загрузка содержимого папки...",
                text_color="#9ca3af",
            ).grid(row=0, column=0, columnspan=3, padx=10, pady=14, sticky="w")
            return

        if error:
            ctk.CTkLabel(
                list_frame,
                text=f"Ошибка загрузки: {error}",
                text_color="#f87171",
                wraplength=380,
                justify="left",
            ).grid(row=0, column=0, columnspan=3, padx=10, pady=14, sticky="w")
            return

        items = self.__dict__.get("_gdrive_d2d_items") or []
        if not items:
            ctk.CTkLabel(
                list_frame,
                text="В этой папке пока нет файлов (или нажмите «Обновить»).",
                text_color="#9ca3af",
                wraplength=380,
                justify="left",
            ).grid(row=0, column=0, columnspan=3, padx=10, pady=14, sticky="w")
            return

        for idx, item in enumerate(items):
            fid = str(item.get("id") or "")
            eff_id = effective_drive_id(item)
            name = str(item.get("name") or fid)
            is_dir = is_drive_folder(item)
            is_shortcut = is_drive_shortcut(item)
            size_val = item.get("size")

            if is_dir:
                ctk.CTkButton(
                    list_frame,
                    text="Открыть",
                    width=64,
                    height=22,
                    fg_color="#334155",
                    hover_color="#475569",
                    command=lambda i=eff_id, n=name: self._gdrive_d2d_open_folder(i, n),
                ).grid(row=idx, column=0, padx=(6, 6), pady=2, sticky="w")
                prefix = "[Папка ↗] " if is_shortcut else "[Папка] "
                cached = (self.__dict__.get("_gdrive_folder_size_cache") or {}).get((email, eff_id))
                meta_txt = self._gdrive_format_folder_meta(cached) if cached is not None else "Папка (считаю...)"
            else:
                ctk.CTkLabel(list_frame, text="", width=64).grid(row=idx, column=0, padx=(6, 6), pady=2)
                prefix = ""
                meta_txt = (
                    format_bytes(int(size_val))
                    if str(size_val or "").isdigit()
                    else ("Ярлык" if is_shortcut else "Google Doc")
                )

            ctk.CTkLabel(
                list_frame,
                text=f"{prefix}{name}",
                anchor="w",
            ).grid(row=idx, column=1, padx=4, pady=2, sticky="ew")

            meta_lbl = ctk.CTkLabel(
                list_frame,
                text=meta_txt,
                text_color="#9ca3af",
            )
            meta_lbl.grid(row=idx, column=2, padx=(6, 10), pady=2, sticky="e")
            if is_dir and fid:
                self._gdrive_d2d_folder_meta_labels[fid] = meta_lbl

    def _gdrive_clear_folder_size_cache(self, email: str) -> None:
        clean_email = (email or "").strip().lower()
        if not clean_email:
            return
        size_cache = self.__dict__.get("_gdrive_folder_size_cache")
        if isinstance(size_cache, dict):
            for key in [k for k in size_cache if str(k[0] or "").strip().lower() == clean_email]:
                size_cache.pop(key, None)

    def _gdrive_refresh_d2d_drive_folders(self, *, quiet: bool = True, refresh_sizes: bool = False) -> None:
        email = (self.__dict__.get("_gdrive_d2d_email") or "").strip()
        if not email:
            self._gdrive_render_d2d_items()
            return
        if not quiet or refresh_sizes:
            self._gdrive_clear_folder_size_cache(email)
        crumbs = self.__dict__.get("_gdrive_d2d_crumbs") or [("root", "Мой диск")]
        folder_id = crumbs[-1][0]
        self._gdrive_d2d_folder_gen = int(self.__dict__.get("_gdrive_d2d_folder_gen") or 0) + 1
        gen = self._gdrive_d2d_folder_gen

        if "gdrive_d2d_subfolder_combo" in self.__dict__:
            self.gdrive_d2d_subfolder_combo.configure(values=["(загрузка папок...)"])
            self.gdrive_d2d_subfolder_var.set("(загрузка папок...)")
        if "btn_gdrive_d2d_refresh_folders" in self.__dict__:
            self.btn_gdrive_d2d_refresh_folders.configure(state="disabled")
        self._gdrive_render_d2d_items(loading=True)

        def work() -> None:
            try:
                token = self._gdrive_ensure_access_token_sync(email)
                items = list_drive_folder_items(token, folder_id=folder_id)
                self.after(0, lambda: self._gdrive_on_d2d_folders_loaded(email, gen, items))
            except Exception as exc:
                self.after(0, lambda e=exc: self._gdrive_on_d2d_folders_err(email, gen, str(e), quiet=quiet))

        threading.Thread(target=work, daemon=True).start()

    def _gdrive_on_d2d_folders_loaded(self, email: str, gen: int, items: list[dict]) -> None:
        if gen != int(self.__dict__.get("_gdrive_d2d_folder_gen") or 0) or email != self.__dict__.get("_gdrive_d2d_email", ""):
            return
        if "btn_gdrive_d2d_refresh_folders" in self.__dict__:
            self.btn_gdrive_d2d_refresh_folders.configure(state="normal")
        sorted_items = sorted(
            items or [],
            key=lambda it: (0 if is_drive_folder(it) else 1, str(it.get("name") or "").casefold()),
        )
        self._gdrive_d2d_items = sorted_items
        folder_map: dict[str, tuple[str, str]] = {}
        for item in sorted_items:
            if not is_drive_folder(item):
                continue
            fid = effective_drive_id(item)
            fname = str(item.get("name") or "").strip() or fid
            if not fid:
                continue
            label = fname if fname not in folder_map else f"{fname} ({fid[:6]})"
            folder_map[label] = (fid, fname)
        self._gdrive_d2d_folder_map = folder_map
        if "gdrive_d2d_subfolder_combo" in self.__dict__:
            if folder_map:
                placeholder = "(открыть подпапку...)"
                values = [placeholder] + list(folder_map.keys())
            else:
                placeholder = "(подпапок нет)"
                values = [placeholder]
            self.gdrive_d2d_subfolder_combo.configure(values=values)
            self.gdrive_d2d_subfolder_var.set(placeholder)
        self._gdrive_render_d2d_items()
        self._gdrive_start_d2d_folder_size_scan(email, gen, sorted_items)

    def _gdrive_on_d2d_folders_err(self, email: str, gen: int, err: str, *, quiet: bool = True) -> None:
        if gen != int(self.__dict__.get("_gdrive_d2d_folder_gen") or 0) or email != self.__dict__.get("_gdrive_d2d_email", ""):
            return
        if "btn_gdrive_d2d_refresh_folders" in self.__dict__:
            self.btn_gdrive_d2d_refresh_folders.configure(state="normal")
        self._gdrive_d2d_folder_map = {}
        self._gdrive_d2d_items = []
        if "gdrive_d2d_subfolder_combo" in self.__dict__:
            self.gdrive_d2d_subfolder_combo.configure(values=["(ошибка загрузки — нажмите «Обновить»)"])
            self.gdrive_d2d_subfolder_var.set("(ошибка загрузки — нажмите «Обновить»)")
        self._gdrive_render_d2d_items(error=err)
        if not quiet:
            messagebox.showerror("Папки Google Drive", err)

    def _gdrive_create_d2d_folder_clicked(self) -> None:
        email = (getattr(self, "_gdrive_d2d_email", "") or "").strip()
        if not email:
            messagebox.showwarning("Google Drive", "Сначала выберите или добавьте аккаунт Google.")
            return
        crumbs = getattr(self, "_gdrive_d2d_crumbs", None) or [("root", "Мой диск")]
        parent_id, parent_name = crumbs[-1]
        folder_name = simpledialog.askstring(
            "Новая папка на Google Диске",
            f"Создать папку внутри «{parent_name}» ({email}):",
            parent=self,
        )
        if not folder_name or not folder_name.strip():
            return
        clean_name = folder_name.strip()
        if hasattr(self, "btn_gdrive_d2d_new_folder"):
            self.btn_gdrive_d2d_new_folder.configure(state="disabled")

        def work() -> None:
            try:
                token = self._gdrive_ensure_access_token_sync(email)
                created = create_drive_folder(token, clean_name, parent_id=parent_id)
                self.after(0, lambda: self._gdrive_on_d2d_folder_created(email, created, clean_name))
            except Exception as exc:
                self.after(0, lambda e=exc: self._gdrive_on_d2d_folder_create_err(str(e)))

        threading.Thread(target=work, daemon=True).start()

    def _gdrive_on_d2d_folder_created(self, email: str, created: dict, fallback_name: str) -> None:
        if hasattr(self, "btn_gdrive_d2d_new_folder"):
            self.btn_gdrive_d2d_new_folder.configure(state="normal")
        new_id = str(created.get("id") or "").strip()
        new_name = str(created.get("name") or fallback_name).strip() or fallback_name
        if email == getattr(self, "_gdrive_d2d_email", "") and new_id:
            self._gdrive_d2d_crumbs.append((new_id, new_name))
            self._save_ui_session_state()
            self._gdrive_update_d2d_dest_label()
            self._gdrive_refresh_d2d_drive_folders(quiet=True)
        self._append_log(f"Создана папка Google Drive «{new_name}» в {email}")

    def _gdrive_on_d2d_folder_create_err(self, err: str) -> None:
        if hasattr(self, "btn_gdrive_d2d_new_folder"):
            self.btn_gdrive_d2d_new_folder.configure(state="normal")
        messagebox.showerror("Создание папки Google Drive", err)

    def _gdrive_oauth_login_clicked(self, *, target: str = "drive") -> None:
        client_id = (self.gdrive_client_id_var.get() or "").strip()
        client_secret = (self.gdrive_client_secret_var.get() or "").strip()
        if not client_id:
            self._gdrive_toggle_oauth_panel(force=True)
            self._gdrive_show_guide()
            return

        save_gdrive_settings(client_id, client_secret)
        self._gdrive_saved_client_id = client_id
        self._gdrive_saved_client_secret = client_secret
        self._gdrive_set_add_account_buttons(state="disabled", text="Вход в браузере...")
        self.gdrive_auth_status_var.set("Подтвердите вход и выберите нужный Google Диск в браузере...")

        def work() -> None:
            try:
                tok = authenticate_google_drive(client_id, client_secret)
                self.after(0, lambda t=tok, tgt=target: self._gdrive_on_oauth_ok(t, target=tgt))
            except Exception as exc:
                self.after(0, self._gdrive_on_oauth_err, str(exc))

        threading.Thread(target=work, daemon=True).start()

    def _gdrive_on_oauth_ok(self, tok: dict, *, target: str = "drive") -> None:
        email = (tok.get("email") or "google-account").strip().lower()
        display_name = str(tok.get("display_name") or "").strip()
        refresh_tok = str(tok.get("refresh_token") or "")
        should_set_active = (target not in ("export", "d2d")) or (not self._gdrive_active_email)
        cfg = upsert_gdrive_account(
            email,
            display_name=display_name,
            refresh_token=refresh_tok,
            set_active=should_set_active,
        )
        self._gdrive_saved_accounts = dict(cfg.get("accounts") or {})
        self._gdrive_tokens[email] = {
            "access_token": tok["access_token"],
            "expires_at": tok.get("expires_at") or (int(time.time()) + 3500),
        }
        if target == "export":
            self._gdrive_export_email = email
            self._gdrive_export_crumbs = [("root", "Мой диск")]
            self._gdrive_export_folder_map = {}
            if not self._gdrive_active_email:
                self._gdrive_active_email = email
                self._gdrive_crumbs = [("root", "Мой диск")]
        elif target == "d2d":
            self._gdrive_d2d_email = email
            self._gdrive_d2d_crumbs = [("root", "Мой диск")]
            self._gdrive_d2d_folder_map = {}
            if not self._gdrive_active_email:
                self._gdrive_active_email = email
                self._gdrive_crumbs = [("root", "Мой диск")]
        else:
            self._gdrive_active_email = email
            if not getattr(self, "_gdrive_export_email", ""):
                self._gdrive_export_email = email
                self._gdrive_export_crumbs = [("root", "Мой диск")]
                self._gdrive_export_folder_map = {}
            if not getattr(self, "_gdrive_d2d_email", ""):
                self._gdrive_d2d_email = email
                self._gdrive_d2d_crumbs = [("root", "Мой диск")]
                self._gdrive_d2d_folder_map = {}
            self._gdrive_crumbs = [("root", "Мой диск")]

        self._gdrive_set_add_account_buttons(state="normal", text="+ Добавить аккаунт")
        self._gdrive_sync_account_combo()
        if target == "export" or not getattr(self, "_gdrive_export_folder_map", None):
            self._gdrive_refresh_export_drive_folders(quiet=True)
        if target == "d2d" or not getattr(self, "_gdrive_d2d_folder_map", None):
            self._gdrive_refresh_d2d_drive_folders(quiet=True)
        if should_set_active:
            self.gdrive_auth_status_var.set(f"Подключён: {email}")
            self._gdrive_refresh_drive_list()
        else:
            self._save_ui_session_state()
        self._append_log(f"Подключён Google Диск: {email}")

    def _gdrive_on_oauth_err(self, err: str) -> None:
        self._gdrive_set_add_account_buttons(state="normal", text="+ Добавить аккаунт")
        self.gdrive_auth_status_var.set(f"Ошибка входа: {err}")
        messagebox.showerror("Вход в Google Drive", err)

    def _gdrive_remove_account_clicked(self) -> None:
        target = self._gdrive_active_email
        if not target or target not in self._gdrive_saved_accounts:
            return
        if not messagebox.askyesno(
            "Удалить аккаунт Google",
            f"Удалить сохранённый аккаунт «{target}» из списка?\n"
            "Файлы на самом Google Диске затронуты не будут.",
        ):
            return
        self._gdrive_tokens.pop(target, None)
        cfg = remove_gdrive_account(target)
        self._gdrive_saved_accounts = dict(cfg.get("accounts") or {})
        self._gdrive_active_email = str(cfg.get("active_email") or "")
        self._gdrive_crumbs = [("root", "Мой диск")]
        self._gdrive_items = []
        self._gdrive_selected_vars.clear()
        self.btn_gdrive_up.configure(state="disabled")
        self.btn_gdrive_import_selected.configure(state="disabled")
        if hasattr(self, "btn_gdrive_d2d_transfer"):
            self.btn_gdrive_d2d_transfer.configure(state="disabled")
        self.gdrive_crumb_var.set("Папка: Мой диск")
        self._gdrive_sync_account_combo()
        self.gdrive_auth_status_var.set(
            f"Выбран: {self._gdrive_active_email} (нажмите «Обновить»)"
            if self._gdrive_active_email
            else "Статус: нажмите «+ Добавить аккаунт» для входа в нужный Google Диск"
        )
        self._gdrive_render_drive_items()

    def _gdrive_go_up_clicked(self) -> None:
        if len(self._gdrive_crumbs) > 1:
            self._gdrive_crumbs.pop()
            self.gdrive_search_var.set("")
            self._gdrive_refresh_drive_list()

    def _gdrive_open_folder(self, folder_id: str, folder_name: str) -> None:
        self._gdrive_crumbs.append((folder_id, folder_name))
        self.gdrive_search_var.set("")
        self._gdrive_refresh_drive_list()

    def _gdrive_refresh_drive_list(self, *, refresh_sizes: bool = False) -> None:
        email = self._gdrive_active_email
        if not email:
            return
        if refresh_sizes:
            self._gdrive_clear_folder_size_cache(email)
        folder_id, folder_name = self._gdrive_crumbs[-1]
        query_text = (self.gdrive_search_var.get() or "").strip()
        crumb_path = " / ".join(name for _, name in self._gdrive_crumbs)
        self.gdrive_crumb_var.set(f"Папка: {crumb_path}")
        self.btn_gdrive_up.configure(state="normal" if len(self._gdrive_crumbs) > 1 else "disabled")
        self._gdrive_update_export_dest_label()
        self._save_ui_session_state()
        self.btn_gdrive_refresh.configure(state="disabled")
        self.gdrive_auth_status_var.set(f"Загрузка списка файлов для {email}...")

        def work() -> None:
            try:
                token = self._gdrive_ensure_access_token_sync(email)
                res = list_drive_files(token, folder_id=folder_id, query=query_text)
                self.after(0, self._gdrive_on_list_loaded, email, res.get("files") or [])
            except Exception as exc:
                self.after(0, self._gdrive_on_list_err, str(exc))

        threading.Thread(target=work, daemon=True).start()

    def _gdrive_on_list_loaded(self, email: str, items: list[dict]) -> None:
        if email != self._gdrive_active_email:
            return
        self._gdrive_list_gen += 1
        gen = self._gdrive_list_gen
        items = sorted(
            items,
            key=lambda it: (0 if is_drive_folder(it) else 1, str(it.get("name") or "").casefold()),
        )
        self._gdrive_items = items
        self._gdrive_selected_vars = {}
        self.btn_gdrive_refresh.configure(state="normal")
        self.gdrive_auth_status_var.set(f"Подключён: {email}")
        self._gdrive_render_drive_items()
        self._gdrive_start_folder_size_scan(email, gen, items)

    @staticmethod
    def _gdrive_format_folder_meta(stats: dict[str, int]) -> str:
        total_bytes = int(stats.get("total_bytes") or 0)
        file_count = int(stats.get("file_count") or 0)
        if file_count == 0 and total_bytes == 0:
            return "Папка · пусто"
        return f"Папка · {format_bytes(total_bytes)} ({file_count} ф.)"

    def _gdrive_run_folder_size_scan(
        self,
        email: str,
        items: list[dict],
        *,
        should_cancel: Callable[[], bool],
        on_ready: Callable[[str, str, dict[str, int]], None],
        on_error: Callable[[str], None],
    ) -> None:
        size_cache = self.__dict__.get("_gdrive_folder_size_cache") or {}
        folder_targets = [
            (str(item.get("id") or ""), effective_drive_id(item))
            for item in items
            if is_drive_folder(item)
            and str(item.get("id") or "")
            and effective_drive_id(item)
            and (email, effective_drive_id(item)) not in size_cache
        ]
        if not folder_targets:
            return
        if "_gdrive_ensure_access_token_sync" not in type(self).__dict__ and not hasattr(self, "_gdrive_tokens"):
            return

        def work() -> None:
            try:
                token = self._gdrive_ensure_access_token_sync(email)
            except Exception:
                return

            thread_local = threading.local()
            clients_lock = threading.Lock()
            created_clients: list[httpx.Client] = []

            def get_client() -> httpx.Client:
                cli = getattr(thread_local, "http_client", None)
                if cli is None:
                    cli = httpx.Client(timeout=30.0)
                    thread_local.http_client = cli
                    with clients_lock:
                        created_clients.append(cli)
                return cli

            def calc_one(pair: tuple[str, str]) -> None:
                fid, eff_id = pair
                if should_cancel():
                    return
                try:
                    stats = compute_drive_folder_size(
                        token,
                        eff_id,
                        client=get_client(),
                        should_cancel=should_cancel,
                    )
                    if not should_cancel():
                        self.after(0, on_ready, fid, eff_id, stats)
                except Exception:
                    if not should_cancel():
                        self.after(0, on_error, fid)

            try:
                with ThreadPoolExecutor(max_workers=8) as pool:
                    list(pool.map(calc_one, folder_targets))
            finally:
                for cli in created_clients:
                    try:
                        cli.close()
                    except Exception:
                        pass

        threading.Thread(target=work, daemon=True).start()

    def _gdrive_start_d2d_folder_size_scan(self, email: str, gen: int, items: list[dict]) -> None:
        if "gdrive_d2d_list_frame" not in self.__dict__:
            return

        def should_cancel() -> bool:
            return (
                bool(self.__dict__.get("_is_quitting"))
                or int(self.__dict__.get("_gdrive_d2d_folder_gen") or 0) != gen
                or self.__dict__.get("_gdrive_d2d_email", "") != email
            )

        self._gdrive_run_folder_size_scan(
            email,
            items,
            should_cancel=should_cancel,
            on_ready=lambda fid, eff_id, stats: self._gdrive_on_d2d_folder_size_ready(email, gen, fid, eff_id, stats),
            on_error=lambda fid: self._gdrive_on_d2d_folder_size_error(email, gen, fid),
        )

    def _gdrive_on_d2d_folder_size_ready(
        self,
        email: str,
        gen: int,
        fid: str,
        eff_id: str,
        stats: dict[str, int],
    ) -> None:
        size_cache = self.__dict__.get("_gdrive_folder_size_cache")
        if not isinstance(size_cache, dict):
            size_cache = {}
            self._gdrive_folder_size_cache = size_cache
        size_cache[(email, eff_id)] = stats
        if email != self.__dict__.get("_gdrive_d2d_email", "") or gen != int(self.__dict__.get("_gdrive_d2d_folder_gen") or 0):
            return
        lbl = (self.__dict__.get("_gdrive_d2d_folder_meta_labels") or {}).get(fid)
        if lbl is not None and lbl.winfo_exists():
            lbl.configure(text=self._gdrive_format_folder_meta(stats))

    def _gdrive_on_d2d_folder_size_error(self, email: str, gen: int, fid: str) -> None:
        if email != self.__dict__.get("_gdrive_d2d_email", "") or gen != int(self.__dict__.get("_gdrive_d2d_folder_gen") or 0):
            return
        lbl = (self.__dict__.get("_gdrive_d2d_folder_meta_labels") or {}).get(fid)
        if lbl is not None and lbl.winfo_exists():
            lbl.configure(text="Папка")

    def _gdrive_start_folder_size_scan(self, email: str, gen: int, items: list[dict]) -> None:
        def should_cancel() -> bool:
            return self._is_quitting or self._gdrive_list_gen != gen or self._gdrive_active_email != email

        self._gdrive_run_folder_size_scan(
            email,
            items,
            should_cancel=should_cancel,
            on_ready=lambda fid, eff_id, stats: self._gdrive_on_folder_size_ready(email, gen, fid, eff_id, stats),
            on_error=lambda fid: self._gdrive_on_folder_size_error(email, gen, fid),
        )

    def _gdrive_on_folder_size_ready(
        self,
        email: str,
        gen: int,
        fid: str,
        eff_id: str,
        stats: dict[str, int],
    ) -> None:
        self._gdrive_folder_size_cache[(email, eff_id)] = stats
        if email != self._gdrive_active_email or gen != self._gdrive_list_gen:
            return
        lbl = self._gdrive_folder_meta_labels.get(fid)
        if lbl is not None and lbl.winfo_exists():
            lbl.configure(text=self._gdrive_format_folder_meta(stats))
        self._gdrive_update_selection_summary()

    def _gdrive_on_folder_size_error(self, email: str, gen: int, fid: str) -> None:
        if email != self._gdrive_active_email or gen != self._gdrive_list_gen:
            return
        lbl = self._gdrive_folder_meta_labels.get(fid)
        if lbl is not None and lbl.winfo_exists():
            lbl.configure(text="Папка")

    def _gdrive_update_selection_summary(self) -> None:
        if not hasattr(self, "gdrive_selected_summary_var"):
            return
        email = self._gdrive_active_email
        count = 0
        total_bytes = 0
        pending_folders = False
        for item in self._gdrive_items:
            fid = str(item.get("id") or "")
            var = self._gdrive_selected_vars.get(fid)
            if var is None or not var.get():
                continue
            count += 1
            if is_drive_folder(item):
                eff_id = effective_drive_id(item)
                cached = self._gdrive_folder_size_cache.get((email, eff_id))
                if cached is not None:
                    total_bytes += int(cached.get("total_bytes") or 0)
                else:
                    pending_folders = True
            else:
                size_val = item.get("size")
                if str(size_val or "").isdigit():
                    total_bytes += int(size_val)

        if count == 0:
            self.gdrive_selected_summary_var.set("")
            return
        suffix = " (подсчёт папок...)" if pending_folders else ""
        self.gdrive_selected_summary_var.set(f"Выбрано: {count} · {format_bytes(total_bytes)}{suffix}")

    def _gdrive_on_list_err(self, err: str) -> None:
        self.btn_gdrive_refresh.configure(state="normal" if self._gdrive_active_email else "disabled")
        self.gdrive_auth_status_var.set(f"Ошибка: {err}")
        messagebox.showerror("Google Drive", err)

    def _gdrive_render_drive_items(self) -> None:
        for child in self.gdrive_list_frame.winfo_children():
            child.destroy()
        self._gdrive_folder_meta_labels = {}

        if not self._gdrive_active_email:
            ctk.CTkLabel(
                self.gdrive_list_frame,
                text="Нажмите «+ Акк.» выше или «Настроить OAuth» и выберите нужный Google Диск.",
                text_color="#9ca3af",
                wraplength=420,
                justify="left",
            ).grid(row=0, column=0, columnspan=3, padx=10, pady=16, sticky="w")
            self.btn_gdrive_import_selected.configure(state="disabled")
            if hasattr(self, "btn_gdrive_d2d_transfer"):
                self.btn_gdrive_d2d_transfer.configure(state="disabled")
            self._gdrive_update_selection_summary()
            return

        if not self._gdrive_items:
            ctk.CTkLabel(
                self.gdrive_list_frame,
                text="В этой папке нет файлов (или нажмите «Обновить»).",
                text_color="#9ca3af",
            ).grid(row=0, column=0, columnspan=3, padx=10, pady=16, sticky="w")
            self.btn_gdrive_import_selected.configure(state="disabled")
            if hasattr(self, "btn_gdrive_d2d_transfer"):
                self.btn_gdrive_d2d_transfer.configure(state="disabled")
            self._gdrive_update_selection_summary()
            return

        has_selectable = False
        for idx, item in enumerate(self._gdrive_items):
            fid = str(item.get("id") or "")
            eff_id = effective_drive_id(item)
            name = str(item.get("name") or fid)
            is_dir = is_drive_folder(item)
            is_shortcut = is_drive_shortcut(item)
            size_val = item.get("size")
            if is_dir:
                cached = self._gdrive_folder_size_cache.get((self._gdrive_active_email, eff_id))
                meta_txt = self._gdrive_format_folder_meta(cached) if cached is not None else "Папка (считаю...)"
            else:
                meta_txt = (
                    format_bytes(int(size_val))
                    if str(size_val or "").isdigit()
                    else ("Ярлык" if is_shortcut else "Google Doc")
                )

            has_selectable = True
            var = tk.BooleanVar(value=False)
            self._gdrive_selected_vars[fid] = var

            left_box = ctk.CTkFrame(self.gdrive_list_frame, fg_color="transparent")
            left_box.grid(row=idx, column=0, padx=(6, 4), pady=2, sticky="w")
            ctk.CTkCheckBox(
                left_box,
                text="",
                width=24,
                variable=var,
                command=self._gdrive_update_selection_summary,
            ).pack(side="left", padx=(4, 2))
            if is_dir:
                ctk.CTkButton(
                    left_box,
                    text="Открыть",
                    width=64,
                    height=22,
                    fg_color="#334155",
                    hover_color="#475569",
                    command=lambda i=eff_id, n=name: self._gdrive_open_folder(i, n),
                ).pack(side="left", padx=(2, 0))

            prefix = "[Папка ↗] " if (is_dir and is_shortcut) else ("[Папка] " if is_dir else "")
            ctk.CTkLabel(
                self.gdrive_list_frame,
                text=f"{prefix}{name}",
                anchor="w",
            ).grid(row=idx, column=1, padx=4, pady=2, sticky="ew")

            meta_lbl = ctk.CTkLabel(
                self.gdrive_list_frame,
                text=meta_txt,
                text_color="#9ca3af",
            )
            meta_lbl.grid(row=idx, column=2, padx=(6, 10), pady=2, sticky="e")
            if is_dir:
                self._gdrive_folder_meta_labels[fid] = meta_lbl

        self.btn_gdrive_import_selected.configure(state="normal" if has_selectable else "disabled")
        if hasattr(self, "btn_gdrive_d2d_transfer"):
            self.btn_gdrive_d2d_transfer.configure(state="normal" if has_selectable else "disabled")
        self._gdrive_update_selection_summary()

    def _gdrive_import_selected_clicked(self) -> None:
        email = self._gdrive_active_email
        if not email:
            messagebox.showwarning("Google Drive", "Сначала выберите или добавьте аккаунт Google.")
            return
        selected = [
            item
            for item in self._gdrive_items
            if self._gdrive_selected_vars.get(str(item.get("id") or "")) is not None
            and self._gdrive_selected_vars[str(item.get("id") or "")].get()
        ]
        if not selected:
            messagebox.showwarning("Выбор объектов", "Отметьте галочками хотя бы один файл или папку для импорта.")
            return

        pid, url, pw = self._gdrive_get_profile_credentials()
        if not pw:
            messagebox.showwarning("Мастер-пароль", "Введите мастер-пароль на вкладке «Диск и подключение».")
            return
        target_folder = normalize_rel_path(self.gdrive_target_folder_var.get())
        self.btn_gdrive_import_selected.configure(state="disabled", text="Запуск...")

        def work() -> None:
            try:
                token = self._gdrive_ensure_access_token_sync(email, min_ttl=1800.0)
                refresh_creds = self._gdrive_oauth_refresh_credentials(email)
                eff_url, extra_headers, target_tid, target_tsec = self._gdrive_get_compute_target(pid, url)

                def run(client: ModalCloudClient) -> list[str]:
                    ids: list[str] = []
                    for item in selected:
                        eff_id = effective_drive_id(item)
                        is_dir = is_drive_folder(item)
                        expected_total: Optional[int] = None
                        if is_dir:
                            cached = self._gdrive_folder_size_cache.get((email, eff_id))
                            if cached and int(cached.get("total_bytes") or 0) > 0:
                                expected_total = int(cached["total_bytes"])
                        elif str(item.get("size") or "").isdigit():
                            expected_total = int(item["size"])
                        salt = secrets.token_bytes(16)
                        key = derive_encryption_key(pw, salt)
                        res = client.start_gdrive_import(
                            "oauth",
                            base64.b64encode(key).decode("ascii"),
                            base64.b64encode(salt).decode("ascii"),
                            file_id=eff_id,
                            access_token=token,
                            refresh_token=refresh_creds["refresh_token"],
                            client_id=refresh_creds["client_id"],
                            client_secret=refresh_creds["client_secret"],
                            target_folder=target_folder,
                            custom_name=str(item.get("name") or "") or None,
                            expected_total_bytes=expected_total,
                            target_modal_token_id=target_tid,
                            target_modal_token_secret=target_tsec,
                        )
                        ids.append(res["job_id"])
                    return ids

                job_ids = self._with_modal_client(pid, eff_url, pw, run, extra_headers=extra_headers)
                self.after(0, self._gdrive_on_oauth_import_started, job_ids, target_folder)
            except Exception as exc:
                self.after(0, self._gdrive_on_oauth_import_err, self._gdrive_format_api_error(exc))

        threading.Thread(target=work, daemon=True).start()

    def _gdrive_on_oauth_import_started(self, job_ids: list[str], target_folder: str = "") -> None:
        self.btn_gdrive_import_selected.configure(state="normal", text="Импортировать выбранные в Modal ->")
        for var in self._gdrive_selected_vars.values():
            var.set(False)
        if target_folder:
            self._gdrive_remember_target_folder(target_folder)
        self._gdrive_toggle_jobs_panel(force_open=True)
        self._append_log(f"Запущен прямой импорт из Google Drive ({len(job_ids)} файлов).")
        self._gdrive_refresh_jobs_async(quiet=True)

    def _gdrive_on_oauth_import_err(self, err: str) -> None:
        self.btn_gdrive_import_selected.configure(state="normal", text="Импортировать выбранные в Modal ->")
        messagebox.showerror("Импорт из Google Drive", err)

    def _gdrive_d2d_transfer_clicked(self) -> None:
        src_email = (self._gdrive_active_email or "").strip()
        if not src_email:
            messagebox.showwarning("Google Drive", "Сначала выберите или добавьте исходный аккаунт Google.")
            return
        dst_email = (getattr(self, "_gdrive_d2d_email", "") or "").strip()
        if not dst_email:
            messagebox.showwarning("Google Drive", "Выберите или добавьте целевой аккаунт Google (куда переносить).")
            return
        selected = [
            item
            for item in self._gdrive_items
            if self._gdrive_selected_vars.get(str(item.get("id") or "")) is not None
            and self._gdrive_selected_vars[str(item.get("id") or "")].get()
        ]
        if not selected:
            messagebox.showwarning("Выбор объектов", "Отметьте галочками файлы или папки Google Drive для переноса.")
            return

        dst_folder_id: Optional[str] = None
        d2d_crumbs = getattr(self, "_gdrive_d2d_crumbs", None) or []
        if d2d_crumbs:
            cur_id = d2d_crumbs[-1][0]
            if cur_id and cur_id != "root":
                dst_folder_id = cur_id

        if (
            src_email.lower() == dst_email.lower()
            and dst_folder_id
            and any(effective_drive_id(it) == dst_folder_id for it in selected)
        ):
            messagebox.showwarning("Google Drive -> Google Drive", "Нельзя перенести папку внутрь самой себя.")
            return

        pid, url, pw = self._gdrive_get_profile_credentials()
        eng = self.engines.get(pid) if pid else None
        if not pw and not (eng and eng.is_connected):
            messagebox.showwarning(
                "Мастер-пароль",
                "Для запуска фонового переноса через сервер Modal подключите диск или введите мастер-пароль на вкладке «Диск и подключение».",
            )
            return

        transfer_items: list[dict] = []
        for item in selected:
            eff_id = effective_drive_id(item)
            if not eff_id:
                continue
            is_dir = is_drive_folder(item)
            size_val: Optional[int] = None
            if is_dir:
                cached = self._gdrive_folder_size_cache.get((src_email, eff_id))
                if cached and int(cached.get("total_bytes") or 0) > 0:
                    size_val = int(cached["total_bytes"])
            elif str(item.get("size") or "").isdigit():
                size_val = int(item["size"])
            transfer_items.append(
                {
                    "file_id": eff_id,
                    "name": str(item.get("name") or eff_id),
                    "is_folder": is_dir,
                    "mime_type": str(item.get("mimeType") or "") or None,
                    "size": size_val,
                }
            )
        if not transfer_items:
            messagebox.showwarning("Выбор объектов", "Не удалось определить идентификаторы выбранных объектов.")
            return

        self.btn_gdrive_d2d_transfer.configure(state="disabled", text="Запуск...")

        def work() -> None:
            try:
                src_token = self._gdrive_ensure_access_token_sync(src_email, min_ttl=1800.0)
                src_refresh = self._gdrive_oauth_refresh_credentials(src_email)
                if src_email.lower() == dst_email.lower():
                    dst_token = src_token
                    dst_refresh = src_refresh
                else:
                    dst_token = self._gdrive_ensure_access_token_sync(dst_email, min_ttl=1800.0)
                    dst_refresh = self._gdrive_oauth_refresh_credentials(dst_email)

                eff_url, extra_headers, _, _ = self._gdrive_get_compute_target(pid, url)

                def run(client: ModalCloudClient) -> dict:
                    return client.start_gdrive_transfer(
                        items=transfer_items,
                        src_access_token=src_token,
                        dst_access_token=dst_token,
                        src_refresh_token=src_refresh["refresh_token"],
                        src_client_id=src_refresh["client_id"],
                        src_client_secret=src_refresh["client_secret"],
                        src_email=src_email,
                        dst_refresh_token=dst_refresh["refresh_token"],
                        dst_client_id=dst_refresh["client_id"],
                        dst_client_secret=dst_refresh["client_secret"],
                        dst_email=dst_email,
                        dst_folder_id=dst_folder_id,
                    )

                res = self._with_modal_client(pid, eff_url, pw, run, extra_headers=extra_headers)
                self.after(0, self._gdrive_on_d2d_transfer_ok, str(res.get("job_id") or ""), src_email, dst_email)
            except Exception as exc:
                self.after(0, self._gdrive_on_d2d_transfer_err, self._gdrive_format_api_error(exc))

        threading.Thread(target=work, daemon=True).start()

    def _gdrive_on_d2d_transfer_ok(self, job_id: str, src_email: str, dst_email: str) -> None:
        self.btn_gdrive_d2d_transfer.configure(state="normal", text="Перенести в Google Drive ->")
        for var in self._gdrive_selected_vars.values():
            var.set(False)
        self._gdrive_update_selection_summary()
        self._gdrive_toggle_jobs_panel(force_open=True)
        self._append_log(f"Запущен гибридный перенос Google Drive ({src_email} -> {dst_email}, задача {job_id}).")
        self._gdrive_refresh_jobs_async(quiet=True)

    def _gdrive_on_d2d_transfer_err(self, err: str) -> None:
        self.btn_gdrive_d2d_transfer.configure(state="normal", text="Перенести в Google Drive ->")
        messagebox.showerror("Перенос Google Drive -> Google Drive", err)

    def _gdrive_export_clicked(self) -> None:
        sel_folders, sel_files = self.gdrive_export_browser.get_selected()
        if not sel_folders and not sel_files:
            messagebox.showwarning("Экспорт", "Отметьте галочками файлы или папки Modal для отправки в Google Drive.")
            return
        email = (getattr(self, "_gdrive_export_email", "") or self._gdrive_active_email or "").strip()
        if not email:
            messagebox.showwarning("Google Drive", "Для экспорта сначала выберите или добавьте аккаунт Google.")
            return

        pid, url, master_pw = self._gdrive_get_profile_credentials()
        file_pw = self.gdrive_export_pw_var.get()
        if not master_pw and not file_pw:
            messagebox.showwarning("Пароль", "Введите мастер-пароль профиля (или пароль файла).")
            return

        drive_folder_id: Optional[str] = None
        export_crumbs = getattr(self, "_gdrive_export_crumbs", None) or []
        if export_crumbs:
            cur_id = export_crumbs[-1][0]
            if cur_id and cur_id != "root":
                drive_folder_id = cur_id

        direct_paths = [str(f.get("path") or "").strip("/") for f in sel_files if str(f.get("path") or "").strip("/")]
        folder_paths = [str(f or "").strip("/") for f in sel_folders if str(f or "").strip("/")]
        if not direct_paths and not folder_paths:
            messagebox.showwarning("Экспорт", "Отметьте галочками файлы или папки Modal для отправки в Google Drive.")
            return
        self.btn_gdrive_export.configure(state="disabled", text="Запуск...")

        def work() -> None:
            try:
                token = self._gdrive_ensure_access_token_sync(email, min_ttl=1800.0)
                refresh_creds = self._gdrive_oauth_refresh_credentials(email)

                def run(client: ModalCloudClient) -> list[str]:
                    if folder_paths or len(direct_paths) > 1:
                        res = client.start_gdrive_export_batch(
                            folders=folder_paths,
                            files=direct_paths,
                            password=master_pw,
                            file_password=file_pw,
                            access_token=token,
                            refresh_token=refresh_creds["refresh_token"],
                            client_id=refresh_creds["client_id"],
                            client_secret=refresh_creds["client_secret"],
                            drive_folder_id=drive_folder_id,
                        )
                        return [res["job_id"]]

                    cloud_path = direct_paths[0]
                    header = client.get_gdrive_container_header(cloud_path)
                    scope = header.get("scope") or "master"
                    effective_pw = file_pw if (scope == "file" or file_pw) else master_pw
                    if not effective_pw:
                        raise ValueError(
                            f"Контейнер «{cloud_path}» защищён отдельным паролем — введите его в поле «Пароль файла»."
                        )
                    salt = base64.b64decode(header["salt"])
                    iterations = int(header.get("iterations") or 600_000)
                    key = derive_encryption_key(effective_pw, salt, iterations)
                    res = client.start_gdrive_export(
                        cloud_path,
                        base64.b64encode(key).decode("ascii"),
                        token,
                        refresh_token=refresh_creds["refresh_token"],
                        client_id=refresh_creds["client_id"],
                        client_secret=refresh_creds["client_secret"],
                        drive_folder_id=drive_folder_id,
                    )
                    return [res["job_id"]]

                eff_url, extra_headers, _, _ = self._gdrive_get_compute_target(pid, url)
                job_ids = self._with_modal_client(
                    pid, eff_url, master_pw or file_pw, run, extra_headers=extra_headers
                )
                self.after(0, self._gdrive_on_export_started, job_ids)
            except Exception as exc:
                self.after(0, self._gdrive_on_export_err, self._gdrive_format_api_error(exc))

        threading.Thread(target=work, daemon=True).start()

    def _gdrive_on_export_started(self, job_ids: list[str]) -> None:
        self.btn_gdrive_export.configure(state="normal", text="Отправить в Google Drive ->")
        self._gdrive_toggle_jobs_panel(force_open=True)
        self._append_log(f"Запущен прямой экспорт в Google Drive (задач: {len(job_ids)}).")
        self._gdrive_refresh_jobs_async(quiet=True)

    def _gdrive_on_export_err(self, err: str) -> None:
        self.btn_gdrive_export.configure(state="normal", text="Отправить в Google Drive ->")
        messagebox.showerror("Экспорт в Google Drive", err)

    def _gdrive_refresh_jobs_async(self, *, quiet: bool = True) -> None:
        pid, url, pw = self._gdrive_get_profile_credentials()
        if not url or not pw:
            eng = self.engines.get(pid) if pid else None
            if not (eng and eng.is_connected):
                return

        def work() -> None:
            try:
                eff_url, extra_headers, _, _ = self._gdrive_get_compute_target(pid, url)
                jobs = self._with_modal_client(
                    pid, eff_url, pw, lambda c: c.list_gdrive_jobs(), extra_headers=extra_headers
                )
                self.after(0, self._gdrive_on_jobs_loaded, pid, jobs)
            except Exception as exc:
                if not quiet:
                    self.after(0, messagebox.showerror, "Задачи Google Drive", self._gdrive_format_api_error(exc))
                else:
                    self.after(0, self._gdrive_on_jobs_poll_error, exc)

        threading.Thread(target=work, daemon=True).start()

    def _gdrive_on_jobs_loaded(self, pid: Optional[str], jobs: list[dict]) -> None:
        self._gdrive_poll_errors = 0
        now_mono = time.monotonic()
        active_ids: set[str] = set()
        for job in jobs:
            jid = str(job.get("id") or "")
            if not jid or job.get("status") != "running":
                continue
            active_ids.add(jid)
            transferred = int(
                job.get("downloaded_bytes")
                if job.get("downloaded_bytes") is not None
                else (job.get("transferred_bytes") or 0)
            )
            server_bps = float(job.get("speed_bps") or 0)
            prev = self._gdrive_job_speed_cache.get(jid)
            if server_bps > 0:
                self._gdrive_job_speed_cache[jid] = {
                    "bytes": float(transferred),
                    "ts": now_mono,
                    "bps": server_bps,
                }
            elif prev is None:
                self._gdrive_job_speed_cache[jid] = {
                    "bytes": float(transferred),
                    "ts": now_mono,
                    "bps": 0.0,
                }
            else:
                dt = now_mono - prev["ts"]
                delta = transferred - int(prev["bytes"])
                if dt >= 0.4 and delta >= 0:
                    inst_bps = delta / dt
                    prev_bps = prev["bps"]
                    smooth_bps = inst_bps if prev_bps <= 0 else (0.45 * inst_bps + 0.55 * prev_bps)
                    self._gdrive_job_speed_cache[jid] = {
                        "bytes": float(transferred),
                        "ts": now_mono,
                        "bps": smooth_bps,
                    }
        for old_id in list(self._gdrive_job_speed_cache.keys()):
            if old_id not in active_ids:
                self._gdrive_job_speed_cache.pop(old_id, None)

        self._gdrive_jobs = jobs
        try:
            self._gdrive_render_jobs()

            new_import_done = False
            new_d2d_done = False
            completed_d2d = self.__dict__.get("_gdrive_completed_d2d")
            if completed_d2d is None:
                completed_d2d = set()
                self._gdrive_completed_d2d = completed_d2d
            for job in jobs:
                jid = str(job.get("id") or "")
                if job.get("direction") == "import" and job.get("status") == "done" and jid not in self._gdrive_completed_imports:
                    self._gdrive_completed_imports.add(jid)
                    new_import_done = True
                elif job.get("direction") == "drive_to_drive" and job.get("status") == "done" and jid not in completed_d2d:
                    completed_d2d.add(jid)
                    new_d2d_done = True

            if new_import_done and pid and pid == self.selected_profile_id:
                eng = self.engines.get(pid)
                if eng and eng.is_connected:
                    eng.trigger_sync()
                else:
                    self._refresh_tree_async(force=True)
                self._gdrive_fetch_remote_folders_async(quiet=True)
            if new_d2d_done and self.__dict__.get("_gdrive_d2d_email"):
                d2d_email = str(self.__dict__.get("_gdrive_d2d_email") or "").strip()
                self._gdrive_refresh_d2d_drive_folders(quiet=True, refresh_sizes=True)
                active_email = str(self.__dict__.get("_gdrive_active_email") or "").strip()
                if active_email and active_email.lower() == d2d_email.lower():
                    self._gdrive_clear_folder_size_cache(active_email)
                    self._gdrive_refresh_drive_list()
        finally:
            has_active = any(j.get("status") in ("queued", "running") for j in jobs)
            if has_active and not self._gdrive_poll_scheduled and not self._is_quitting:
                self._gdrive_poll_scheduled = True
                self.after(1500, self._gdrive_poll_jobs)

    def _gdrive_poll_jobs(self) -> None:
        self._gdrive_poll_scheduled = False
        if self._is_quitting:
            return
        self._gdrive_refresh_jobs_async(quiet=True)

    def _gdrive_on_jobs_poll_error(self, exc: Exception) -> None:
        if self._is_quitting:
            return
        self._gdrive_poll_errors += 1
        if self._gdrive_poll_errors == 3:
            self._append_log(
                f"[Google Drive] Временная потеря связи при опросе задач: {self._gdrive_format_api_error(exc)}"
            )
        has_active = any(j.get("status") in ("queued", "running") for j in self._gdrive_jobs)
        if has_active and not self._gdrive_poll_scheduled:
            self._gdrive_poll_scheduled = True
            self.after(3000, self._gdrive_poll_jobs)

    def _log_job_failed_files_once(self, job: dict, title_text: str, failed_files: list[str]) -> None:
        if not failed_files:
            return
        jid = str(job.get("id") or "") or f"{title_text}:{len(failed_files)}"
        logged = self.__dict__.setdefault("_logged_failed_job_ids", set())
        if jid in logged:
            return
        logged.add(jid)
        if not hasattr(self, "_append_log"):
            return
        self._append_log(f"[Ошибки передачи] {title_text} (не удалось: {len(failed_files)}):")
        for item in failed_files[:20]:
            self._append_log(f"  - {item}")
        if len(failed_files) > 20:
            self._append_log(
                f"  ... и ещё {len(failed_files) - 20} (нажмите «Ошибки ({len(failed_files)})» на карточке задачи)."
            )

    def _show_job_failed_files_dialog(self, title_text: str, warning_text: str, failed_files: list[str]) -> None:
        win = ctk.CTkToplevel(self)
        win.title(f"Ошибки передачи — {title_text}")
        win.geometry("760x460")
        win.minsize(560, 320)
        win.transient(self)
        win.lift()
        win.focus_force()
        win.grid_columnconfigure(0, weight=1)
        win.grid_rowconfigure(2, weight=1)

        head_lbl = ctk.CTkLabel(
            win,
            text=title_text,
            font=ctk.CTkFont(weight="bold"),
            anchor="w",
        )
        head_lbl.grid(row=0, column=0, padx=14, pady=(12, 2), sticky="ew")

        warn_lbl = ctk.CTkLabel(
            win,
            text=warning_text or f"Не удалось передать файлов: {len(failed_files)}",
            text_color="#fbbf24",
            anchor="w",
            wraplength=720,
            justify="left",
        )
        warn_lbl.grid(row=1, column=0, padx=14, pady=(0, 8), sticky="ew")

        full_text = "\n".join(f"{i}. {item}" for i, item in enumerate(failed_files, 1))
        textbox = ctk.CTkTextbox(win, wrap="word")
        textbox.grid(row=2, column=0, padx=14, pady=(0, 10), sticky="nsew")
        textbox.insert("1.0", full_text)
        textbox.configure(state="disabled")

        btn_row = ctk.CTkFrame(win, fg_color="transparent")
        btn_row.grid(row=3, column=0, padx=14, pady=(0, 12), sticky="e")

        def _copy_list() -> None:
            try:
                self.clipboard_clear()
                self.clipboard_append(full_text)
                copy_btn.configure(text="Скопировано")
                win.after(1500, lambda: copy_btn.winfo_exists() and copy_btn.configure(text="Копировать список"))
            except Exception:
                pass

        copy_btn = ctk.CTkButton(
            btn_row,
            text="Копировать список",
            width=150,
            fg_color="#334155",
            hover_color="#475569",
            command=_copy_list,
        )
        copy_btn.pack(side="left", padx=(0, 8))

        close_btn = ctk.CTkButton(
            btn_row,
            text="Закрыть",
            width=100,
            command=win.destroy,
        )
        close_btn.pack(side="left")

    def _gdrive_render_jobs(self) -> None:
        visible_jobs = self._gdrive_jobs[:12]
        if not visible_jobs:
            for entry in self._gdrive_job_widgets.values():
                try:
                    if entry["frame"].winfo_exists():
                        entry["frame"].destroy()
                except Exception:
                    pass
            self._gdrive_job_widgets.clear()
            if self._gdrive_jobs_empty_lbl is None or not self._gdrive_jobs_empty_lbl.winfo_exists():
                self._gdrive_jobs_empty_lbl = ctk.CTkLabel(
                    self.gdrive_jobs_frame,
                    text="Задач переноса пока нет.",
                    text_color="#9ca3af",
                )
                self._gdrive_jobs_empty_lbl.grid(row=0, column=0, padx=4, pady=6, sticky="w")
            self._gdrive_update_jobs_header()
            return

        if self._gdrive_jobs_empty_lbl is not None:
            try:
                if self._gdrive_jobs_empty_lbl.winfo_exists():
                    self._gdrive_jobs_empty_lbl.destroy()
            except Exception:
                pass
            self._gdrive_jobs_empty_lbl = None

        status_labels = {
            "queued": ("В очереди", "#9ca3af"),
            "running": ("Передача...", "#60a5fa"),
            "done": ("Готово", "#34d399"),
            "error": ("Ошибка", "#f87171"),
            "cancelled": ("Остановлено", "#f59e0b"),
        }
        active_keys = [str(j.get("id") or f"idx:{idx}") for idx, j in enumerate(visible_jobs)]
        active_set = set(active_keys)
        for stale_key in [k for k in self._gdrive_job_widgets if k not in active_set]:
            entry = self._gdrive_job_widgets.pop(stale_key)
            try:
                if entry["frame"].winfo_exists():
                    entry["frame"].destroy()
            except Exception:
                pass

        foot_font_normal = self.__dict__.get("_gdrive_font_normal")
        if foot_font_normal is None:
            foot_font_normal = ctk.CTkFont()
            self._gdrive_font_normal = foot_font_normal

        for idx, (key, job) in enumerate(zip(active_keys, visible_jobs)):
            if job.get("mode") == "modal":
                direction = "Modal -> Modal"
            elif job.get("direction") == "drive_to_drive":
                direction = "Drive -> Drive"
            else:
                direction = "Экспорт -> Drive" if job.get("direction") == "export" else "Импорт -> Modal"
            name = str(job.get("name") or job.get("id") or "")
            title_text = f"[{direction}] {name}"
            status = str(job.get("status") or "")
            st_text, st_color = status_labels.get(status, (status, "#d1d5db"))

            transferred = int(job.get("transferred_bytes") or 0)
            skipped = int(job.get("skipped_bytes") or 0)
            total = job.get("total_bytes")
            total_int = int(total) if total and int(total) > 0 else 0
            remaining = (
                int(job["remaining_bytes"])
                if job.get("remaining_bytes") is not None
                else (max(0, total_int - transferred) if total_int > 0 else 0)
            )
            verb = "Передано" if job.get("direction") in ("export", "drive_to_drive") else "Скачано"
            downloaded_part = f"{verb}: {format_bytes(transferred)}"
            if skipped > 0:
                downloaded_part += f" (ранее: {format_bytes(skipped)})"
            files_total = job.get("files_total")
            files_done = job.get("files_done")
            if files_total is not None and int(files_total) > 0:
                downloaded_part += f" · Файлов: {int(files_done or 0)}/{int(files_total)}"
            if total_int > 0:
                size_txt = (
                    f"{downloaded_part} · Осталось: {format_bytes(remaining)} · Всего: {format_bytes(total_int)}"
                )
            else:
                size_txt = downloaded_part

            speed_txt = ""
            jid = str(job.get("id") or "")
            if status == "running":
                speed_bps = float(job.get("speed_bps") or 0)
                if speed_bps <= 0:
                    speed_bps = float((self._gdrive_job_speed_cache.get(jid) or {}).get("bps") or 0)
                if speed_bps > 0:
                    speed_txt = f" · {format_bytes(int(speed_bps))}/с"

            pct_txt = ""
            if total_int > 0:
                ratio = min(1.0, max(0.0, transferred / total_int))
                pct_txt = f" {int(round(ratio * 100))}%"
            elif status == "done":
                ratio = 1.0
            else:
                ratio = 0.0

            status_full = f"{st_text}{pct_txt} · {size_txt}{speed_txt}"
            time_text = format_job_timestamps(job)
            show_stop = bool(status in ("queued", "running") and jid)
            show_remove = bool(status in ("done", "error", "cancelled") and jid)
            bar_color = {
                "done": "#10b981",
                "error": "#ef4444",
                "cancelled": "#f59e0b",
                "queued": "#6b7280",
            }.get(status, "#3b82f6")
            bar_mode = "indeterminate" if (status == "running" and total_int <= 0) else "determinate"
            bar_val = 1.0 if status == "done" else ratio

            failed_files = extract_job_failed_files(job)
            failed_files_key = tuple(failed_files)
            if failed_files:
                self._log_job_failed_files_once(job, title_text, failed_files)

            if job.get("error"):
                foot_kind = "error"
                foot_text = str(job["error"])
                foot_color = "#fca5a5"
            elif job.get("warning") or failed_files:
                foot_kind = "warning"
                foot_text = format_job_warning_text(str(job.get("warning") or ""), failed_files)
                foot_color = "#fbbf24"
            elif job.get("web_view_link"):
                foot_kind = "link"
                foot_text = str(job["web_view_link"])
                foot_color = ""
            elif job.get("vault_path"):
                foot_kind = "vault"
                if job.get("direction") == "drive_to_drive":
                    foot_text = f"Маршрут: {job['vault_path']}"
                else:
                    foot_text = f"Сохранено в Modal: {job['vault_path']}"
                foot_color = "#9ca3af"
            else:
                foot_kind = "empty"
                foot_text = ""
                foot_color = ""

            entry = self._gdrive_job_widgets.get(key)
            if entry is None or not entry["frame"].winfo_exists():
                row_frame = ctk.CTkFrame(self.gdrive_jobs_frame, corner_radius=8)
                row_frame.grid_columnconfigure(0, weight=1)

                title_lbl = ctk.CTkLabel(
                    row_frame,
                    text=title_text,
                    anchor="w",
                    font=self._gdrive_font_bold,
                )
                title_lbl.grid(row=0, column=0, padx=10, pady=(6, 1), sticky="ew")

                status_lbl = ctk.CTkLabel(
                    row_frame,
                    text=status_full,
                    text_color=st_color,
                    anchor="e",
                )
                status_lbl.grid(row=0, column=1, padx=(6, 10), pady=(6, 1), sticky="e")

                stop_btn = ctk.CTkButton(
                    row_frame,
                    text="Остановить",
                    width=105,
                    height=24,
                    fg_color="#dc2626",
                    hover_color="#b91c1c",
                    command=lambda target_id=jid: self._gdrive_cancel_job_async(target_id),
                )
                if show_stop:
                    stop_btn.grid(row=0, column=2, padx=(0, 10), pady=(6, 1), sticky="e")

                remove_btn = ctk.CTkButton(
                    row_frame,
                    text="Убрать",
                    width=76,
                    height=24,
                    fg_color="#475569",
                    hover_color="#64748b",
                    command=lambda target_id=jid: self._gdrive_delete_job_async(target_id),
                )
                if show_remove:
                    remove_btn.grid(row=0, column=2, padx=(0, 10), pady=(6, 1), sticky="e")

                time_lbl = ctk.CTkLabel(
                    row_frame,
                    text=time_text,
                    text_color="#9ca3af",
                    font=self._gdrive_font_small,
                    anchor="w",
                )
                if time_text:
                    time_lbl.grid(row=1, column=0, columnspan=3, padx=10, pady=(0, 2), sticky="w")

                pbar = ctk.CTkProgressBar(row_frame, height=8, mode=bar_mode, progress_color=bar_color)
                pbar.grid(row=2, column=0, columnspan=3, padx=10, pady=(2, 4), sticky="ew")
                if bar_mode == "indeterminate":
                    pbar.start()
                else:
                    pbar.set(bar_val)

                foot_lbl = ctk.CTkLabel(
                    row_frame,
                    text=foot_text if foot_kind in ("error", "warning", "vault") else "",
                    text_color=foot_color or "#9ca3af",
                    font=self._gdrive_font_small if foot_kind == "vault" else foot_font_normal,
                    wraplength=680,
                    justify="left",
                )
                link_btn = ctk.CTkButton(
                    row_frame,
                    text="Открыть в Google Drive",
                    width=165,
                    height=24,
                    fg_color="#334155",
                    hover_color="#475569",
                    command=lambda u=foot_text: webbrowser.open(u),
                )
                errors_btn = ctk.CTkButton(
                    row_frame,
                    text=f"Ошибки ({len(failed_files)})" if failed_files else "Ошибки",
                    width=110,
                    height=24,
                    fg_color="#92400e",
                    hover_color="#b45309",
                    command=lambda t=title_text, w=str(job.get("warning") or ""), ff=list(failed_files): (
                        self._show_job_failed_files_dialog(t, w, ff)
                    ),
                )
                spacer_lbl = ctk.CTkLabel(row_frame, text="", height=2)

                if foot_kind in ("error", "warning", "vault"):
                    if failed_files:
                        foot_lbl.grid(row=3, column=0, columnspan=1, padx=(10, 6), pady=(0, 6), sticky="w")
                        errors_btn.grid(row=3, column=1, columnspan=2, padx=(6, 10), pady=(0, 6), sticky="e")
                    else:
                        foot_lbl.grid(row=3, column=0, columnspan=3, padx=10, pady=(0, 6), sticky="w")
                elif foot_kind == "link":
                    link_btn.grid(row=3, column=1, columnspan=2, padx=(6, 10), pady=(0, 6), sticky="e")
                else:
                    spacer_lbl.grid(row=3, column=0, pady=(0, 2))

                row_frame.grid(row=idx, column=0, padx=2, pady=3, sticky="ew")
                self._gdrive_job_widgets[key] = {
                    "frame": row_frame,
                    "title_lbl": title_lbl,
                    "status_lbl": status_lbl,
                    "time_lbl": time_lbl,
                    "stop_btn": stop_btn,
                    "remove_btn": remove_btn,
                    "pbar": pbar,
                    "foot_lbl": foot_lbl,
                    "link_btn": link_btn,
                    "errors_btn": errors_btn,
                    "spacer_lbl": spacer_lbl,
                    "row": idx,
                    "title": title_text,
                    "status_full": status_full,
                    "st_color": st_color,
                    "time_text": time_text,
                    "show_stop": show_stop,
                    "show_remove": show_remove,
                    "bar_mode": bar_mode,
                    "bar_color": bar_color,
                    "bar_val": bar_val,
                    "foot_kind": foot_kind,
                    "foot_text": foot_text,
                    "failed_files_key": failed_files_key,
                }
                continue

            if entry["row"] != idx:
                entry["frame"].grid(row=idx, column=0, padx=2, pady=3, sticky="ew")
                entry["row"] = idx
            if entry["title"] != title_text:
                entry["title_lbl"].configure(text=title_text)
                entry["title"] = title_text
            if entry["status_full"] != status_full or entry["st_color"] != st_color:
                entry["status_lbl"].configure(text=status_full, text_color=st_color)
                entry["status_full"] = status_full
                entry["st_color"] = st_color
            if entry["time_text"] != time_text:
                entry["time_lbl"].configure(text=time_text)
                if time_text and not entry["time_text"]:
                    entry["time_lbl"].grid(row=1, column=0, columnspan=3, padx=10, pady=(0, 2), sticky="w")
                elif not time_text and entry["time_text"]:
                    entry["time_lbl"].grid_forget()
                entry["time_text"] = time_text
            if entry["show_stop"] != show_stop:
                if show_stop:
                    entry["stop_btn"].grid(row=0, column=2, padx=(0, 10), pady=(6, 1), sticky="e")
                else:
                    entry["stop_btn"].grid_forget()
                entry["show_stop"] = show_stop
            if entry["show_remove"] != show_remove:
                if show_remove:
                    entry["remove_btn"].grid(row=0, column=2, padx=(0, 10), pady=(6, 1), sticky="e")
                else:
                    entry["remove_btn"].grid_forget()
                entry["show_remove"] = show_remove

            if entry["bar_mode"] != bar_mode or entry["bar_color"] != bar_color:
                if entry["bar_mode"] == "indeterminate":
                    try:
                        entry["pbar"].stop()
                    except Exception:
                        pass
                entry["pbar"].configure(mode=bar_mode, progress_color=bar_color)
                entry["bar_mode"] = bar_mode
                entry["bar_color"] = bar_color
                if bar_mode == "indeterminate":
                    entry["pbar"].start()
                else:
                    entry["pbar"].set(bar_val)
                entry["bar_val"] = bar_val
            elif bar_mode == "determinate" and abs(entry["bar_val"] - bar_val) > 1e-4:
                entry["pbar"].set(bar_val)
                entry["bar_val"] = bar_val

            if (
                entry["foot_kind"] != foot_kind
                or entry["foot_text"] != foot_text
                or entry.get("failed_files_key") != failed_files_key
            ):
                entry["foot_lbl"].grid_forget()
                entry["link_btn"].grid_forget()
                if "errors_btn" in entry:
                    entry["errors_btn"].grid_forget()
                entry["spacer_lbl"].grid_forget()
                if foot_kind in ("error", "warning", "vault"):
                    entry["foot_lbl"].configure(
                        text=foot_text,
                        text_color=foot_color or "#9ca3af",
                        font=self._gdrive_font_small if foot_kind == "vault" else foot_font_normal,
                    )
                    if failed_files and "errors_btn" in entry:
                        entry["errors_btn"].configure(
                            text=f"Ошибки ({len(failed_files)})",
                            command=lambda t=title_text, w=str(job.get("warning") or ""), ff=list(failed_files): (
                                self._show_job_failed_files_dialog(t, w, ff)
                            ),
                        )
                        entry["foot_lbl"].grid(row=3, column=0, columnspan=1, padx=(10, 6), pady=(0, 6), sticky="w")
                        entry["errors_btn"].grid(row=3, column=1, columnspan=2, padx=(6, 10), pady=(0, 6), sticky="e")
                    else:
                        entry["foot_lbl"].grid(row=3, column=0, columnspan=3, padx=10, pady=(0, 6), sticky="w")
                elif foot_kind == "link":
                    entry["link_btn"].configure(command=lambda u=foot_text: webbrowser.open(u))
                    entry["link_btn"].grid(row=3, column=1, columnspan=2, padx=(6, 10), pady=(0, 6), sticky="e")
                else:
                    entry["spacer_lbl"].grid(row=3, column=0, pady=(0, 2))
                entry["foot_kind"] = foot_kind
                entry["foot_text"] = foot_text
                entry["failed_files_key"] = failed_files_key
        self._gdrive_update_jobs_header()

    def _gdrive_cancel_job_async(self, job_id: str) -> None:
        if not job_id:
            return
        pid, url, pw = self._gdrive_get_profile_credentials()
        if not url or not pw:
            eng = self.engines.get(pid) if pid else None
            if not (eng and eng.is_connected):
                return

        def work() -> None:
            try:
                eff_url, extra_headers, _, _ = self._gdrive_get_compute_target(pid, url)
                res = self._with_modal_client(
                    pid, eff_url, pw, lambda c: c.cancel_gdrive_job(job_id), extra_headers=extra_headers
                )
                cancelled_job = res.get("job") if isinstance(res, dict) else None
                if isinstance(cancelled_job, dict):
                    def apply_job() -> None:
                        self._gdrive_jobs = [
                            cancelled_job if str(j.get("id") or "") == job_id else j
                            for j in self._gdrive_jobs
                        ]
                        self._gdrive_render_jobs()
                    self.after(0, apply_job)
                self.after(0, self._append_log, f"[Google Drive] Задача {job_id} принудительно остановлена.")
            except Exception as exc:
                self.after(0, self._append_log, f"[Google Drive] Не удалось остановить задачу {job_id}: {exc}")
                self.after(0, lambda: self._gdrive_refresh_jobs_async(quiet=True))

        threading.Thread(target=work, daemon=True).start()

    def _gdrive_delete_job_async(self, job_id: str) -> None:
        if not job_id:
            return
        pid, url, pw = self._gdrive_get_profile_credentials()
        if not url or not pw:
            eng = self.engines.get(pid) if pid else None
            if not (eng and eng.is_connected):
                return

        def work() -> None:
            try:
                eff_url, extra_headers, _, _ = self._gdrive_get_compute_target(pid, url)
                self._with_modal_client(
                    pid, eff_url, pw, lambda c: c.delete_gdrive_job(job_id), extra_headers=extra_headers
                )
                def apply_removed() -> None:
                    self._gdrive_jobs = [j for j in self._gdrive_jobs if str(j.get("id") or "") != job_id]
                    self._gdrive_render_jobs()
                self.after(0, apply_removed)
            except Exception as exc:
                self.after(0, self._append_log, f"[Google Drive] Не удалось убрать задачу {job_id}: {exc}")
                self.after(0, lambda: self._gdrive_refresh_jobs_async(quiet=True))

        threading.Thread(target=work, daemon=True).start()

    def _gdrive_clear_finished_jobs_async(self) -> None:
        pid, url, pw = self._gdrive_get_profile_credentials()
        if not url or not pw:
            eng = self.engines.get(pid) if pid else None
            if not (eng and eng.is_connected):
                return

        def work() -> None:
            try:
                eff_url, extra_headers, _, _ = self._gdrive_get_compute_target(pid, url)
                res = self._with_modal_client(
                    pid,
                    eff_url,
                    pw,
                    lambda c: c.clear_gdrive_jobs(["done", "error", "cancelled"]),
                    extra_headers=extra_headers,
                )
                deleted_count = int(res.get("deleted_count") or 0) if isinstance(res, dict) else 0
                def apply_cleared() -> None:
                    self._gdrive_jobs = [
                        j for j in self._gdrive_jobs if j.get("status") not in ("done", "error", "cancelled")
                    ]
                    self._gdrive_render_jobs()
                self.after(0, apply_cleared)
                self.after(0, self._append_log, f"[Google Drive] История очищена (удалено задач: {deleted_count}).")
            except Exception as exc:
                self.after(0, self._append_log, f"[Google Drive] Не удалось очистить историю задач: {exc}")
                self.after(0, lambda: self._gdrive_refresh_jobs_async(quiet=True))

        threading.Thread(target=work, daemon=True).start()

    # ================= Вкладка Modal <-> Modal (прямой перенос между профилями) =================

    def _build_modal_transfer_tab(self) -> None:
        tab = self.tab_m2m
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(1, weight=1)

        self._m2m_label_to_pid: dict[str, str] = {}
        self._m2m_jobs: list[dict] = []
        self._m2m_jobs_poll_after_id: Optional[str] = None
        self._m2m_jobs_req_seq: int = 0
        self._m2m_job_widgets: dict[str, dict] = {}
        self._m2m_jobs_empty_lbl: Optional[ctk.CTkLabel] = None
        self._m2m_jobs_collapsed: bool = False
        self._m2m_font_title = ctk.CTkFont(size=12, weight="bold")
        self._m2m_font_stats = ctk.CTkFont(size=11)

        # ----- Row 0: Верхний баннер -----
        banner = ctk.CTkFrame(tab, corner_radius=10, fg_color="#1e293b")
        banner.grid(row=0, column=0, padx=6, pady=(6, 6), sticky="ew")
        banner.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(
            banner,
            text="Прямой перенос Modal <-> Modal: файлы передаются напрямую между серверами Modal без скачивания на ваш ПК.",
            wraplength=860,
            justify="left",
            text_color="#dbeafe",
            font=ctk.CTkFont(size=12, weight="bold"),
        ).grid(row=0, column=0, padx=12, pady=9, sticky="w")

        # ----- Row 1: Двухпанельная рабочая область (Откуда | Куда) -----
        workspace = ctk.CTkFrame(tab, fg_color="transparent")
        workspace.grid(row=1, column=0, padx=6, pady=(0, 6), sticky="nsew")
        workspace.grid_columnconfigure(0, weight=1, uniform="m2m_pane")
        workspace.grid_columnconfigure(1, weight=1, uniform="m2m_pane")
        workspace.grid_rowconfigure(0, weight=1)

        # ----- Левая панель: 1. Откуда (профиль-источник) -----
        src_box = ctk.CTkFrame(workspace, corner_radius=10)
        src_box.grid(row=0, column=0, padx=(0, 5), sticky="nsew")
        src_box.grid_columnconfigure(1, weight=1)
        src_box.grid_rowconfigure(3, weight=1)

        ctk.CTkLabel(
            src_box,
            text="1. Откуда — Профиль-источник",
            font=ctk.CTkFont(size=13, weight="bold"),
        ).grid(row=0, column=0, columnspan=2, padx=12, pady=(10, 6), sticky="w")

        ctk.CTkLabel(src_box, text="Профиль:").grid(row=1, column=0, padx=(12, 6), pady=3, sticky="w")
        self.m2m_src_profile_var = tk.StringVar(value="")
        self.m2m_src_combo = ctk.CTkComboBox(
            src_box,
            variable=self.m2m_src_profile_var,
            values=[],
            state="readonly",
            command=lambda _v: self._m2m_on_source_profile_changed(),
        )
        self.m2m_src_combo.grid(row=1, column=1, padx=(0, 12), pady=3, sticky="ew")

        ctk.CTkLabel(src_box, text="Пароль:").grid(row=2, column=0, padx=(12, 6), pady=3, sticky="w")
        self.m2m_src_pw_var = tk.StringVar(value="")
        ctk.CTkEntry(
            src_box,
            textvariable=self.m2m_src_pw_var,
            show="*",
            placeholder_text="если не подключён (из активного / кэша)",
        ).grid(row=2, column=1, padx=(0, 12), pady=3, sticky="ew")

        self.m2m_src_browser = _ModalFileBrowser(
            src_box,
            on_open_folder=self._m2m_open_source_folder,
            on_refresh=self._m2m_fetch_source_folder,
            on_move_folders=self._m2m_move_source_folders_clicked,
            on_delete_folders=self._m2m_delete_source_folders_clicked,
            height=180,
            empty_text="В этой папке нет файлов (или нажмите «Обновить»).",
        )
        self.m2m_src_browser.grid(row=3, column=0, columnspan=2, padx=12, pady=(4, 10), sticky="nsew")

        # ----- Правая панель: 2. Куда (целевой профиль) -----
        dst_box = ctk.CTkFrame(workspace, corner_radius=10)
        dst_box.grid(row=0, column=1, padx=(5, 0), sticky="nsew")
        dst_box.grid_columnconfigure(1, weight=1)
        dst_box.grid_rowconfigure(5, weight=1)

        ctk.CTkLabel(
            dst_box,
            text="2. Куда — Целевой профиль",
            font=ctk.CTkFont(size=13, weight="bold"),
        ).grid(row=0, column=0, columnspan=2, padx=12, pady=(10, 6), sticky="w")

        ctk.CTkLabel(dst_box, text="Профиль:").grid(row=1, column=0, padx=(12, 6), pady=3, sticky="w")
        self.m2m_dst_profile_var = tk.StringVar(value="")
        self.m2m_dst_combo = ctk.CTkComboBox(
            dst_box,
            variable=self.m2m_dst_profile_var,
            values=[],
            state="readonly",
            command=lambda _v: self._m2m_on_target_profile_changed(),
        )
        self.m2m_dst_combo.grid(row=1, column=1, padx=(0, 12), pady=3, sticky="ew")

        ctk.CTkLabel(dst_box, text="Пароль:").grid(row=2, column=0, padx=(12, 6), pady=3, sticky="w")
        self.m2m_dst_pw_var = tk.StringVar(value="")
        ctk.CTkEntry(
            dst_box,
            textvariable=self.m2m_dst_pw_var,
            show="*",
            placeholder_text="если не подключён (из активного / кэша)",
        ).grid(row=2, column=1, padx=(0, 12), pady=3, sticky="ew")

        ctk.CTkLabel(dst_box, text="Папка в Modal:").grid(row=3, column=0, padx=(12, 6), pady=3, sticky="w")
        self.m2m_dst_folder_var = tk.StringVar(value="/")
        self.m2m_dst_folder_combo = ctk.CTkComboBox(
            dst_box,
            variable=self.m2m_dst_folder_var,
            values=["/"],
        )
        self.m2m_dst_folder_combo.grid(row=3, column=1, padx=(0, 12), pady=3, sticky="ew")

        dst_folder_btns = ctk.CTkFrame(dst_box, fg_color="transparent")
        dst_folder_btns.grid(row=4, column=0, columnspan=2, padx=12, pady=(2, 6), sticky="ew")

        ctk.CTkButton(
            dst_folder_btns,
            text="+ Папка",
            width=84,
            height=28,
            fg_color="#334155",
            hover_color="#475569",
            command=self._m2m_create_target_folder,
        ).pack(side="left", padx=(0, 6))

        ctk.CTkButton(
            dst_folder_btns,
            text="Обновить",
            width=88,
            height=28,
            fg_color="#374151",
            hover_color="#4b5563",
            command=lambda: self._m2m_refresh_target_folders(quiet=False),
        ).pack(side="left", padx=(0, 6))

        ctk.CTkButton(
            dst_folder_btns,
            text="Переместить",
            width=100,
            height=28,
            fg_color="#334155",
            hover_color="#475569",
            command=self._m2m_move_target_folder_clicked,
        ).pack(side="left", padx=(0, 6))

        ctk.CTkButton(
            dst_folder_btns,
            text="Удалить",
            width=78,
            height=28,
            fg_color="#7f1d1d",
            hover_color="#991b1b",
            command=self._m2m_delete_target_folder_clicked,
        ).pack(side="left")

        opts_box = ctk.CTkFrame(dst_box, fg_color="transparent")
        opts_box.grid(row=5, column=0, columnspan=2, padx=12, pady=(6, 6), sticky="new")
        opts_box.grid_columnconfigure(0, weight=1)

        self.m2m_mode_var = tk.StringVar(value="copy")
        mode_row = ctk.CTkFrame(opts_box, fg_color="transparent")
        mode_row.grid(row=0, column=0, pady=(0, 6), sticky="ew")
        ctk.CTkRadioButton(
            mode_row, text="Копировать", variable=self.m2m_mode_var, value="copy"
        ).pack(side="left", padx=(0, 14))
        ctk.CTkRadioButton(
            mode_row, text="Переместить (удалить на источнике)", variable=self.m2m_mode_var, value="move"
        ).pack(side="left")

        self.m2m_skip_existing_var = tk.BooleanVar(value=True)
        ctk.CTkCheckBox(
            opts_box, text="Пропускать существующие", variable=self.m2m_skip_existing_var
        ).grid(row=1, column=0, sticky="w")

        dst_footer = ctk.CTkFrame(dst_box, fg_color="transparent")
        dst_footer.grid(row=6, column=0, columnspan=2, padx=12, pady=(6, 12), sticky="ew")
        dst_footer.grid_columnconfigure(0, weight=1)

        self.btn_m2m_start = ctk.CTkButton(
            dst_footer,
            text="Перенести напрямую (сервер -> сервер) ->",
            height=36,
            fg_color="#2563eb",
            hover_color="#1d4ed8",
            command=self._m2m_start_transfer_clicked,
        )
        self.btn_m2m_start.grid(row=0, column=0, sticky="ew")

        # ----- Row 2: Закреплённая сворачиваемая панель «Очередь задач» -----
        jobs_box = ctk.CTkFrame(tab, corner_radius=10)
        jobs_box.grid(row=2, column=0, padx=6, pady=(0, 6), sticky="ew")
        jobs_box.grid_columnconfigure(0, weight=1)

        jobs_head = ctk.CTkFrame(jobs_box, fg_color="transparent")
        jobs_head.grid(row=0, column=0, padx=10, pady=(6, 4), sticky="ew")
        jobs_head.grid_columnconfigure(0, weight=1)

        self.btn_m2m_jobs_toggle = ctk.CTkButton(
            jobs_head,
            text="▾ Очередь задач (целевой сервер)",
            fg_color="transparent",
            hover_color="#334155",
            anchor="w",
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self._m2m_toggle_jobs_panel,
        )
        self.btn_m2m_jobs_toggle.grid(row=0, column=0, sticky="w")

        ctk.CTkButton(
            jobs_head,
            text="Очистить историю",
            width=140,
            height=26,
            fg_color="#475569",
            hover_color="#64748b",
            command=self._m2m_clear_finished_jobs_async,
        ).grid(row=0, column=1, padx=(0, 6), sticky="e")

        ctk.CTkButton(
            jobs_head,
            text="Обновить статус",
            width=130,
            height=26,
            fg_color="#374151",
            hover_color="#4b5563",
            command=lambda: self._m2m_refresh_jobs_async(quiet=False),
        ).grid(row=0, column=2, sticky="e")

        self.m2m_jobs_body = ctk.CTkFrame(jobs_box, fg_color="transparent")
        self.m2m_jobs_body.grid(row=1, column=0, padx=8, pady=(0, 8), sticky="ew")
        self.m2m_jobs_body.grid_columnconfigure(0, weight=1)

        self.m2m_jobs_scroll = ctk.CTkScrollableFrame(self.m2m_jobs_body, height=145, corner_radius=6)
        self.m2m_jobs_scroll.grid(row=0, column=0, sticky="ew")
        self.m2m_jobs_scroll.grid_columnconfigure(0, weight=1)

        self.m2m_jobs_frame = ctk.CTkFrame(self.m2m_jobs_scroll, fg_color="transparent")
        self.m2m_jobs_frame.grid(row=0, column=0, sticky="ew")
        self.m2m_jobs_frame.grid_columnconfigure(0, weight=1)
        self._m2m_render_jobs()

    def _m2m_update_jobs_header(self) -> None:
        btn = self.__dict__.get("btn_m2m_jobs_toggle")
        if btn is None:
            return
        collapsed = bool(self.__dict__.get("_m2m_jobs_collapsed", False))
        arrow = "▸" if collapsed else "▾"
        jobs = self.__dict__.get("_m2m_jobs") or []
        modal_jobs = [j for j in jobs if j.get("mode") == "modal"] or jobs
        active_cnt = sum(1 for j in modal_jobs if j.get("status") in ("queued", "running"))
        if active_cnt > 0:
            suffix = f" (активных: {active_cnt})"
        elif modal_jobs:
            suffix = f" (всего: {len(modal_jobs)})"
        else:
            suffix = ""
        btn.configure(text=f"{arrow} Очередь задач (целевой сервер){suffix}")

    def _m2m_toggle_jobs_panel(self, force_open: Optional[bool] = None) -> None:
        body = self.__dict__.get("m2m_jobs_body")
        if body is None:
            return
        if force_open is None:
            new_collapsed = not bool(self.__dict__.get("_m2m_jobs_collapsed", False))
        else:
            new_collapsed = not bool(force_open)
        self._m2m_jobs_collapsed = new_collapsed
        if new_collapsed:
            body.grid_remove()
        else:
            body.grid(row=1, column=0, padx=8, pady=(0, 8), sticky="ew")
        self._m2m_update_jobs_header()

    def _m2m_profile_label(self, prof: VaultProfile) -> str:
        url = (prof.server_url or "").strip()
        short = url.replace("https://", "").replace("http://", "").rstrip("/")
        return f"{prof.name} ({short})" if short else prof.name

    def _m2m_get_creds(self, pid: str, override_pw: str) -> tuple[str, str, str]:
        prof = self.profiles.get(pid)
        if prof is None:
            raise ValueError("Выберите профиль Modal.")
        url = (
            (self.url_var.get() if pid == self.selected_profile_id else "")
            or prof.server_url
            or ""
        ).strip().rstrip("/")
        pw = (override_pw or "").strip()
        if not pw and pid == self.selected_profile_id:
            pw = (self.password_var.get() or "").strip()
        if not pw:
            pw = (self._cached_passwords.get(pid) or "").strip()
        if not pw and prof.saved_password_dpapi:
            try:
                pw = (dpapi_decrypt(prof.saved_password_dpapi) or "").strip()
                if pw:
                    self._cached_passwords[pid] = pw
            except Exception:
                pw = ""
        return pid, url, pw

    def _m2m_compute_target(self, pid: str, target_url: str) -> tuple[str, Optional[dict[str, str]], Optional[str], Optional[str]]:
        return self._gdrive_get_compute_target(pid, target_url)

    def _m2m_on_tab_shown(self) -> None:
        self._m2m_refresh_profile_lists()
        self._m2m_refresh_jobs_async(quiet=True)

    def _m2m_refresh_profile_lists(self) -> None:
        if not hasattr(self, "m2m_src_combo"):
            return
        mapping: dict[str, str] = {}
        labels: list[str] = []
        for pid, prof in self.profiles.items():
            lbl = self._m2m_profile_label(prof)
            if lbl in mapping:
                lbl = f"{lbl} [{pid[:6]}]"
            mapping[lbl] = pid
            labels.append(lbl)
        self._m2m_label_to_pid = mapping
        self.m2m_src_combo.configure(values=labels or ["(нет профилей)"])
        self.m2m_dst_combo.configure(values=labels or ["(нет профилей)"])

        if not labels:
            self.m2m_src_profile_var.set("")
            self.m2m_dst_profile_var.set("")
            return

        if self.m2m_src_profile_var.get() not in mapping:
            default_src = (
                next((l for l, pid in mapping.items() if pid == self.selected_profile_id), labels[0])
            )
            self.m2m_src_profile_var.set(default_src)
            self._m2m_on_source_profile_changed()

        if self.m2m_dst_profile_var.get() not in mapping:
            src_pid = mapping.get(self.m2m_src_profile_var.get())
            default_dst = next((l for l, pid in mapping.items() if pid != src_pid), labels[0])
            self.m2m_dst_profile_var.set(default_dst)

    def _m2m_on_source_profile_changed(self) -> None:
        self.m2m_src_browser.current_folder = ""
        self._m2m_fetch_source_folder("")

    def _m2m_on_target_profile_changed(self) -> None:
        self._m2m_refresh_target_folders(quiet=True)
        self._m2m_refresh_jobs_async(quiet=True)

    def _m2m_open_source_folder(self, folder: str) -> None:
        self.m2m_src_browser.current_folder = (folder or "").strip("/")
        self._m2m_fetch_source_folder(self.m2m_src_browser.current_folder)

    def _m2m_fetch_source_folder(self, folder: Optional[str] = None) -> None:
        src_pid = self._m2m_label_to_pid.get(self.m2m_src_profile_var.get())
        if not src_pid:
            return
        target_folder = (self.m2m_src_browser.current_folder if folder is None else folder).strip("/")
        try:
            _, url, pw = self._m2m_get_creds(src_pid, self.m2m_src_pw_var.get())
        except Exception:
            return

        if src_pid == self.selected_profile_id and self._tree_entries and not pw:
            pass

        if not pw:
            eng = self.engines.get(src_pid)
            if not (eng and eng.is_connected):
                self.m2m_src_browser.set_message(
                    target_folder,
                    "Введите пароль профиля-источника (или подключите его), чтобы увидеть файлы.",
                )
                return

        self.m2m_src_browser.set_loading("Загрузка папки источника...")

        def work() -> None:
            try:
                eff_url, extra_headers, _, _ = self._m2m_compute_target(src_pid, url)
                data = self._with_modal_client(
                    src_pid, eff_url, pw, lambda c: c.list_dir(target_folder), extra_headers=extra_headers
                )
                folders, files = _extract_modal_dir_items(data)
                self.after(0, self.m2m_src_browser.set_items, target_folder, folders, files)
            except Exception as exc:
                err_text = self._gdrive_format_api_error(exc)
                self.after(
                    0,
                    self.m2m_src_browser.set_message,
                    target_folder,
                    f"Не удалось загрузить папку: {err_text}",
                )
                self.after(0, self._append_log, f"[Modal <-> Modal] Не удалось загрузить папку '{target_folder}': {exc}")

        threading.Thread(target=work, daemon=True).start()

    def _m2m_refresh_target_folders(self, *, quiet: bool = True) -> None:
        dst_pid = self._m2m_label_to_pid.get(self.m2m_dst_profile_var.get())
        if not dst_pid:
            return
        try:
            _, url, pw = self._m2m_get_creds(dst_pid, self.m2m_dst_pw_var.get())
        except Exception:
            return
        eng = self.engines.get(dst_pid)
        if quiet and not (eng and eng.is_connected) and (not url or not pw):
            return

        def work() -> None:
            try:
                eff_url, extra_headers, _, _ = self._m2m_compute_target(dst_pid, url)
                folders = self._with_modal_client(
                    dst_pid, eff_url, pw, lambda c: c.list_all_folders(), extra_headers=extra_headers
                )
                vals = (["/"] + sorted(folders, key=str.lower))[:300]
                self.after(0, lambda: self.m2m_dst_folder_combo.configure(values=vals))
            except Exception as exc:
                if not quiet:
                    self.after(0, messagebox.showerror, "Папки цели", self._gdrive_format_api_error(exc))

        threading.Thread(target=work, daemon=True).start()

    def _m2m_create_target_folder(self) -> None:
        dst_pid = self._m2m_label_to_pid.get(self.m2m_dst_profile_var.get())
        if not dst_pid:
            messagebox.showwarning("Modal <-> Modal", "Сначала выберите целевой профиль.")
            return
        raw_base = normalize_rel_path(self.m2m_dst_folder_var.get() or "")
        prompt_text = (
            f"Имя новой папки (внутри «{raw_base}»):"
            if raw_base
            else "Имя новой папки в корне целевого Modal:"
        )
        folder_name = simpledialog.askstring("Новая папка", prompt_text, parent=self)
        if not folder_name or not folder_name.strip():
            return
        clean_name = normalize_rel_path(folder_name.strip())
        if not clean_name:
            return
        full_new = f"{raw_base}/{clean_name}" if raw_base else clean_name
        try:
            _, url, pw = self._m2m_get_creds(dst_pid, self.m2m_dst_pw_var.get())
        except Exception as exc:
            messagebox.showerror("Modal <-> Modal", str(exc))
            return

        def work() -> None:
            try:
                eff_url, extra_headers, _, _ = self._m2m_compute_target(dst_pid, url)
                self._with_modal_client(
                    dst_pid, eff_url, pw, lambda c: c.create_folder(full_new), extra_headers=extra_headers
                )
                def ok() -> None:
                    self.m2m_dst_folder_var.set(full_new)
                    self._m2m_refresh_target_folders(quiet=True)
                self.after(0, ok)
            except Exception as exc:
                self.after(0, messagebox.showerror, "Создать папку", self._gdrive_format_api_error(exc))

        threading.Thread(target=work, daemon=True).start()

    def _m2m_move_source_folders_clicked(self, folders: list[str]) -> None:
        src_pid = self._m2m_label_to_pid.get(self.m2m_src_profile_var.get())
        if not src_pid:
            messagebox.showwarning("Modal <-> Modal", "Сначала выберите профиль-источник.")
            return
        self._m2m_run_folder_move(
            pid=src_pid,
            pw_override=self.m2m_src_pw_var.get(),
            folders=folders,
            is_target=False,
        )

    def _m2m_delete_source_folders_clicked(self, folders: list[str]) -> None:
        src_pid = self._m2m_label_to_pid.get(self.m2m_src_profile_var.get())
        if not src_pid:
            messagebox.showwarning("Modal <-> Modal", "Сначала выберите профиль-источник.")
            return
        self._m2m_run_folder_delete(
            pid=src_pid,
            pw_override=self.m2m_src_pw_var.get(),
            folders=folders,
            is_target=False,
        )

    def _m2m_move_target_folder_clicked(self) -> None:
        dst_pid = self._m2m_label_to_pid.get(self.m2m_dst_profile_var.get())
        if not dst_pid:
            messagebox.showwarning("Modal <-> Modal", "Сначала выберите целевой профиль.")
            return
        folder = normalize_rel_path(self.m2m_dst_folder_var.get() or "")
        if not folder:
            messagebox.showwarning("Перемещение папки", "Нельзя переместить корневую папку «/».")
            return
        self._m2m_run_folder_move(
            pid=dst_pid,
            pw_override=self.m2m_dst_pw_var.get(),
            folders=[folder],
            is_target=True,
        )

    def _m2m_delete_target_folder_clicked(self) -> None:
        dst_pid = self._m2m_label_to_pid.get(self.m2m_dst_profile_var.get())
        if not dst_pid:
            messagebox.showwarning("Modal <-> Modal", "Сначала выберите целевой профиль.")
            return
        folder = normalize_rel_path(self.m2m_dst_folder_var.get() or "")
        if not folder:
            messagebox.showwarning("Удаление папки", "Нельзя удалить корневую папку «/».")
            return
        self._m2m_run_folder_delete(
            pid=dst_pid,
            pw_override=self.m2m_dst_pw_var.get(),
            folders=[folder],
            is_target=True,
        )

    def _m2m_run_folder_move(
        self,
        *,
        pid: str,
        pw_override: str,
        folders: list[str],
        is_target: bool,
    ) -> None:
        clean_folders = [normalize_rel_path(f) for f in folders if normalize_rel_path(f)]
        if not clean_folders:
            return
        try:
            _, url, pw = self._m2m_get_creds(pid, pw_override)
        except Exception as exc:
            messagebox.showerror("Modal <-> Modal", str(exc))
            return

        known = list(self.m2m_dst_folder_combo.cget("values") or []) if is_target else []
        dlg = ModalMoveFolderDialog(self, clean_folders, known)
        self.wait_window(dlg)
        if dlg.result is None:
            return
        dest_folder = dlg.result

        def work() -> None:
            try:
                eff_url, extra_headers, _, _ = self._m2m_compute_target(pid, url)
                moved_paths: list[str] = []
                for src in clean_folders:
                    res = self._with_modal_client(
                        pid,
                        eff_url,
                        pw,
                        lambda c, s=src: c.move_item(s, dest_folder),
                        extra_headers=extra_headers,
                    )
                    new_p = normalize_rel_path(str((res or {}).get("destination") or ""))
                    if not new_p:
                        leaf = src.rsplit("/", 1)[-1]
                        new_p = f"{dest_folder}/{leaf}" if dest_folder else leaf
                    moved_paths.append(new_p)

                def on_ok() -> None:
                    self._append_log(
                        f"[Modal <-> Modal] Перемещено папок: {len(moved_paths)} -> {dest_folder or '/'}"
                    )
                    if is_target:
                        if moved_paths:
                            self.m2m_dst_folder_var.set(moved_paths[0] or "/")
                        self._m2m_refresh_target_folders(quiet=True)
                    else:
                        self._m2m_fetch_source_folder(self.m2m_src_browser.current_folder)

                self.after(0, on_ok)
            except Exception as exc:
                self.after(0, messagebox.showerror, "Перемещение папки", self._gdrive_format_api_error(exc))

        threading.Thread(target=work, daemon=True).start()

    def _m2m_run_folder_delete(
        self,
        *,
        pid: str,
        pw_override: str,
        folders: list[str],
        is_target: bool,
    ) -> None:
        clean_folders = [normalize_rel_path(f) for f in folders if normalize_rel_path(f)]
        if not clean_folders:
            return
        try:
            _, url, pw = self._m2m_get_creds(pid, pw_override)
        except Exception as exc:
            messagebox.showerror("Modal <-> Modal", str(exc))
            return

        if len(clean_folders) == 1:
            confirm_msg = f"Переместить папку «{clean_folders[0]}» со всем содержимым в корзину Modal?"
        else:
            confirm_msg = f"Переместить выбранные папки ({len(clean_folders)} шт.) со всем содержимым в корзину Modal?"
        if not messagebox.askyesno("Удаление папки", confirm_msg):
            return

        def work() -> None:
            try:
                eff_url, extra_headers, _, _ = self._m2m_compute_target(pid, url)
                self._with_modal_client(
                    pid,
                    eff_url,
                    pw,
                    lambda c: c.move_to_trash(clean_folders),
                    extra_headers=extra_headers,
                )

                def on_ok() -> None:
                    self._append_log(f"[Modal <-> Modal] Удалено в корзину папок: {len(clean_folders)}")
                    if is_target:
                        cur_target = normalize_rel_path(self.m2m_dst_folder_var.get() or "")
                        if cur_target and any(cur_target == d or cur_target.startswith(d + "/") for d in clean_folders):
                            self.m2m_dst_folder_var.set("/")
                        self._m2m_refresh_target_folders(quiet=True)
                    else:
                        self._m2m_fetch_source_folder(self.m2m_src_browser.current_folder)

                self.after(0, on_ok)
            except Exception as exc:
                self.after(0, messagebox.showerror, "Удаление папки", self._gdrive_format_api_error(exc))

        threading.Thread(target=work, daemon=True).start()

    def _m2m_start_transfer_clicked(self) -> None:
        src_pid = self._m2m_label_to_pid.get(self.m2m_src_profile_var.get())
        dst_pid = self._m2m_label_to_pid.get(self.m2m_dst_profile_var.get())
        if not src_pid or not dst_pid:
            messagebox.showwarning("Modal <-> Modal", "Выберите профиль-источник и целевой профиль.")
            return

        sel_folders, sel_files = self.m2m_src_browser.get_selected()
        if not sel_folders and not sel_files:
            messagebox.showwarning("Modal <-> Modal", "Отметьте галочками файлы или папки для переноса.")
            return

        delete_source = self.m2m_mode_var.get() == "move"
        skip_existing = bool(self.m2m_skip_existing_var.get())
        target_folder = normalize_rel_path(self.m2m_dst_folder_var.get() or "")

        if src_pid == dst_pid and delete_source and target_folder == self.m2m_src_browser.current_folder:
            messagebox.showwarning("Modal <-> Modal", "Источник и цель совпадают.")
            return

        if delete_source:
            if not messagebox.askyesno(
                "Подтверждение перемещения",
                "Режим «Переместить» удалит файлы с профиля-источника после успешной записи на целевой сервер.\nПродолжить?",
            ):
                return

        try:
            _, src_url, src_pw = self._m2m_get_creds(src_pid, self.m2m_src_pw_var.get())
            _, dst_url, dst_pw = self._m2m_get_creds(dst_pid, self.m2m_dst_pw_var.get())
        except Exception as exc:
            messagebox.showerror("Modal <-> Modal", str(exc))
            return

        if not src_url or not dst_url:
            messagebox.showwarning("Modal <-> Modal", "У обоих профилей должен быть указан URL сервера.")
            return

        cur_src_folder = self.m2m_src_browser.current_folder.strip("/")
        direct_files = list(sel_files)
        self.btn_m2m_start.configure(state="disabled", text="Запуск...")

        def work() -> None:
            try:
                eff_src_url, src_extra, _, _ = self._m2m_compute_target(src_pid, src_url)
                eff_dst_url, dst_extra, dst_tid, dst_tsec = self._m2m_compute_target(dst_pid, dst_url)

                def gather_source(client: ModalCloudClient) -> tuple[str, str, list[dict]]:
                    if client._auth_key is None:
                        raise RuntimeError("Не удалось получить ключ авторизации источника.")
                    auth_b64 = base64.b64encode(client._auth_key).decode("ascii")
                    auth_label = getattr(client, "_label", "modalcloud-auth-v2")

                    items_out: list[dict] = []
                    seen: set[str] = set()
                    for f in direct_files:
                        fp = str(f.get("path") or "").strip("/")
                        if not fp or fp in seen:
                            continue
                        seen.add(fp)
                        rel = fp[len(cur_src_folder) + 1 :] if (cur_src_folder and fp.startswith(f"{cur_src_folder}/")) else fp.split("/")[-1]
                        items_out.append({"source_path": fp, "rel_path": rel, "size": int(f.get("size") or 0)})

                    for folder_p in sel_folders:
                        _folders, tree_files = client.list_remote_tree(folder_p)
                        for rf in sorted(tree_files.values(), key=lambda x: x.path):
                            fp = (rf.path or "").strip("/")
                            if not fp or fp in seen:
                                continue
                            seen.add(fp)
                            rel = fp[len(cur_src_folder) + 1 :] if (cur_src_folder and fp.startswith(f"{cur_src_folder}/")) else fp
                            items_out.append({"source_path": fp, "rel_path": rel, "size": int(rf.size or 0)})

                    if not items_out:
                        raise ValueError("В выбранных папках нет файлов для переноса.")
                    return auth_b64, auth_label, items_out

                src_auth_b64, src_auth_label, items_out = self._with_modal_client(
                    src_pid, eff_src_url, src_pw, gather_source, extra_headers=src_extra
                )

                reenc_src_pw: Optional[str] = None
                target_key_b64: Optional[str] = None
                target_salt_b64: Optional[str] = None
                target_iters = 600_000
                if src_pw and dst_pw and src_pw != dst_pw:
                    reenc_src_pw = src_pw

                def start_on_target(client: ModalCloudClient) -> dict:
                    nonlocal target_key_b64, target_salt_b64, target_iters
                    if reenc_src_pw:
                        st = client.auth_status()
                        target_salt_b64 = st["salt"]
                        target_iters = int(st.get("iterations") or 600_000)
                        t_salt = base64.b64decode(target_salt_b64)
                        t_key = derive_encryption_key(dst_pw, t_salt, target_iters)
                        target_key_b64 = base64.b64encode(t_key).decode("ascii")

                    return client.start_modal_import(
                        eff_src_url,
                        src_auth_b64,
                        items_out,
                        source_folders=list(sel_folders) if sel_folders else None,
                        source_auth_label=src_auth_label,
                        target_folder=target_folder,
                        delete_source=delete_source,
                        skip_existing=skip_existing,
                        source_remote_headers=src_extra,
                        source_password=reenc_src_pw,
                        target_key_b64=target_key_b64,
                        target_salt_b64=target_salt_b64,
                        target_iterations=target_iters,
                        target_modal_token_id=dst_tid,
                        target_modal_token_secret=dst_tsec,
                    )

                res = self._with_modal_client(
                    dst_pid, eff_dst_url, dst_pw, start_on_target, extra_headers=dst_extra
                )
                self.after(0, self._m2m_on_started, res["job_id"], len(items_out))
            except Exception as exc:
                self.after(0, self._m2m_on_err, self._gdrive_format_api_error(exc))

        threading.Thread(target=work, daemon=True).start()

    def _m2m_on_started(self, job_id: str, count: int) -> None:
        self.btn_m2m_start.configure(state="normal", text="Перенести напрямую (сервер -> сервер)")
        self._append_log(f"[Modal <-> Modal] Запущен прямой перенос ({count} файл(ов), задача {job_id}).")
        self._m2m_refresh_jobs_async(quiet=True)

    def _m2m_on_err(self, err: str) -> None:
        self.btn_m2m_start.configure(state="normal", text="Перенести напрямую (сервер -> сервер)")
        messagebox.showerror("Modal <-> Modal", err)

    def _m2m_refresh_jobs_async(self, *, quiet: bool = True) -> None:
        dst_pid = self._m2m_label_to_pid.get(self.m2m_dst_profile_var.get()) if hasattr(self, "m2m_dst_profile_var") else None
        if not dst_pid:
            return
        try:
            _, url, pw = self._m2m_get_creds(dst_pid, self.m2m_dst_pw_var.get())
        except Exception:
            return
        eng = self.engines.get(dst_pid)
        if quiet and not (eng and eng.is_connected) and (not url or not pw):
            return

        if self._m2m_jobs_poll_after_id is not None:
            try:
                self.after_cancel(self._m2m_jobs_poll_after_id)
            except Exception:
                pass
            self._m2m_jobs_poll_after_id = None

        self._m2m_jobs_req_seq += 1
        req_seq = self._m2m_jobs_req_seq

        def work() -> None:
            try:
                eff_url, extra_headers, _, _ = self._m2m_compute_target(dst_pid, url)
                jobs = self._with_modal_client(
                    dst_pid, eff_url, pw, lambda c: c.list_gdrive_jobs(), extra_headers=extra_headers
                )
                self.after(0, self._m2m_apply_jobs, jobs, req_seq)
            except Exception as exc:
                if not quiet:
                    self.after(0, messagebox.showerror, "Задачи переноса", self._gdrive_format_api_error(exc))

        threading.Thread(target=work, daemon=True).start()

    def _m2m_apply_jobs(self, jobs: list[dict], req_seq: Optional[int] = None) -> None:
        if req_seq is not None and req_seq != self._m2m_jobs_req_seq:
            return
        self._m2m_jobs = jobs
        try:
            self._m2m_render_jobs()
        finally:
            has_active = any(j.get("status") in ("queued", "running") for j in jobs)
            if self._m2m_jobs_poll_after_id is not None:
                try:
                    self.after_cancel(self._m2m_jobs_poll_after_id)
                except Exception:
                    pass
                self._m2m_jobs_poll_after_id = None
            if has_active:
                self._m2m_jobs_poll_after_id = self.after(1500, lambda: self._m2m_refresh_jobs_async(quiet=True))

    def _m2m_render_jobs(self) -> None:
        modal_jobs = [j for j in self._m2m_jobs if j.get("mode") == "modal"] or self._m2m_jobs
        visible_jobs = modal_jobs[:12]

        if not visible_jobs:
            for entry in self._m2m_job_widgets.values():
                try:
                    if entry["frame"].winfo_exists():
                        entry["frame"].destroy()
                except Exception:
                    pass
            self._m2m_job_widgets.clear()
            if self._m2m_jobs_empty_lbl is None or not self._m2m_jobs_empty_lbl.winfo_exists():
                self._m2m_jobs_empty_lbl = ctk.CTkLabel(
                    self.m2m_jobs_frame,
                    text="Задач переноса на целевом сервере пока нет.",
                    text_color="#9ca3af",
                )
                self._m2m_jobs_empty_lbl.grid(row=0, column=0, padx=8, pady=10, sticky="w")
            self._m2m_update_jobs_header()
            return

        if self._m2m_jobs_empty_lbl is not None:
            try:
                if self._m2m_jobs_empty_lbl.winfo_exists():
                    self._m2m_jobs_empty_lbl.destroy()
            except Exception:
                pass
            self._m2m_jobs_empty_lbl = None

        status_map = {
            "queued": ("В очереди", "#9ca3af"),
            "running": ("Выполняется", "#60a5fa"),
            "done": ("Готово", "#34d399"),
            "error": ("Ошибка", "#f87171"),
            "cancelled": ("Остановлено", "#fbbf24"),
        }

        active_keys = [str(j.get("id") or f"idx:{idx}") for idx, j in enumerate(visible_jobs)]
        active_set = set(active_keys)
        for stale_key in [k for k in self._m2m_job_widgets if k not in active_set]:
            entry = self._m2m_job_widgets.pop(stale_key)
            try:
                if entry["frame"].winfo_exists():
                    entry["frame"].destroy()
            except Exception:
                pass

        for idx, (key, job) in enumerate(zip(active_keys, visible_jobs)):
            name = str(job.get("name") or job.get("id") or "Задача")
            title_text = f"[Modal -> Modal] {name}"
            status = str(job.get("status") or "queued")
            st_text, st_color = status_map.get(status, (status, "#9ca3af"))
            jid = str(job.get("id") or "")
            show_stop = bool(status in ("queued", "running") and jid)
            show_remove = bool(status in ("done", "error", "cancelled") and jid)

            total = int(job.get("total_bytes") or 0)
            transferred = int(job.get("transferred_bytes") or 0)
            speed = int(job.get("speed_bps") or 0)
            pct = (
                1.0
                if status == "done"
                else (min(0.99, max(0.0, transferred / total)) if total > 0 else (0.35 if status == "running" else 0.0))
            )

            bytes_text = f"{format_bytes(transferred)} / {format_bytes(total)}" if total > 0 else format_bytes(transferred)
            speed_text = f"• {format_bytes(speed)}/с" if (status == "running" and speed > 0) else ""
            failed_files = extract_job_failed_files(job)
            failed_files_key = tuple(failed_files)
            if failed_files:
                self._log_job_failed_files_once(job, title_text, failed_files)
            if job.get("error"):
                err_text = str(job["error"])
                err_color = "#f87171"
            elif job.get("warning") or failed_files:
                err_text = format_job_warning_text(str(job.get("warning") or ""), failed_files)
                err_color = "#fbbf24"
            else:
                err_text = ""
                err_color = "#f87171"

            entry = self._m2m_job_widgets.get(key)
            if entry is None or not entry["frame"].winfo_exists():
                row_frame = ctk.CTkFrame(self.m2m_jobs_frame, corner_radius=8)
                row_frame.grid_columnconfigure(0, weight=1)
                row_frame.grid_columnconfigure(1, minsize=255)

                title_lbl = ctk.CTkLabel(
                    row_frame,
                    text=title_text,
                    font=self._m2m_font_title,
                    anchor="w",
                )
                title_lbl.grid(row=0, column=0, padx=10, pady=(6, 2), sticky="w")

                right_box = ctk.CTkFrame(row_frame, fg_color="transparent")
                right_box.grid(row=0, column=1, padx=10, pady=(6, 2), sticky="e")

                status_lbl = ctk.CTkLabel(
                    right_box,
                    text=st_text,
                    text_color=st_color,
                    font=self._m2m_font_title,
                )
                status_lbl.pack(side="left")

                stop_btn = ctk.CTkButton(
                    right_box,
                    text="Стоп",
                    width=54,
                    height=22,
                    fg_color="#7f1d1d",
                    hover_color="#991b1b",
                    command=lambda job_id=jid: self._m2m_cancel_job_async(job_id),
                )
                if show_stop:
                    stop_btn.pack(side="left", padx=(8, 0))

                remove_btn = ctk.CTkButton(
                    right_box,
                    text="Убрать",
                    width=64,
                    height=22,
                    fg_color="#475569",
                    hover_color="#64748b",
                    command=lambda job_id=jid: self._m2m_delete_job_async(job_id),
                )
                if show_remove:
                    remove_btn.pack(side="left", padx=(8, 0))

                bar = ctk.CTkProgressBar(row_frame, height=8)
                bar.set(pct)
                bar.grid(row=1, column=0, padx=(10, 8), pady=(2, 6), sticky="ew")

                stats_box = ctk.CTkFrame(row_frame, fg_color="transparent", width=255, height=22)
                stats_box.grid_propagate(False)
                stats_box.grid_columnconfigure(0, weight=1)
                stats_box.grid(row=1, column=1, padx=(4, 10), pady=(2, 6), sticky="e")

                bytes_lbl = ctk.CTkLabel(
                    stats_box,
                    text=bytes_text,
                    text_color="#9ca3af",
                    font=self._m2m_font_stats,
                    width=165,
                    height=20,
                    anchor="e",
                )
                bytes_lbl.grid(row=0, column=0, sticky="e")

                speed_lbl = ctk.CTkLabel(
                    stats_box,
                    text=speed_text,
                    text_color="#9ca3af",
                    font=self._m2m_font_stats,
                    width=85,
                    height=20,
                    anchor="e",
                )
                speed_lbl.grid(row=0, column=1, padx=(4, 0), sticky="e")

                err_lbl = ctk.CTkLabel(
                    row_frame,
                    text=err_text,
                    text_color=err_color,
                    wraplength=680,
                    justify="left",
                )
                errors_btn = ctk.CTkButton(
                    row_frame,
                    text=f"Ошибки ({len(failed_files)})" if failed_files else "Ошибки",
                    width=110,
                    height=24,
                    fg_color="#92400e",
                    hover_color="#b45309",
                    command=lambda t=title_text, w=str(job.get("warning") or ""), ff=list(failed_files): (
                        self._show_job_failed_files_dialog(t, w, ff)
                    ),
                )
                if err_text:
                    if failed_files:
                        err_lbl.grid(row=2, column=0, columnspan=1, padx=(10, 6), pady=(0, 6), sticky="w")
                        errors_btn.grid(row=2, column=1, padx=(6, 10), pady=(0, 6), sticky="e")
                    else:
                        err_lbl.grid(row=2, column=0, columnspan=2, padx=10, pady=(0, 6), sticky="w")

                row_frame.grid(row=idx, column=0, padx=2, pady=3, sticky="ew")
                self._m2m_job_widgets[key] = {
                    "frame": row_frame,
                    "title_lbl": title_lbl,
                    "status_lbl": status_lbl,
                    "stop_btn": stop_btn,
                    "remove_btn": remove_btn,
                    "bar": bar,
                    "bytes_lbl": bytes_lbl,
                    "speed_lbl": speed_lbl,
                    "err_lbl": err_lbl,
                    "errors_btn": errors_btn,
                    "row": idx,
                    "title": title_text,
                    "st_text": st_text,
                    "st_color": st_color,
                    "show_stop": show_stop,
                    "show_remove": show_remove,
                    "pct": pct,
                    "bytes_text": bytes_text,
                    "speed_text": speed_text,
                    "err": err_text,
                    "err_color": err_color,
                    "failed_files_key": failed_files_key,
                }
                continue

            if entry["row"] != idx:
                entry["frame"].grid(row=idx, column=0, padx=2, pady=3, sticky="ew")
                entry["row"] = idx
            if entry["title"] != title_text:
                entry["title_lbl"].configure(text=title_text)
                entry["title"] = title_text
            if entry["st_text"] != st_text or entry["st_color"] != st_color:
                entry["status_lbl"].configure(text=st_text, text_color=st_color)
                entry["st_text"] = st_text
                entry["st_color"] = st_color
            if entry["show_stop"] != show_stop:
                if show_stop:
                    entry["stop_btn"].pack(side="left", padx=(8, 0))
                else:
                    entry["stop_btn"].pack_forget()
                entry["show_stop"] = show_stop
            if entry["show_remove"] != show_remove:
                if show_remove:
                    entry["remove_btn"].pack(side="left", padx=(8, 0))
                else:
                    entry["remove_btn"].pack_forget()
                entry["show_remove"] = show_remove
            if abs(entry["pct"] - pct) > 1e-4:
                entry["bar"].set(pct)
                entry["pct"] = pct
            if entry["bytes_text"] != bytes_text:
                entry["bytes_lbl"].configure(text=bytes_text)
                entry["bytes_text"] = bytes_text
            if entry["speed_text"] != speed_text:
                entry["speed_lbl"].configure(text=speed_text)
                entry["speed_text"] = speed_text
            if (
                entry["err"] != err_text
                or entry.get("err_color") != err_color
                or entry.get("failed_files_key") != failed_files_key
            ):
                entry["err_lbl"].grid_forget()
                if "errors_btn" in entry:
                    entry["errors_btn"].grid_forget()
                if err_text:
                    entry["err_lbl"].configure(text=err_text, text_color=err_color)
                    if failed_files and "errors_btn" in entry:
                        entry["errors_btn"].configure(
                            text=f"Ошибки ({len(failed_files)})",
                            command=lambda t=title_text, w=str(job.get("warning") or ""), ff=list(failed_files): (
                                self._show_job_failed_files_dialog(t, w, ff)
                            ),
                        )
                        entry["err_lbl"].grid(row=2, column=0, columnspan=1, padx=(10, 6), pady=(0, 6), sticky="w")
                        entry["errors_btn"].grid(row=2, column=1, padx=(6, 10), pady=(0, 6), sticky="e")
                    else:
                        entry["err_lbl"].grid(row=2, column=0, columnspan=2, padx=10, pady=(0, 6), sticky="w")
                entry["err"] = err_text
                entry["err_color"] = err_color
                entry["failed_files_key"] = failed_files_key
        self._m2m_update_jobs_header()

    def _m2m_cancel_job_async(self, job_id: str) -> None:
        dst_pid = self._m2m_label_to_pid.get(self.m2m_dst_profile_var.get())
        if not dst_pid or not job_id:
            return
        try:
            _, url, pw = self._m2m_get_creds(dst_pid, self.m2m_dst_pw_var.get())
        except Exception:
            return

        def work() -> None:
            try:
                eff_url, extra_headers, _, _ = self._m2m_compute_target(dst_pid, url)
                self._with_modal_client(
                    dst_pid, eff_url, pw, lambda c: c.cancel_gdrive_job(job_id), extra_headers=extra_headers
                )
                self.after(0, lambda: self._m2m_refresh_jobs_async(quiet=True))
            except Exception as exc:
                self.after(0, self._append_log, f"[Modal <-> Modal] Не удалось остановить задачу {job_id}: {exc}")

        threading.Thread(target=work, daemon=True).start()

    def _m2m_delete_job_async(self, job_id: str) -> None:
        dst_pid = self._m2m_label_to_pid.get(self.m2m_dst_profile_var.get())
        if not dst_pid or not job_id:
            return
        try:
            _, url, pw = self._m2m_get_creds(dst_pid, self.m2m_dst_pw_var.get())
        except Exception:
            return

        def work() -> None:
            try:
                eff_url, extra_headers, _, _ = self._m2m_compute_target(dst_pid, url)
                self._with_modal_client(
                    dst_pid, eff_url, pw, lambda c: c.delete_gdrive_job(job_id), extra_headers=extra_headers
                )
                def apply_removed() -> None:
                    self._m2m_jobs = [j for j in self._m2m_jobs if str(j.get("id") or "") != job_id]
                    self._m2m_render_jobs()
                self.after(0, apply_removed)
            except Exception as exc:
                self.after(0, self._append_log, f"[Modal <-> Modal] Не удалось убрать задачу {job_id}: {exc}")

        threading.Thread(target=work, daemon=True).start()

    def _m2m_clear_finished_jobs_async(self) -> None:
        dst_pid = self._m2m_label_to_pid.get(self.m2m_dst_profile_var.get())
        if not dst_pid:
            return
        try:
            _, url, pw = self._m2m_get_creds(dst_pid, self.m2m_dst_pw_var.get())
        except Exception:
            return

        def work() -> None:
            try:
                eff_url, extra_headers, _, _ = self._m2m_compute_target(dst_pid, url)
                res = self._with_modal_client(
                    dst_pid,
                    eff_url,
                    pw,
                    lambda c: c.clear_gdrive_jobs(["done", "error", "cancelled"]),
                    extra_headers=extra_headers,
                )
                deleted_count = int(res.get("deleted_count") or 0) if isinstance(res, dict) else 0
                def apply_cleared() -> None:
                    self._m2m_jobs = [
                        j for j in self._m2m_jobs if j.get("status") not in ("done", "error", "cancelled")
                    ]
                    self._m2m_render_jobs()
                self.after(0, apply_cleared)
                self.after(0, self._append_log, f"[Modal <-> Modal] История очищена (удалено задач: {deleted_count}).")
            except Exception as exc:
                self.after(0, self._append_log, f"[Modal <-> Modal] Не удалось очистить историю задач: {exc}")

        threading.Thread(target=work, daemon=True).start()

