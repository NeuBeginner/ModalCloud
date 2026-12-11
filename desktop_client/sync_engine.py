"""Движок двусторонней и выборочной синхронизации ModalCloud Drive.

Реализует:
- 3-way синхронизацию (Base SQLite + Local FS + Remote Modal);
- режимы размещения для любых файлов и папок:
    * both       — синхронизируется в обоих местах (ПК + облако);
    * cloud_only — хранится в облаке Modal (в Windows отображается как файл-заглушка на диске с 0 Б и подгружается по запросу);
    * local_only — хранится только на ПК (в облако НЕ выгружается, с ПК НЕ удаляется);
- безопасное временное отсоединение диска с сохранением всех файлов на Modal
  и снимка отпечатков локально, чтобы при повторном подключении неизменившиеся
  файлы НЕ скачивались и не загружались заново;
- слежение за локальной папкой в реальном времени (watchdog) с подавлением
  собственных записей клиента и объединением частых событий (debounce).
"""

from __future__ import annotations

import fnmatch
import os
import shutil
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from .api_client import CancelledError, ModalApiError, ModalCloudClient, RemoteFile, RemoteFolder


class _DecryptSkippedError(Exception):
    """Файл уже не удалось расшифровать ранее и он не изменился в облаке."""
from .crypto_container import (
    compute_bytes_sha256,
    compute_file_sha256,
    container_name_for,
    decrypt_container,
    encrypt_bytes,
    normalize_rel_path,
    predict_cloud_folder_path,
    predict_cloud_path,
    safe_windows_filename,
    strip_container_suffix,
)
from .state_db import (
    ProfileStore,
    SyncFolderRecord,
    SyncItemRecord,
    SyncStateDB,
    VaultProfile,
    has_child_policy,
    has_explicit_non_root_policy,
    resolve_effective_policy,
)
from .cfapi import (
    CloudFilesSyncRoot,
    get_on_disk_size,
    is_cfapi_supported,
    is_dehydrated_placeholder,
    is_placeholder,
)
from .windows_integration import (
    is_local_path_locked,
    lock_local_path,
    mount_drive_letter,
    move_to_windows_recycle_bin,
    unlock_local_path,
    unmount_drive_letter,
)

DEFAULT_IGNORE_PATTERNS = (
    "desktop.ini",
    "Thumbs.db",
    "ehthumbs.db",
    ".DS_Store",
    "~$*",
    "*.tmp",
    "*.crdownload",
    "*.part",
)


@dataclass(slots=True)
class LocalEntry:
    rel_path: str
    is_dir: bool
    size: int = 0
    mtime_ns: int = 0
    is_placeholder: bool = False
    is_dehydrated: bool = False
    on_disk_size: int = 0


@dataclass(slots=True)
class SyncReport:
    uploaded: int = 0
    downloaded: int = 0
    deleted_remote: int = 0
    deleted_local: int = 0
    renamed_remote: int = 0
    conflicts: int = 0
    unchanged: int = 0
    skipped_cloud_only: int = 0
    skipped_cloud_locked: int = 0
    skipped_local_only: int = 0
    folders_created_remote: int = 0
    folders_created_local: int = 0
    errors: list[str] = field(default_factory=list)
    missing_lock_password_paths: list[str] = field(default_factory=list)
    downloaded_bytes: int = 0
    uploaded_bytes: int = 0

    def merge(self, other: "SyncReport") -> None:
        self.uploaded += other.uploaded
        self.downloaded += other.downloaded
        self.deleted_remote += other.deleted_remote
        self.deleted_local += other.deleted_local
        self.renamed_remote += other.renamed_remote
        self.conflicts += other.conflicts
        self.unchanged += other.unchanged
        self.skipped_cloud_only += other.skipped_cloud_only
        self.skipped_cloud_locked += other.skipped_cloud_locked
        self.skipped_local_only += other.skipped_local_only
        self.folders_created_remote += other.folders_created_remote
        self.folders_created_local += other.folders_created_local
        self.downloaded_bytes += other.downloaded_bytes
        self.uploaded_bytes += other.uploaded_bytes
        if other.errors:
            self.errors.extend(other.errors)
        if other.missing_lock_password_paths:
            self.missing_lock_password_paths.extend(other.missing_lock_password_paths)


@dataclass(slots=True)
class TreeEntryView:
    """Объединённый элемент дерева (ПК + Облако + Политика) для UI."""

    rel_path: str
    name: str
    is_dir: bool
    policy: str
    explicit_policy: Optional[str]
    presence: str  # 'both' | 'cloud_only' | 'cloud_locked' | 'local_only' | 'sync_pending'
    local_size: Optional[int]
    cloud_size: Optional[int]
    cloud_path: Optional[str]
    on_disk_size: Optional[int] = None
    locked: bool = False


def is_ignored_name(name: str, extra_patterns: tuple[str, ...] = ()) -> bool:
    """Игнорирует скрытые dot-файлы и системный мусор Windows."""
    if not name or name.startswith("."):
        return True
    lower = name.lower()
    for pat in DEFAULT_IGNORE_PATTERNS + extra_patterns:
        if fnmatch.fnmatch(lower, pat.lower()):
            return True
    return False


class _SuppressionSet:
    """Подавляет эхо-события watchdog, вызванные собственными операциями клиента."""

    def __init__(self, ttl_seconds: float = 2.5):
        self._ttl = ttl_seconds
        self._lock = threading.Lock()
        self._entries: dict[str, float] = {}

    def suppress(self, rel_path: str) -> None:
        norm = normalize_rel_path(rel_path).lower()
        with self._lock:
            self._entries[norm] = time.monotonic() + self._ttl

    def is_suppressed(self, rel_path: str) -> bool:
        norm = normalize_rel_path(rel_path).lower()
        now = time.monotonic()
        with self._lock:
            expired = [k for k, exp in self._entries.items() if exp < now]
            for k in expired:
                self._entries.pop(k, None)
            return norm in self._entries


class _LocalFolderHandler(FileSystemEventHandler):
    """Перехватывает изменения внутри локальной папки ModalCloud."""

    def __init__(self, engine: "SyncEngine"):
        self._engine = engine

    def _handle(self, src_path: str, dest_path: Optional[str] = None) -> None:
        for raw in (src_path, dest_path):
            if not raw:
                continue
            rel = self._engine.to_rel_path(Path(raw))
            if not rel:
                continue
            if any(is_ignored_name(part) for part in rel.split("/")):
                continue
            if self._engine.suppression.is_suppressed(rel):
                continue
            self._engine.schedule_debounced_sync()
            return

    def on_created(self, event: FileSystemEvent) -> None:
        self._handle(event.src_path)

    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._handle(event.src_path)

    def on_deleted(self, event: FileSystemEvent) -> None:
        self._handle(event.src_path)

    def on_moved(self, event: FileSystemEvent) -> None:
        dest_path = getattr(event, "dest_path", None)
        if event.src_path and dest_path:
            src_rel = self._engine.to_rel_path(Path(event.src_path))
            dest_rel = self._engine.to_rel_path(Path(dest_path))
            if (
                src_rel
                and dest_rel
                and src_rel != dest_rel
                and not any(is_ignored_name(part) for part in src_rel.split("/"))
                and not any(is_ignored_name(part) for part in dest_rel.split("/"))
                and not self._engine.suppression.is_suppressed(src_rel)
                and not self._engine.suppression.is_suppressed(dest_rel)
            ):
                self._engine.record_local_move(
                    src_rel,
                    dest_rel,
                    bool(getattr(event, "is_directory", False)),
                )
        self._handle(event.src_path, dest_path)


class SyncEngine:
    """Главный движок управления подключением, синхронизацией и политиками."""

    def __init__(
        self,
        profile: VaultProfile,
        profile_store: Optional[ProfileStore] = None,
        *,
        on_log: Optional[Callable[[str], None]] = None,
        on_status: Optional[Callable[[str], None]] = None,
        on_progress: Optional[Callable[[str, int, int], None]] = None,
        on_sync_done: Optional[Callable[[SyncReport], None]] = None,
        on_locked_access: Optional[Callable[[str], None]] = None,
        on_locked_password_prompt: Optional[Callable[[str, str], Optional[str]]] = None,
        enable_cloud_placeholders: Optional[bool] = None,
        max_workers: int = 8,
    ):
        self.profile = profile
        self.profile_store = profile_store or ProfileStore()
        self.local_root = Path(profile.local_dir).resolve()
        self.db = SyncStateDB(self.profile_store.db_path_for(profile.profile_id))
        self.client = ModalCloudClient(profile.server_url)
        self.max_workers = max(1, int(max_workers or 8))

        self.on_log = on_log
        self.on_status = on_status
        self.on_progress = on_progress
        self.on_sync_done = on_sync_done
        self.on_locked_access = on_locked_access
        self.on_locked_password_prompt = on_locked_password_prompt
        self._cancelled_locked_fetch: dict[str, float] = {}
        self._cancelled_locked_fetch_dirs: dict[str, float] = {}

        self._master_password: Optional[str] = None
        self._connected = False
        self._sync_lock = threading.RLock()
        self._op_lock = threading.Lock()
        self._queue_lock = threading.Lock()
        self._queue_state: Optional[dict] = None
        self._cancel_event = threading.Event()
        self._stop_event = threading.Event()
        self._wake_event = threading.Event()
        self._is_transferring = False

        self._observer: Optional[Observer] = None
        self._bg_thread: Optional[threading.Thread] = None
        self._debounce_timer: Optional[threading.Timer] = None
        self._debounce_lock = threading.Lock()

        self.suppression = _SuppressionSet()
        self._pending_moves_lock = threading.Lock()
        self._pending_moves: list[tuple[str, str, bool]] = []
        self.last_report: Optional[SyncReport] = None
        self._decrypt_failed: dict[str, tuple[int, int]] = {}
        self.mounted_drive: str = ""
        self._enable_cfapi = is_cfapi_supported() if enable_cloud_placeholders is None else bool(enable_cloud_placeholders and is_cfapi_supported())
        self._cf_root: Optional[CloudFilesSyncRoot] = None
        self._force_dehydrate_targets: set[str] = set()
        self._pending_lock_pw_lock = threading.Lock()
        self._pending_lock_passwords: dict[str, str] = {}
        self._session_lock_passwords: dict[str, str] = {}
        self._acl_lock = threading.Lock()

    @property
    def is_connected(self) -> bool:
        return self._connected

    @property
    def is_transferring(self) -> bool:
        return self._is_transferring

    def stop_transfers(self) -> None:
        """Принудительно останавливает текущую закачку в облако или скачивание из облака без отсоединения диска."""
        self._cancel_event.set()
        self.log("Запрошена принудительная остановка передачи файлов...")
        self._emit_status("Остановка передачи...")

    def log(self, message: str) -> None:
        if self.on_log:
            try:
                self.on_log(message)
            except Exception:
                pass

    def _emit_status(self, text: str) -> None:
        if self.on_status:
            try:
                self.on_status(text)
            except Exception:
                pass

    def _emit_progress(self, label: str, done: int, total: int) -> None:
        if self.on_progress:
            try:
                self.on_progress(label, done, total)
            except Exception:
                pass

    def _emit_queue_snapshot(self) -> None:
        """Отправляет агрегированный прогресс очереди (счётчик + активные потоки)."""
        with self._queue_lock:
            qs = self._queue_state
            if not qs:
                return
            total_q = max(1, int(qs["total"]))
            completed = int(qs["completed"])
            active: dict[str, tuple[str, int, int, Optional[str]]] = qs["active"]
            active_count = len(active)

            partial_sum = 0.0
            waiting_note: Optional[str] = None
            sample_label = ""
            for _rp, (lbl, d_bytes, t_bytes, note) in active.items():
                if t_bytes > 0:
                    partial_sum += min(1.0, max(0.0, d_bytes / t_bytes))
                if note and not waiting_note:
                    waiting_note = note
                if not sample_label and lbl:
                    pct = int(min(100, round((d_bytes / t_bytes) * 100))) if t_bytes > 0 else 0
                    sample_label = f"{lbl} ({pct}%)" if t_bytes > 0 else lbl

            frac = min(1.0, max(0.0, (completed + partial_sum) / total_q))
            done_units = int(round(frac * 1000))

            if waiting_note:
                summary = f"Очередь: {completed} / {total_q} · {waiting_note}"
            elif active_count > 1:
                summary = f"Очередь: {completed} / {total_q} (потоков: {active_count}) · {sample_label}"
            elif sample_label:
                summary = f"Очередь: {completed} / {total_q} · {sample_label}"
            else:
                summary = f"Очередь: {completed} / {total_q}"

        self._emit_progress(summary, done_units, 1000)

    def _emit_transfer_progress(
        self,
        rel_path: str,
        label: str,
        done: int,
        total: int,
        status_note: Optional[str] = None,
    ) -> None:
        with self._queue_lock:
            in_queue = self._queue_state is not None
            if in_queue:
                self._queue_state["active"][rel_path] = (label, done, total, status_note)
        if in_queue:
            if status_note:
                self._emit_status(status_note)
            self._emit_queue_snapshot()
        else:
            if status_note:
                self._emit_status(status_note)
                self._emit_progress(f"{label} · {status_note}", done, total)
            else:
                self._emit_progress(label, done, total)

    def to_rel_path(self, path: Path) -> str:
        try:
            rel = path.resolve().relative_to(self.local_root)
            text = str(rel).replace("\\", "/")
            return "" if text == "." else normalize_rel_path(text)
        except Exception:
            return ""

    # ---------- Подключение / Временное отсоединение ----------

    def connect(
        self,
        password: str,
        *,
        start_background: bool = True,
        run_initial_sync: bool = True,
    ) -> SyncReport:
        """Подключает диск, сверяет состояние без повторного скачивания и запускает синк."""
        if not password:
            raise ValueError("Введите мастер-пароль для подключения.")

        self._cancel_event.clear()
        self._stop_event.clear()
        self._decrypt_failed.clear()
        self.local_root.mkdir(parents=True, exist_ok=True)

        self._emit_status("Подключение к ModalCloud...")
        auth_state = self.client.unlock(password)
        self._master_password = password

        prev_salt = self.db.get_meta("vault_salt")
        current_salt = self.client.salt_b64 or auth_state.get("salt")
        if prev_salt and current_salt and prev_salt != current_salt:
            prev_info = auth_state.get("prev") or {}
            if prev_info.get("salt") == prev_salt:
                self.log("Обнаружена смена мастер-пароля (новая эпоха ключа). Снимок синхронизации сохранён.")
            else:
                self.log("Внимание: соль хранилища изменилась. Сверяю существующие файлы без лишней перезаписи.")
        if current_salt:
            self.db.set_meta("vault_salt", current_salt)
        if self.client.key_id:
            self.db.set_meta("vault_key_id", self.client.key_id)

        if self._enable_cfapi:
            try:
                cf_root = CloudFilesSyncRoot(
                    self.local_root,
                    fetch_cb=self._fetch_for_cfapi,
                    sync_root_id=self.profile.profile_id,
                    log_cb=self.log,
                    hydrated_cb=self._on_cfapi_hydrated,
                    is_locked_cb=self._is_rel_locked,
                )
                cf_root.connect()
                self._cf_root = cf_root
            except Exception as exc:
                self._cf_root = None
                self.log(f"Cloud Files API не активирован (используется базовый режим): {exc}")

        if self.profile.drive_letter:
            ok, letter_or_err = mount_drive_letter(self.local_root, self.profile.drive_letter)
            if ok:
                self.mounted_drive = letter_or_err
                self.log(f"Диск подключён в Проводнике Windows как {letter_or_err}\\")
            else:
                self.log(f"Не удалось подключить букву диска {self.profile.drive_letter}: {letter_or_err}")

        self._connected = True
        self.profile.status = "connected"
        self.profile.last_connected_at = int(time.time())
        self.profile_store.upsert_profile(self.profile, set_active=False)

        report = SyncReport()
        if run_initial_sync:
            report = self.sync_once()

        if start_background:
            self._start_watcher()
            self._start_bg_loop()

        return report

    def detach(self) -> None:
        """Временно отсоединяет диск от ПК, сохраняя все файлы на Modal и БД снимка локально.

        При последующем вызове connect() неизменившиеся файлы не будут скачиваться заново.
        """
        self._emit_status("Отсоединение диска...")
        self._cancel_event.set()
        self._stop_event.set()
        self._wake_event.set()

        with self._debounce_lock:
            if self._debounce_timer is not None:
                self._debounce_timer.cancel()
                self._debounce_timer = None

        self._stop_watcher()
        if self._bg_thread and self._bg_thread.is_alive() and threading.current_thread() is not self._bg_thread:
            self._bg_thread.join(timeout=5.0)
        self._bg_thread = None

        with self._sync_lock:
            self._connected = False
            with self._pending_moves_lock:
                self._pending_moves.clear()
            if self._cf_root is not None:
                self._cf_root.disconnect()
                self._cf_root = None
            self._master_password = None
            with self._pending_lock_pw_lock:
                self._pending_lock_passwords.clear()
                self._session_lock_passwords.clear()
            self.client.clear_credentials()

            if self.mounted_drive:
                unmount_drive_letter(self.mounted_drive)
                self.log(f"Буква диска {self.mounted_drive}\\ отключена от Проводника.")
                self.mounted_drive = ""

            now = int(time.time())
            self.db.set_meta("detached_at", str(now))
            self.profile.status = "detached"
            self.profile.last_detached_at = now
            if self.profile.clear_saved_password_on_detach:
                self.profile.saved_password_dpapi = ""
            self.profile_store.upsert_profile(self.profile, set_active=False)

        self.log("Диск временно отсоединён. Файлы на Modal и локальная папка сохранены.")
        self._emit_status("Отсоединён (файлы сохранены на Modal)")

    def close(self) -> None:
        """Полное завершение работы клиента без потери состояния."""
        if self._connected:
            self.detach()
        else:
            self._stop_watcher()
        self.client.close()
        self.db.close()

    # ---------- Watchdog и фоновый цикл ----------

    def _start_watcher(self) -> None:
        if self._observer is not None:
            return
        self.local_root.mkdir(parents=True, exist_ok=True)
        observer = Observer()
        observer.schedule(_LocalFolderHandler(self), str(self.local_root), recursive=True)
        observer.daemon = True
        observer.start()
        self._observer = observer

    def _stop_watcher(self) -> None:
        if self._observer is not None:
            try:
                self._observer.stop()
                self._observer.join(timeout=3.0)
            except Exception:
                pass
            self._observer = None

    def schedule_debounced_sync(self, delay: float = 1.2) -> None:
        if not self._connected or self._stop_event.is_set():
            return
        with self._debounce_lock:
            if self._debounce_timer is not None:
                self._debounce_timer.cancel()
            timer = threading.Timer(delay, self._wake_event.set)
            timer.daemon = True
            timer.start()
            self._debounce_timer = timer

    def _start_bg_loop(self) -> None:
        if self._bg_thread is not None and self._bg_thread.is_alive():
            return

        def worker() -> None:
            while not self._stop_event.is_set():
                interval = max(3, int(self.profile.poll_interval_sec or 15))
                if self.profile.poll_interval_sec <= 0:
                    self._wake_event.wait()
                else:
                    self._wake_event.wait(timeout=interval)
                self._wake_event.clear()
                if self._stop_event.is_set() or not self._connected:
                    break
                try:
                    self.sync_once()
                except CancelledError:
                    if self._stop_event.is_set() or not self._connected:
                        break
                    self.log("Передача файлов принудительно остановлена пользователем.")
                    self._emit_status("Передача остановлена (диск подключён)")
                    self._cancel_event.clear()
                except Exception as exc:
                    self.log(f"Ошибка фоновой синхронизации: {exc}")
                    self._emit_status(f"Ошибка: {exc}")

        self._bg_thread = threading.Thread(target=worker, name="ModalCloudSyncLoop", daemon=True)
        self._bg_thread.start()

    def trigger_sync(self) -> None:
        """Немедленно будит фоновую синхронизацию."""
        self._wake_event.set()

    def record_local_move(self, src_rel: str, dest_rel: str, is_dir: bool) -> None:
        """Регистрирует локальное переименование/перемещение от watchdog."""
        src = normalize_rel_path(src_rel)
        dst = normalize_rel_path(dest_rel)
        if not src or not dst or src == dst:
            return
        with self._pending_moves_lock:
            for idx in range(len(self._pending_moves) - 1, -1, -1):
                p_src, p_dst, p_is_dir = self._pending_moves[idx]
                if p_dst == src and p_is_dir == is_dir:
                    if p_src == dst:
                        self._pending_moves.pop(idx)
                    else:
                        self._pending_moves[idx] = (p_src, dst, p_is_dir)
                    return
            self._pending_moves.append((src, dst, is_dir))

    def _drain_pending_moves(self) -> list[tuple[str, str, bool]]:
        with self._pending_moves_lock:
            if not self._pending_moves:
                return []
            moves = list(self._pending_moves)
            self._pending_moves.clear()
            return moves

    def clear_decrypt_cache(self) -> None:
        """Сбрасывает кэш файлов, которые ранее не удалось расшифровать."""
        self._decrypt_failed.clear()

    def _is_rel_locked(self, rel_path: str) -> bool:
        """Возвращает True, если файл защищён отдельным паролем (cloud_locked)."""
        norm = normalize_rel_path(rel_path)
        rec = self.db.get_item(norm)
        if rec and rec.state == "cloud_locked":
            return True
        return resolve_effective_policy(norm, self.db.get_policies()) == "cloud_locked"

    def _fetch_for_cfapi(self, rel_path: str) -> bytes:
        """Скачивает и расшифровывает файл по требованию Windows Cloud Files API."""
        if not self._master_password:
            raise RuntimeError("Мастер-пароль отсутствует (диск отсоединён).")
        norm = normalize_rel_path(rel_path)
        rec = self.db.get_item(norm)
        eff_pol = resolve_effective_policy(norm, self.db.get_policies())
        if rec is None:
            # Если файл открыли сразу после переименования, до завершения sync_once,
            # ищем его исходный путь среди ожидающих перемещений.
            with self._pending_moves_lock:
                cand = norm
                for src_rel, dst_rel, is_dir in reversed(self._pending_moves):
                    if not is_dir and cand == dst_rel:
                        cand = src_rel
                    elif is_dir and cand.startswith(f"{dst_rel}/"):
                        cand = f"{src_rel}/{cand[len(dst_rel) + 1 :]}"
            if cand != norm:
                rec = self.db.get_item(cand)
        cloud_path = (rec.cloud_path if rec and rec.cloud_path else None) or predict_cloud_path(norm, self.profile.cloud_base)

        if (rec and rec.state == "cloud_locked") or eff_pol == "cloud_locked":
            now = time.monotonic()
            parent_dir = norm.rsplit("/", 1)[0] if "/" in norm else ""
            last_cancel = self._cancelled_locked_fetch.get(norm, 0.0)
            last_dir_cancel = self._cancelled_locked_fetch_dirs.get(parent_dir, 0.0)
            if now - last_cancel < 3.0 or now - last_dir_cancel < 5.0:
                raise PermissionError("Ввод пароля отменён.")
            if self.on_locked_password_prompt:
                raw: Optional[bytes] = None
                err_msg = ""
                while True:
                    pw = self.on_locked_password_prompt(norm, err_msg)
                    if not pw:
                        cancel_ts = time.monotonic()
                        self._cancelled_locked_fetch[norm] = cancel_ts
                        self._cancelled_locked_fetch_dirs[parent_dir] = cancel_ts
                        raise PermissionError("Ввод пароля отменён.")
                    if raw is None:
                        self.log(f"Подгрузка защищённого файла: {norm}")
                        raw = self.client.download_container(cloud_path, cancel_event=self._cancel_event)
                    try:
                        decrypted = decrypt_container(raw, pw)
                        self._schedule_locked_re_dehydrate(
                            norm,
                            len(decrypted.data),
                            rec.cloud_modified if rec else None,
                        )
                        return decrypted.data
                    except ValueError:
                        err_msg = "Неверный пароль. Попробуйте ещё раз."
            if self.on_locked_access:
                cb = self.on_locked_access
                threading.Thread(target=lambda: cb(norm), daemon=True).start()
            raise PermissionError("Файл защищён отдельным паролем. Введите пароль в ModalCloud Drive.")

        self.log(f"Подгрузка по запросу: {norm}")
        raw = self.client.download_container(cloud_path, cancel_event=self._cancel_event)
        decrypted = decrypt_container(raw, self._master_password)
        return decrypted.data

    def _schedule_locked_re_dehydrate(
        self,
        rel_path: str,
        plain_size: int,
        modified: Optional[int],
        retries_left: int = 6,
    ) -> None:
        """Через несколько секунд возвращает временно открытый файл в состояние заблокированного placeholder."""
        def _re_lock() -> None:
            if not self._connected or self._cf_root is None:
                return
            try:
                rec = self.db.get_item(rel_path)
                pol = resolve_effective_policy(rel_path, self.db.get_policies())
                if (rec and rec.state == "cloud_locked") or pol == "cloud_locked":
                    self._ensure_locked_placeholder(
                        rel_path,
                        plain_size=plain_size,
                        modified=modified,
                    )
                    self.log(f"Файл снова закрыт (0 Б на диске): {rel_path}")
            except OSError:
                if retries_left > 0:
                    self._schedule_locked_re_dehydrate(
                        rel_path,
                        plain_size,
                        modified,
                        retries_left=retries_left - 1,
                    )
            except Exception:
                pass

        t = threading.Timer(8.0, _re_lock)
        t.daemon = True
        t.start()

    def _on_cfapi_hydrated(self, rel_path: str, plain_size: int) -> None:
        norm = normalize_rel_path(rel_path)
        self.suppression.suppress(norm)
        rec = self.db.get_item(norm)
        if rec and rec.local_size != plain_size:
            rec.local_size = plain_size
            self.db.upsert_item(rec)

    # ---------- Сканирование локальной папки ----------

    def scan_local(self) -> tuple[dict[str, LocalEntry], dict[str, LocalEntry]]:
        """Возвращает (folders, files) локальной папки."""
        folders: dict[str, LocalEntry] = {}
        files: dict[str, LocalEntry] = {}
        if not self.local_root.exists():
            return folders, files

        for dirpath, dirnames, filenames in os.walk(self.local_root):
            dirnames[:] = [d for d in dirnames if not is_ignored_name(d)]
            base_path = Path(dirpath)
            if base_path != self.local_root:
                rel = self.to_rel_path(base_path)
                if rel and rel not in folders:
                    try:
                        st = base_path.stat()
                        folders[rel] = LocalEntry(rel_path=rel, is_dir=True, mtime_ns=st.st_mtime_ns)
                    except OSError:
                        pass

            # Регистрируем дочерние папки заранее: если папка заблокирована ACL,
            # os.walk не сможет зайти внутрь, но сама папка должна остаться в списке.
            for d in dirnames:
                dpath = base_path / d
                drel = self.to_rel_path(dpath)
                if drel and drel not in folders:
                    try:
                        st = dpath.stat()
                        folders[drel] = LocalEntry(rel_path=drel, is_dir=True, mtime_ns=st.st_mtime_ns)
                    except OSError:
                        pass

            for fname in filenames:
                if is_ignored_name(fname):
                    continue
                fpath = base_path / fname
                rel = self.to_rel_path(fpath)
                if not rel:
                    continue
                try:
                    st = fpath.stat()
                except OSError:
                    continue
                dehydrated = is_dehydrated_placeholder(fpath) if self._enable_cfapi else False
                placeholder = dehydrated or (is_placeholder(fpath) if self._enable_cfapi else False)
                on_disk = 0 if dehydrated else (get_on_disk_size(fpath) if placeholder else st.st_size)
                files[rel] = LocalEntry(
                    rel_path=rel,
                    is_dir=False,
                    size=st.st_size,
                    mtime_ns=st.st_mtime_ns,
                    is_placeholder=placeholder,
                    is_dehydrated=dehydrated,
                    on_disk_size=on_disk,
                )

        return folders, files

    # ---------- Вспомогательные операции с файлами ----------

    def _cloud_path_for(self, rel_path: str, base_rec: Optional[SyncItemRecord] = None) -> str:
        if base_rec and base_rec.cloud_path:
            return base_rec.cloud_path
        return predict_cloud_path(rel_path, self.profile.cloud_base)

    def _cloud_rel_for(self, full_cloud_path: str) -> str:
        base = normalize_rel_path(self.profile.cloud_base)
        clean = full_cloud_path.strip("/")
        if base and clean.startswith(f"{base}/"):
            return clean[len(base) + 1 :]
        return clean

    def _local_changed(self, local: LocalEntry, base: Optional[SyncItemRecord]) -> tuple[bool, Optional[str]]:
        """Проверяет, изменился ли локальный файл по сравнению с Base.

        Если размер совпал, а изменился только mtime_ns (например, после
        переноса/переподключения), перепроверяем по SHA-256 — это предотвращает
        лишнюю передачу файлов.
        """
        if base is None or base.state != "synced":
            return True, None
        if base.local_size is None or local.size != base.local_size:
            return True, None
        if base.local_mtime_ns is not None and local.mtime_ns == base.local_mtime_ns:
            return False, base.local_sha256

        sha = compute_file_sha256(self.local_root / local.rel_path)
        if base.local_sha256 and sha == base.local_sha256:
            # Файл не менялся — актуализируем только mtime_ns в базе.
            base.local_mtime_ns = local.mtime_ns
            self.db.upsert_item(base)
            return False, sha
        return True, sha

    def _remote_changed(self, remote: RemoteFile, base: Optional[SyncItemRecord]) -> bool:
        if base is None or base.state != "synced":
            return True
        return remote.size != base.cloud_size or remote.modified != base.cloud_modified

    def set_session_lock_password(self, rel_path: str, password: str) -> None:
        """Запоминает пароль защищённой папки в памяти на время текущей подключённой сессии."""
        norm = normalize_rel_path(rel_path)
        with self._pending_lock_pw_lock:
            if password:
                self._session_lock_passwords[norm] = password
            else:
                self._session_lock_passwords.pop(norm, None)

    def _find_pending_lock_password(self, rel_path: str) -> Optional[str]:
        """Ищет пароль шифрования для пути или его родительских папок в памяти."""
        norm = normalize_rel_path(rel_path)
        with self._pending_lock_pw_lock:
            for store in (self._pending_lock_passwords, self._session_lock_passwords):
                cur = norm
                while cur:
                    if cur in store:
                        return store[cur]
                    if "/" not in cur:
                        break
                    cur = cur.rsplit("/", 1)[0]
                if "" in store:
                    return store[""]
            return None

    def _upload_container_bytes(
        self,
        rel_path: str,
        container: bytes,
    ) -> tuple[str, str, int, int]:
        """Загружает готовый зашифрованный контейнер и возвращает (cloud_path, cloud_rel, size, modified)."""
        rel_dir = rel_path.rsplit("/", 1)[0] if "/" in rel_path else ""
        filename = rel_path.split("/")[-1]
        container_name = container_name_for(filename)

        last_done = [0]
        self._emit_transfer_progress(rel_path, f"Загрузка: {rel_path}", 0, len(container))

        def _on_up_progress(done: int, total: int) -> None:
            last_done[0] = done
            self._emit_transfer_progress(rel_path, f"Загрузка: {rel_path}", done, total)

        res = self.client.upload_container(
            container,
            container_name,
            folder=normalize_rel_path(self.profile.cloud_base),
            rel_dir=rel_dir,
            progress_cb=_on_up_progress,
            cancel_event=self._cancel_event,
            status_cb=lambda msg: self._emit_transfer_progress(
                rel_path, f"Загрузка: {rel_path}", last_done[0], len(container), status_note=msg
            ),
        )

        cloud_path = str(res.get("path") or predict_cloud_path(rel_path, self.profile.cloud_base))
        cloud_rel = self._cloud_rel_for(cloud_path)
        cloud_size = int(res.get("size") or len(container))

        # Уточняем точный серверный modified для корректного сопоставления при переподключении.
        parent_cloud = cloud_path.rsplit("/", 1)[0] if "/" in cloud_path else ""
        cloud_modified = int(time.time())
        try:
            listing = self.client.list_dir(parent_cloud)
            for item in listing.get("files") or []:
                if item.get("path") == cloud_path:
                    cloud_modified = int(item.get("modified") or cloud_modified)
                    cloud_size = int(item.get("size") or cloud_size)
                    break
        except Exception:
            pass

        return cloud_path, cloud_rel, cloud_size, cloud_modified

    def _upload_file(self, rel_path: str, local: LocalEntry, known_sha: Optional[str] = None) -> SyncItemRecord:
        if not self._master_password:
            raise RuntimeError("Мастер-пароль отсутствует (диск отсоединён).")

        fpath = self.local_root / rel_path
        plaintext = fpath.read_bytes()
        sha = known_sha or compute_bytes_sha256(plaintext)
        st = fpath.stat()

        filename = rel_path.split("/")[-1]
        container = encrypt_bytes(
            plaintext,
            self._master_password,
            original_name=filename,
            scope="master",
            epoch=self.client.key_id,
        )

        cloud_path, cloud_rel, cloud_size, cloud_modified = self._upload_container_bytes(rel_path, container)

        rec = SyncItemRecord(
            rel_path=rel_path,
            cloud_path=cloud_path,
            cloud_rel_path=cloud_rel,
            local_size=st.st_size,
            local_mtime_ns=st.st_mtime_ns,
            local_sha256=sha,
            cloud_size=cloud_size,
            cloud_modified=cloud_modified,
            state="synced",
            updated_at=int(time.time()),
        )
        self.db.upsert_item(rec)
        return rec

    def _upload_locked_bytes(
        self,
        rel_path: str,
        plaintext: bytes,
        lock_password: str,
        *,
        local_size: Optional[int] = None,
    ) -> SyncItemRecord:
        """Шифрует файл отдельным паролем (scope='file') и загружает в облако."""
        if not lock_password:
            raise ValueError("Введите пароль для защиты файла.")

        filename = rel_path.split("/")[-1]
        container = encrypt_bytes(
            plaintext,
            lock_password,
            original_name=filename,
            scope="file",
            epoch=None,
        )
        cloud_path, cloud_rel, cloud_size, cloud_modified = self._upload_container_bytes(rel_path, container)

        rec = SyncItemRecord(
            rel_path=rel_path,
            cloud_path=cloud_path,
            cloud_rel_path=cloud_rel,
            local_size=local_size if local_size is not None else len(plaintext),
            local_mtime_ns=None,
            local_sha256=None,
            cloud_size=cloud_size,
            cloud_modified=cloud_modified,
            state="cloud_locked",
            updated_at=int(time.time()),
        )
        self.db.upsert_item(rec)
        return rec

    def _download_file(self, remote: RemoteFile, target_rel_path: Optional[str] = None) -> SyncItemRecord:
        if not self._master_password:
            raise RuntimeError("Мастер-пароль отсутствует (диск отсоединён).")

        cloud_rel = self._cloud_rel_for(remote.path)
        sig = (int(remote.size), int(remote.modified))
        if self._decrypt_failed.get(remote.path) == sig:
            raise _DecryptSkippedError(f"{cloud_rel}: пропущен (ошибка расшифровки)")

        self._emit_progress(f"Скачивание: {cloud_rel}", 0, remote.size)
        raw = self.client.download_container(
            remote.path,
            progress_cb=lambda done, total: self._emit_progress(f"Скачивание: {cloud_rel}", done, total),
            cancel_event=self._cancel_event,
        )
        try:
            decrypted = decrypt_container(raw, self._master_password)
        except ValueError as exc:
            self._decrypt_failed[remote.path] = sig
            raise ValueError(
                f"{exc} (Файл в облаке зашифрован другим паролем или повреждён; повторное скачивание отключено до изменения файла.)"
            ) from exc

        if target_rel_path:
            rel_path = normalize_rel_path(target_rel_path)
        else:
            parent = cloud_rel.rsplit("/", 1)[0] if "/" in cloud_rel else ""
            if decrypted.is_folder and decrypted.name and not decrypted.name.lower().endswith(".zip"):
                fname = f"{decrypted.name}.zip"
            else:
                fname = decrypted.name or safe_windows_filename(strip_container_suffix(remote.name))
            rel_path = f"{parent}/{fname}" if parent else fname

        dest = self.local_root / rel_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        self.suppression.suppress(rel_path)
        tmp = dest.with_name(f".modalcloud_tmp_{os.getpid()}_{int(time.time() * 1000)}")
        try:
            tmp.write_bytes(decrypted.data)
            os.replace(tmp, dest)
        finally:
            if tmp.exists():
                tmp.unlink(missing_ok=True)

        self.suppression.suppress(rel_path)
        st = dest.stat()
        sha = compute_bytes_sha256(decrypted.data)

        rec = SyncItemRecord(
            rel_path=rel_path,
            cloud_path=remote.path,
            cloud_rel_path=cloud_rel,
            local_size=st.st_size,
            local_mtime_ns=st.st_mtime_ns,
            local_sha256=sha,
            cloud_size=remote.size,
            cloud_modified=remote.modified,
            state="synced",
            updated_at=int(time.time()),
        )
        self.db.upsert_item(rec)
        return rec

    def _delete_local_path(self, rel_path: str, is_dir: bool = False) -> None:
        target = self.local_root / rel_path
        if not target.exists():
            return
        self.suppression.suppress(rel_path)
        if self.profile.trash_on_local_delete:
            if move_to_windows_recycle_bin(target):
                return
        if is_dir:
            shutil.rmtree(target, ignore_errors=False)
        else:
            target.unlink(missing_ok=True)

    def _unlink_local_file_permanent(self, rel_path: str) -> None:
        """Удаляет локальный файл без помещения в Корзину Windows (для защиты открытых данных)."""
        target = self.local_root / rel_path
        if not target.exists():
            return
        self.suppression.suppress(rel_path)
        if target.is_dir():
            shutil.rmtree(target, ignore_errors=False)
        else:
            target.unlink(missing_ok=True)

    def _unlock_parent_chain(self, rel_path: str) -> None:
        """Снимает блокировку ACL с родительских каталогов для служебной записи."""
        parts = normalize_rel_path(rel_path).split("/")[:-1]
        cur = self.local_root
        for part in parts:
            cur = cur / part
            if cur.exists() and is_local_path_locked(cur):
                unlock_local_path(cur)

    def _unlock_and_delete_local(self, rel_path: str, *, is_dir: bool = False) -> None:
        """Снимает блокировку ACL и удаляет локальную заглушку/папку (без Корзины)."""
        with self._acl_lock:
            self._unlock_parent_chain(rel_path)
            target = self.local_root / rel_path
            if not target.exists():
                return
            self.suppression.suppress(rel_path)
            if is_dir or target.is_dir():
                for root_dir, dirs, files in os.walk(target, topdown=True):
                    rp = Path(root_dir)
                    unlock_local_path(rp)
                    for d in dirs:
                        unlock_local_path(rp / d)
                    for f in files:
                        unlock_local_path(rp / f)
                unlock_local_path(target)
                shutil.rmtree(target, ignore_errors=True)
            else:
                unlock_local_path(target)
                target.unlink(missing_ok=True)

    def _ensure_locked_placeholder(
        self,
        rel_path: str,
        *,
        plain_size: Optional[int] = None,
        modified: Optional[int] = None,
    ) -> Path:
        """Создаёт/обновляет видимую 0-байтную заглушку без открытых данных и блокирует её ACL."""
        with self._acl_lock:
            self._unlock_parent_chain(rel_path)
            fpath = self.local_root / rel_path
            fpath.parent.mkdir(parents=True, exist_ok=True)
            if fpath.exists():
                unlock_local_path(fpath)
            if self._cf_root is not None:
                if fpath.exists():
                    if not is_dehydrated_placeholder(fpath):
                        self.suppression.suppress(rel_path)
                        self._cf_root.dehydrate_file(rel_path, file_identity=rel_path)
                    elif plain_size is not None or modified is not None:
                        try:
                            self.suppression.suppress(rel_path)
                            self._cf_root.update_placeholder_metadata(
                                rel_path,
                                max(0, int(plain_size or 0)),
                                int(modified or time.time()) * 1_000_000_000,
                                dehydrate=True,
                            )
                        except Exception:
                            pass
                else:
                    self.suppression.suppress(rel_path)
                    self._cf_root.create_placeholder(
                        rel_path,
                        file_size=max(0, int(plain_size or 0)),
                        mtime_ns=int(modified or time.time()) * 1_000_000_000,
                    )
            else:
                need_write = not fpath.exists()
                if not need_write:
                    try:
                        need_write = fpath.stat().st_size != 0
                    except OSError:
                        need_write = True
                if need_write:
                    self.suppression.suppress(rel_path)
                    fpath.write_bytes(b"")
            lock_local_path(fpath, allow_cfapi_fetch=(self._cf_root is not None))
            return fpath

    def _prune_empty_local_parents(self, rel_path: str, policies: dict) -> None:
        """Удаляет пустые локальные каталоги вверх, если они под политикой cloud_only (без CFAPI)."""
        parts = normalize_rel_path(rel_path).split("/")[:-1]
        while parts:
            dir_rel = "/".join(parts)
            pol = resolve_effective_policy(dir_rel, policies)
            if pol != "cloud_only":
                break
            if has_child_policy(dir_rel, policies, {"both", "local_only"}):
                break
            dir_path = self.local_root / dir_rel
            if dir_path.is_dir():
                try:
                    entries = [p for p in dir_path.iterdir() if not is_ignored_name(p.name)]
                    if not entries:
                        self.suppression.suppress(dir_rel)
                        shutil.rmtree(dir_path, ignore_errors=True)
                except OSError:
                    break
            parts.pop()

    # ---------- Основной цикл 3-Way Sync ----------

    def sync_once(self) -> SyncReport:
        """Выполняет полный проход трёхсторонней синхронизации."""
        if not self._connected:
            raise RuntimeError("Диск не подключён.")

        with self._sync_lock:
            if self._stop_event.is_set():
                raise CancelledError("Синхронизация остановлена.")
            self._cancel_event.clear()
            self._is_transferring = True
            try:
                return self._sync_once_locked()
            finally:
                self._is_transferring = False

    def _sync_once_locked(self) -> SyncReport:
            report = SyncReport()
            self._emit_status("Сверка файлов...")

            policies = self.db.get_policies()
            base_items = self.db.get_all_items()
            base_folders = self.db.get_all_folders()
            local_folders, local_files = self.scan_local()
            remote_folders, remote_files = self.client.list_remote_tree(self.profile.cloud_base)

            # -------- 0. Переименования и перемещения (без перезагрузки файлов) --------
            if self._apply_local_moves(
                policies=policies,
                base_folders=base_folders,
                base_items=base_items,
                local_folders=local_folders,
                local_files=local_files,
                remote_folders=remote_folders,
                remote_files=remote_files,
                report=report,
            ):
                policies = self.db.get_policies()
                base_items = self.db.get_all_items()
                base_folders = self.db.get_all_folders()

            # Индексы для быстрого поиска по cloud_rel_path.
            base_by_cloud_rel: dict[str, SyncItemRecord] = {
                rec.cloud_rel_path: rec
                for rec in base_items.values()
                if rec.cloud_rel_path
            }
            cloud_rel_to_rel: dict[str, str] = {}
            for rec in base_items.values():
                if rec.cloud_rel_path:
                    cloud_rel_to_rel[rec.cloud_rel_path] = rec.rel_path

            # Если локальный файл уже существует и предсказывает этот cloud_rel — связываем заранее.
            predicted_to_local: dict[str, str] = {}
            for l_rel in local_files:
                c_rel = self._cloud_rel_for(predict_cloud_path(l_rel, self.profile.cloud_base))
                predicted_to_local[c_rel] = l_rel

            for c_rel in remote_files:
                if c_rel not in cloud_rel_to_rel:
                    if c_rel in predicted_to_local:
                        cloud_rel_to_rel[c_rel] = predicted_to_local[c_rel]
                    else:
                        cloud_rel_to_rel[c_rel] = strip_container_suffix(c_rel)

            # -------- 1. Синхронизация папок --------
            self._sync_folders(
                policies=policies,
                base_folders=base_folders,
                local_folders=local_folders,
                remote_folders=remote_folders,
                report=report,
            )

            # -------- 2. Синхронизация файлов --------
            all_rel_paths = set(base_items.keys()) | set(local_files.keys()) | set(cloud_rel_to_rel.values())
            rel_to_remote: dict[str, RemoteFile] = {}
            for c_rel, r_file in remote_files.items():
                mapped_rel = cloud_rel_to_rel.get(c_rel) or strip_container_suffix(c_rel)
                rel_to_remote[mapped_rel] = r_file

            ordered_paths = sorted(all_rel_paths)
            total_items = len(ordered_paths)
            report_lock = threading.Lock()

            if total_items > 0:
                with self._queue_lock:
                    self._queue_state = {"total": total_items, "completed": 0, "active": {}}
                self._emit_queue_snapshot()

            def _process_one(rel_path: str) -> None:
                if self._cancel_event.is_set():
                    raise CancelledError("Синхронизация прервана отсоединением диска.")

                base = base_items.get(rel_path)
                local = local_files.get(rel_path)
                remote = rel_to_remote.get(rel_path)
                if remote is None and base and base.cloud_rel_path:
                    remote = remote_files.get(base.cloud_rel_path)

                policy = resolve_effective_policy(rel_path, policies)
                sub_report = SyncReport()
                try:
                    self._reconcile_file(
                        rel_path=rel_path,
                        policy=policy,
                        base=base,
                        local=local,
                        remote=remote,
                        policies=policies,
                        report=sub_report,
                    )
                except CancelledError:
                    raise
                except _DecryptSkippedError:
                    pass
                except Exception as exc:
                    err_msg = f"{rel_path}: {exc}"
                    sub_report.errors.append(err_msg)
                    self.log(f"Ошибка файла {err_msg}")
                finally:
                    with report_lock:
                        report.merge(sub_report)
                    with self._queue_lock:
                        if self._queue_state is not None:
                            self._queue_state["active"].pop(rel_path, None)
                            self._queue_state["completed"] += 1
                    self._emit_queue_snapshot()

            try:
                worker_count = min(self.max_workers, max(1, total_items))
                if worker_count <= 1 or total_items <= 1:
                    for rel_path in ordered_paths:
                        _process_one(rel_path)
                else:
                    with ThreadPoolExecutor(max_workers=worker_count, thread_name_prefix="mc-sync") as pool:
                        futures = [pool.submit(_process_one, rp) for rp in ordered_paths]
                        for fut in as_completed(futures):
                            try:
                                fut.result()
                            except CancelledError:
                                for f in futures:
                                    f.cancel()
                                raise
            finally:
                with self._queue_lock:
                    self._queue_state = None

            # Чистим пустые папки в cloud_only (только если placeholders отключены).
            # Папки в cloud_locked остаются видимыми на диске и блокируются ACL снизу вверх.
            for f_rel in sorted(list(local_folders.keys()), key=lambda s: s.count("/"), reverse=True):
                pol = resolve_effective_policy(f_rel, policies)
                if pol == "cloud_only" and self._cf_root is None:
                    if not has_child_policy(f_rel, policies, {"both", "local_only"}):
                        self._prune_empty_local_parents(f"{f_rel}/_", policies)

            # Папки в cloud_locked всегда остаются открытыми для входа и просмотра списка файлов;
            # если ранее на папку был поставлен ACL-замок — снимаем его.
            all_known_folders = set(local_folders.keys()) | {
                fr.rel_path for fr in self.db.get_all_folders().values()
            }
            for f_rel in sorted(all_known_folders, key=lambda s: s.count("/"), reverse=True):
                dir_path = self.local_root / f_rel
                if dir_path.is_dir() and is_local_path_locked(dir_path):
                    unlock_local_path(dir_path)

            self.db.set_meta("last_sync_at", str(int(time.time())))
            self.last_report = report
            self._emit_progress("", 0, 0)
            self._emit_status("Подключён — всё актуально" if not report.errors else f"Синхронизировано с ошибками ({len(report.errors)})")

            if self.on_sync_done:
                try:
                    self.on_sync_done(report)
                except Exception:
                    pass
            return report

    @staticmethod
    def _replace_prefix(path: str, old_prefix: str, new_prefix: str) -> str:
        norm = path.strip("/")
        old_p = old_prefix.strip("/")
        new_p = new_prefix.strip("/")
        if norm == old_p:
            return new_p
        if norm.startswith(f"{old_p}/"):
            tail = norm[len(old_p) + 1 :]
            return f"{new_p}/{tail}" if new_p else tail
        return norm

    def _ensure_remote_parent_dirs(
        self,
        parent_cloud_path: str,
        remote_folders: dict[str, RemoteFolder],
    ) -> None:
        """Создаёт недостающие родительские каталоги на сервере перед /api/move."""
        clean_parent = parent_cloud_path.strip("/")
        if not clean_parent:
            return
        base_clean = normalize_rel_path(self.profile.cloud_base)
        if base_clean and clean_parent == base_clean:
            return
        parent_rel = self._cloud_rel_for(clean_parent)
        if not parent_rel or parent_rel in remote_folders:
            return

        parts = parent_rel.split("/")
        cur_rel = ""
        for part in parts:
            cur_rel = f"{cur_rel}/{part}" if cur_rel else part
            if cur_rel not in remote_folders:
                full_c = f"{base_clean}/{cur_rel}" if base_clean else cur_rel
                self.client.create_folder(full_c)
                remote_folders[cur_rel] = RemoteFolder(path=full_c, name=part, modified=int(time.time()))

    def _remote_rename_or_move(
        self,
        old_cloud_path: str,
        new_cloud_path: str,
        remote_folders: dict[str, RemoteFolder],
    ) -> str:
        """Выполняет серверный /api/rename или /api/move и возвращает фактический облачный путь."""
        old_clean = old_cloud_path.strip("/")
        new_clean = new_cloud_path.strip("/")
        if old_clean == new_clean:
            return old_clean

        old_parent, _ = old_clean.rsplit("/", 1) if "/" in old_clean else ("", old_clean)
        new_parent, new_name = new_clean.rsplit("/", 1) if "/" in new_clean else ("", new_clean)

        if old_parent == new_parent:
            res = self.client.rename_item(old_clean, new_name)
            return str(res.get("path") or new_clean).strip("/")

        self._ensure_remote_parent_dirs(new_parent, remote_folders)
        res = self.client.move_item(old_clean, new_parent, new_name=new_name)
        return str(res.get("destination") or new_clean).strip("/")

    def _refresh_cfapi_identities(self, rel_paths: list[str], local_files: dict[str, LocalEntry]) -> None:
        """Обновляет FileIdentity у переименованных CFAPI placeholder-ов (best-effort)."""
        if self._cf_root is None:
            return
        for rp in rel_paths:
            le = local_files.get(rp)
            if not le or not le.is_placeholder:
                continue
            try:
                self.suppression.suppress(rp)
                self._cf_root.update_placeholder_metadata(
                    rp,
                    le.size,
                    le.mtime_ns,
                    dehydrate=le.is_dehydrated,
                )
            except Exception:
                pass

    def _apply_single_folder_move(
        self,
        old_rel: str,
        new_rel: str,
        *,
        base_folders: dict[str, SyncFolderRecord],
        base_items: dict[str, SyncItemRecord],
        local_folders: dict[str, LocalEntry],
        local_files: dict[str, LocalEntry],
        remote_folders: dict[str, RemoteFolder],
        remote_files: dict[str, RemoteFile],
        report: SyncReport,
    ) -> bool:
        if not old_rel or not new_rel or old_rel == new_rel:
            return False
        if old_rel in local_folders or new_rel not in local_folders:
            return False

        old_prefix = f"{old_rel}/"
        base_dir_rec = base_folders.get(old_rel)
        has_base_children = any(k.startswith(old_prefix) for k in base_items) or any(
            k.startswith(old_prefix) for k in base_folders
        )
        if base_dir_rec is None and not has_base_children:
            return False

        old_cloud_path = (
            base_dir_rec.cloud_path
            if (base_dir_rec and base_dir_rec.cloud_path)
            else predict_cloud_folder_path(old_rel, self.profile.cloud_base)
        )
        old_cloud_rel = (
            base_dir_rec.cloud_rel_path
            if (base_dir_rec and base_dir_rec.cloud_rel_path)
            else self._cloud_rel_for(old_cloud_path)
        )

        # Проверяем, существует ли папка в облаке (для local_only её там нет).
        in_remote = bool(old_cloud_rel and old_cloud_rel in remote_folders)
        if not in_remote and old_cloud_rel:
            c_prefix = f"{old_cloud_rel}/"
            in_remote = any(k.startswith(c_prefix) for k in remote_files) or any(
                k.startswith(c_prefix) for k in remote_folders
            )

        new_cloud_path: Optional[str] = None
        new_cloud_rel: Optional[str] = None

        if in_remote:
            target_cloud_path = predict_cloud_folder_path(new_rel, self.profile.cloud_base)
            target_cloud_rel = self._cloud_rel_for(target_cloud_path)
            if target_cloud_rel in remote_folders:
                # В облаке уже существует папка с целевым именем — не перезатираем, отдаём стандартной сверке.
                return False
            try:
                actual_cloud_path = self._remote_rename_or_move(old_cloud_path, target_cloud_path, remote_folders)
            except Exception as exc:
                self.log(f"Не удалось переименовать папку в облаке ({old_rel} -> {new_rel}): {exc}")
                return False

            new_cloud_path = actual_cloud_path
            new_cloud_rel = self._cloud_rel_for(actual_cloud_path)

            # Синхронизируем in-memory карты remote_folders и remote_files.
            moved_rf_keys = [
                k for k in list(remote_folders.keys())
                if k == old_cloud_rel or k.startswith(f"{old_cloud_rel}/")
            ]
            for k in moved_rf_keys:
                rf = remote_folders.pop(k)
                nk = self._replace_prefix(k, old_cloud_rel, new_cloud_rel)
                np = self._replace_prefix(rf.path, old_cloud_path, new_cloud_path)
                remote_folders[nk] = RemoteFolder(path=np, name=nk.rsplit("/", 1)[-1], modified=rf.modified)

            moved_file_keys = [
                k for k in list(remote_files.keys())
                if k.startswith(f"{old_cloud_rel}/")
            ]
            for k in moved_file_keys:
                rfile = remote_files.pop(k)
                nk = self._replace_prefix(k, old_cloud_rel, new_cloud_rel)
                np = self._replace_prefix(rfile.path, old_cloud_path, new_cloud_path)
                remote_files[nk] = RemoteFile(
                    path=np,
                    name=rfile.name,
                    size=rfile.size,
                    modified=rfile.modified,
                )

            report.renamed_remote += 1
            self.log(f"Папка переименована в облаке: {old_rel} -> {new_rel}")

        self.db.rename_folder_tree(
            old_rel,
            new_rel,
            old_cloud_path=old_cloud_path if in_remote else None,
            new_cloud_path=new_cloud_path if in_remote else None,
            old_cloud_rel=old_cloud_rel if in_remote else None,
            new_cloud_rel=new_cloud_rel if in_remote else None,
        )

        # Обновляем in-memory base_folders / base_items для следующих шагов в том же цикле.
        for k in [k for k in list(base_folders.keys()) if k == old_rel or k.startswith(old_prefix)]:
            rec = base_folders.pop(k)
            nk = self._replace_prefix(k, old_rel, new_rel)
            base_folders[nk] = SyncFolderRecord(
                rel_path=nk,
                cloud_path=self._replace_prefix(rec.cloud_path, old_cloud_path, new_cloud_path)
                if (in_remote and rec.cloud_path and new_cloud_path)
                else rec.cloud_path,
                cloud_rel_path=self._replace_prefix(rec.cloud_rel_path, old_cloud_rel, new_cloud_rel)
                if (in_remote and rec.cloud_rel_path and new_cloud_rel)
                else rec.cloud_rel_path,
                state=rec.state,
                updated_at=int(time.time()),
            )

        moved_local_children: list[str] = []
        for k in [k for k in list(base_items.keys()) if k.startswith(old_prefix)]:
            rec = base_items.pop(k)
            nk = self._replace_prefix(k, old_rel, new_rel)
            moved_local_children.append(nk)
            base_items[nk] = SyncItemRecord(
                rel_path=nk,
                cloud_path=self._replace_prefix(rec.cloud_path, old_cloud_path, new_cloud_path)
                if (in_remote and rec.cloud_path and new_cloud_path)
                else rec.cloud_path,
                cloud_rel_path=self._replace_prefix(rec.cloud_rel_path, old_cloud_rel, new_cloud_rel)
                if (in_remote and rec.cloud_rel_path and new_cloud_rel)
                else rec.cloud_rel_path,
                local_size=rec.local_size,
                local_mtime_ns=rec.local_mtime_ns,
                local_sha256=rec.local_sha256,
                cloud_size=rec.cloud_size,
                cloud_modified=rec.cloud_modified,
                state=rec.state,
                updated_at=int(time.time()),
            )

        if moved_local_children:
            self._refresh_cfapi_identities(moved_local_children, local_files)
        return True

    def _apply_single_file_move(
        self,
        old_rel: str,
        new_rel: str,
        *,
        base_items: dict[str, SyncItemRecord],
        local_files: dict[str, LocalEntry],
        remote_folders: dict[str, RemoteFolder],
        remote_files: dict[str, RemoteFile],
        report: SyncReport,
    ) -> bool:
        if not old_rel or not new_rel or old_rel == new_rel:
            return False
        if old_rel in local_files or new_rel not in local_files:
            return False

        old_rec = base_items.get(old_rel)
        if old_rec is None:
            return False

        old_cloud_path = old_rec.cloud_path
        old_cloud_rel = old_rec.cloud_rel_path or (
            self._cloud_rel_for(old_cloud_path) if old_cloud_path else None
        )
        in_remote = bool(old_cloud_path and old_cloud_rel and old_cloud_rel in remote_files)

        new_cloud_path: Optional[str] = old_cloud_path
        new_cloud_rel: Optional[str] = old_cloud_rel

        if in_remote and old_cloud_path and old_cloud_rel:
            target_cloud_path = predict_cloud_path(new_rel, self.profile.cloud_base)
            target_cloud_rel = self._cloud_rel_for(target_cloud_path)
            if target_cloud_rel in remote_files:
                return False
            try:
                actual_cloud_path = self._remote_rename_or_move(old_cloud_path, target_cloud_path, remote_folders)
            except Exception as exc:
                self.log(f"Не удалось переименовать файл в облаке ({old_rel} -> {new_rel}): {exc}")
                return False

            new_cloud_path = actual_cloud_path
            new_cloud_rel = self._cloud_rel_for(actual_cloud_path)

            rfile = remote_files.pop(old_cloud_rel)
            remote_files[new_cloud_rel] = RemoteFile(
                path=new_cloud_path,
                name=new_cloud_path.rsplit("/", 1)[-1],
                size=rfile.size,
                modified=rfile.modified,
            )
            report.renamed_remote += 1
            self.log(f"Файл переименован в облаке: {old_rel} -> {new_rel}")

        self.db.rename_item_record(
            old_rel,
            new_rel,
            new_cloud_path=new_cloud_path,
            new_cloud_rel=new_cloud_rel,
        )
        base_items.pop(old_rel, None)
        base_items[new_rel] = SyncItemRecord(
            rel_path=new_rel,
            cloud_path=new_cloud_path,
            cloud_rel_path=new_cloud_rel,
            local_size=old_rec.local_size,
            local_mtime_ns=old_rec.local_mtime_ns,
            local_sha256=old_rec.local_sha256,
            cloud_size=old_rec.cloud_size,
            cloud_modified=old_rec.cloud_modified,
            state=old_rec.state,
            updated_at=int(time.time()),
        )
        self._refresh_cfapi_identities([new_rel], local_files)
        return True

    def _detect_folder_moves(
        self,
        *,
        base_folders: dict[str, SyncFolderRecord],
        base_items: dict[str, SyncItemRecord],
        local_folders: dict[str, LocalEntry],
        local_files: dict[str, LocalEntry],
        remote_folders: dict[str, RemoteFolder],
    ) -> list[tuple[str, str]]:
        """Эвристически обнаруживает переименованные/перемещённые папки (напр. при отсоединённом клиенте)."""
        missing_dirs: list[str] = []
        for d_rel, rec in base_folders.items():
            if d_rel in local_folders:
                continue
            if rec.state not in ("synced", "cloud_only"):
                continue
            c_rel = rec.cloud_rel_path or (self._cloud_rel_for(rec.cloud_path) if rec.cloud_path else "")
            if c_rel and c_rel in remote_folders:
                missing_dirs.append(d_rel)

        new_dirs: list[str] = []
        for d_rel in local_folders:
            if d_rel in base_folders:
                continue
            c_rel = self._cloud_rel_for(predict_cloud_folder_path(d_rel, self.profile.cloud_base))
            if c_rel in remote_folders:
                continue
            new_dirs.append(d_rel)

        if not missing_dirs or not new_dirs:
            return []

        # Строим отпечаток содержимого для каждой папки (по относительным подпутям, размерам и mtime_ns).
        def _base_sig(dir_rel: str) -> frozenset[tuple[str, int, int]]:
            pref = f"{dir_rel}/"
            items = [
                (k[len(pref) :], int(rec.local_size), int(rec.local_mtime_ns or 0))
                for k, rec in base_items.items()
                if k.startswith(pref) and rec.local_size is not None
            ]
            return frozenset(items)

        def _local_sig(dir_rel: str) -> frozenset[tuple[str, int, int]]:
            pref = f"{dir_rel}/"
            items = [
                (k[len(pref) :], int(le.size), int(le.mtime_ns or 0))
                for k, le in local_files.items()
                if k.startswith(pref)
            ]
            return frozenset(items)

        base_by_sig: dict[frozenset[tuple[str, int, int]], list[str]] = {}
        for d_rel in sorted(missing_dirs, key=lambda p: (p.count("/"), p)):
            sig = _base_sig(d_rel)
            if sig:
                base_by_sig.setdefault(sig, []).append(d_rel)

        local_by_sig: dict[frozenset[tuple[str, int, int]], list[str]] = {}
        for d_rel in sorted(new_dirs, key=lambda p: (p.count("/"), p)):
            sig = _local_sig(d_rel)
            if sig:
                local_by_sig.setdefault(sig, []).append(d_rel)

        matches: list[tuple[str, str]] = []
        matched_old: list[str] = []
        matched_new: list[str] = []

        # Обрабатываем сверху вниз (сначала родительские папки), чтобы не дублировать вложенные.
        candidates: list[tuple[str, str]] = []
        for sig, olds in base_by_sig.items():
            news = local_by_sig.get(sig)
            if len(olds) == 1 and news and len(news) == 1:
                candidates.append((olds[0], news[0]))
        candidates.sort(key=lambda pair: (pair[0].count("/"), pair[0]))

        for old_d, new_d in candidates:
            if any(old_d == p or old_d.startswith(f"{p}/") for p in matched_old):
                continue
            if any(new_d == p or new_d.startswith(f"{p}/") for p in matched_new):
                continue
            matches.append((old_d, new_d))
            matched_old.append(old_d)
            matched_new.append(new_d)

        return matches

    def _detect_file_moves(
        self,
        *,
        base_items: dict[str, SyncItemRecord],
        local_files: dict[str, LocalEntry],
        remote_files: dict[str, RemoteFile],
    ) -> list[tuple[str, str]]:
        """Эвристически обнаруживает переименованные/перемещённые файлы (1-к-1 по size+mtime+sha256)."""
        missing_by_sig: dict[tuple[int, int], list[str]] = {}
        for rel, rec in base_items.items():
            if rel in local_files:
                continue
            if rec.state not in ("synced", "cloud_only"):
                continue
            c_rel = rec.cloud_rel_path or (self._cloud_rel_for(rec.cloud_path) if rec.cloud_path else "")
            if not c_rel or c_rel not in remote_files:
                continue
            if rec.local_size is None or rec.local_mtime_ns is None:
                continue
            missing_by_sig.setdefault((int(rec.local_size), int(rec.local_mtime_ns)), []).append(rel)

        if not missing_by_sig:
            return []

        new_by_sig: dict[tuple[int, int], list[str]] = {}
        for rel, le in local_files.items():
            if rel in base_items:
                continue
            c_rel = self._cloud_rel_for(predict_cloud_path(rel, self.profile.cloud_base))
            if c_rel in remote_files:
                continue
            new_by_sig.setdefault((int(le.size), int(le.mtime_ns)), []).append(rel)

        matches: list[tuple[str, str]] = []
        for sig, olds in missing_by_sig.items():
            news = new_by_sig.get(sig)
            if len(olds) != 1 or not news or len(news) != 1:
                continue
            old_rel, new_rel = olds[0], news[0]
            old_rec = base_items[old_rel]
            new_le = local_files[new_rel]
            if not new_le.is_dehydrated and old_rec.local_sha256:
                try:
                    if compute_file_sha256(self.local_root / new_rel) != old_rec.local_sha256:
                        continue
                except OSError:
                    continue
            matches.append((old_rel, new_rel))
        return matches

    def _apply_local_moves(
        self,
        *,
        policies: dict,
        base_folders: dict[str, SyncFolderRecord],
        base_items: dict[str, SyncItemRecord],
        local_folders: dict[str, LocalEntry],
        local_files: dict[str, LocalEntry],
        remote_folders: dict[str, RemoteFolder],
        remote_files: dict[str, RemoteFile],
        report: SyncReport,
    ) -> bool:
        """Применяет переименования/перемещения (от watchdog и эвристики) до основной сверки."""
        changed = False
        pending = self._drain_pending_moves()

        for src_rel, dst_rel, is_dir in pending:
            if self._cancel_event.is_set():
                raise CancelledError("Отменено.")
            if is_dir:
                ok = self._apply_single_folder_move(
                    src_rel,
                    dst_rel,
                    base_folders=base_folders,
                    base_items=base_items,
                    local_folders=local_folders,
                    local_files=local_files,
                    remote_folders=remote_folders,
                    remote_files=remote_files,
                    report=report,
                )
            else:
                ok = self._apply_single_file_move(
                    src_rel,
                    dst_rel,
                    base_items=base_items,
                    local_files=local_files,
                    remote_folders=remote_folders,
                    remote_files=remote_files,
                    report=report,
                )
            changed = changed or ok

        # Эвристическое обнаружение неучтённых переименований (после перезапуска/отсоединения).
        for old_d, new_d in self._detect_folder_moves(
            base_folders=base_folders,
            base_items=base_items,
            local_folders=local_folders,
            local_files=local_files,
            remote_folders=remote_folders,
        ):
            if self._cancel_event.is_set():
                raise CancelledError("Отменено.")
            ok = self._apply_single_folder_move(
                old_d,
                new_d,
                base_folders=base_folders,
                base_items=base_items,
                local_folders=local_folders,
                local_files=local_files,
                remote_folders=remote_folders,
                remote_files=remote_files,
                report=report,
            )
            changed = changed or ok

        for old_f, new_f in self._detect_file_moves(
            base_items=base_items,
            local_files=local_files,
            remote_files=remote_files,
        ):
            if self._cancel_event.is_set():
                raise CancelledError("Отменено.")
            ok = self._apply_single_file_move(
                old_f,
                new_f,
                base_items=base_items,
                local_files=local_files,
                remote_folders=remote_folders,
                remote_files=remote_files,
                report=report,
            )
            changed = changed or ok

        return changed

    def _sync_folders(
        self,
        *,
        policies: dict,
        base_folders: dict[str, SyncFolderRecord],
        local_folders: dict[str, LocalEntry],
        remote_folders: dict[str, RemoteFolder],
        report: SyncReport,
    ) -> None:
        # Строим карту сопоставления облачных папок к локальным путям.
        cloud_to_local_dir: dict[str, str] = {
            rec.cloud_rel_path: rec.rel_path
            for rec in base_folders.values()
            if rec.cloud_rel_path
        }
        for l_dir in local_folders:
            c_dir = self._cloud_rel_for(predict_cloud_folder_path(l_dir, self.profile.cloud_base))
            cloud_to_local_dir.setdefault(c_dir, l_dir)

        all_dirs = set(base_folders.keys()) | set(local_folders.keys()) | {
            cloud_to_local_dir.get(c, c) for c in remote_folders.keys()
        }
        # Сначала родители, потом дети.
        for dir_rel in sorted(all_dirs, key=lambda p: (p.count("/"), p)):
            if self._cancel_event.is_set():
                raise CancelledError("Отменено.")
            pol = resolve_effective_policy(dir_rel, policies)
            base_rec = base_folders.get(dir_rel)
            loc = local_folders.get(dir_rel)
            c_rel_pred = self._cloud_rel_for(predict_cloud_folder_path(dir_rel, self.profile.cloud_base))
            rem = remote_folders.get(base_rec.cloud_rel_path if base_rec and base_rec.cloud_rel_path else c_rel_pred)
            if rem is None:
                rem = remote_folders.get(dir_rel)

            if (
                getattr(self.profile, "auto_cloud_only_new_folders", True)
                and rem is not None
                and loc is None
                and base_rec is None
                and not has_explicit_non_root_policy(dir_rel, policies)
            ):
                self.db.set_policy(dir_rel, "cloud_only", is_dir=True, clear_children=False)
                policies[dir_rel] = ("cloud_only", True)
                pol = "cloud_only"
                self.log(f"Новая папка в облаке оставлена только в облаке: {dir_rel}")

            if pol == "local_only":
                if loc is not None:
                    if rem is not None and not has_child_policy(dir_rel, policies, {"both", "cloud_only", "cloud_locked"}):
                        try:
                            self.client.delete_folder(rem.path, use_trash=self.profile.trash_on_cloud_delete)
                        except Exception as exc:
                            report.errors.append(f"Папка {dir_rel}: {exc}")
                    self.db.upsert_folder(
                        SyncFolderRecord(dir_rel, None, None, "local_only", int(time.time()))
                    )
                elif base_rec and rem is None:
                    self.db.delete_folder(dir_rel)
                continue

            if pol == "cloud_locked":
                need_local_tree = has_child_policy(dir_rel, policies, {"both", "local_only", "cloud_only"})
                if rem is not None:
                    if loc is None:
                        if base_rec and base_rec.state in ("cloud_locked", "synced"):
                            # Папка была удалена локально.
                            self.client.delete_folder(rem.path, use_trash=self.profile.trash_on_cloud_delete)
                            self.db.delete_folder(dir_rel)
                            continue
                        with self._acl_lock:
                            self._unlock_parent_chain(dir_rel)
                            self.suppression.suppress(dir_rel)
                            (self.local_root / dir_rel).mkdir(parents=True, exist_ok=True)
                        report.folders_created_local += 1
                    self.db.upsert_folder(
                        SyncFolderRecord(dir_rel, rem.path, self._cloud_rel_for(rem.path), "cloud_locked", int(time.time()))
                    )
                elif loc is not None:
                    if base_rec and base_rec.state == "cloud_locked":
                        if not need_local_tree:
                            self._unlock_and_delete_local(dir_rel, is_dir=True)
                            report.deleted_local += 1
                        self.db.delete_folder(dir_rel)
                    else:
                        full_c = predict_cloud_folder_path(dir_rel, self.profile.cloud_base)
                        self.client.create_folder(full_c)
                        report.folders_created_remote += 1
                        self.db.upsert_folder(
                            SyncFolderRecord(dir_rel, full_c, self._cloud_rel_for(full_c), "cloud_locked", int(time.time()))
                        )
                elif base_rec:
                    self.db.delete_folder(dir_rel)
                continue

            if pol == "cloud_only":
                if self._cf_root is not None:
                    # При активном Cloud Files API папки в cloud_only остаются видимыми на диске.
                    if rem is not None and loc is None:
                        if base_rec and base_rec.state in ("synced", "cloud_only"):
                            self.client.delete_folder(rem.path, use_trash=self.profile.trash_on_cloud_delete)
                            self.db.delete_folder(dir_rel)
                        else:
                            self.suppression.suppress(dir_rel)
                            (self.local_root / dir_rel).mkdir(parents=True, exist_ok=True)
                            report.folders_created_local += 1
                            self.db.upsert_folder(
                                SyncFolderRecord(dir_rel, rem.path, self._cloud_rel_for(rem.path), "cloud_only", int(time.time()))
                            )
                        continue
                    if rem is not None and loc is not None:
                        self.db.upsert_folder(
                            SyncFolderRecord(dir_rel, rem.path, self._cloud_rel_for(rem.path), "cloud_only", int(time.time()))
                        )
                        continue
                need_local_tree = has_child_policy(dir_rel, policies, {"both", "local_only"})
                if rem is not None:
                    if loc is not None and not need_local_tree and self._cf_root is None:
                        # Не удаляем локально, если в папке есть файлы, которые ещё нужно догрузить.
                        target_dir = self.local_root / dir_rel
                        try:
                            has_any = any(
                                not is_ignored_name(p.name)
                                for p in target_dir.iterdir()
                            )
                            if not has_any:
                                self._delete_local_path(dir_rel, is_dir=True)
                        except OSError:
                            pass
                    self.db.upsert_folder(
                        SyncFolderRecord(dir_rel, rem.path, self._cloud_rel_for(rem.path), "cloud_only", int(time.time()))
                    )
                elif loc is not None:
                    if self._cf_root is not None and base_rec and base_rec.state == "cloud_only":
                        self._delete_local_path(dir_rel, is_dir=True)
                        self.db.delete_folder(dir_rel)
                    else:
                        # Пользователь создал локальную папку, но политика предка cloud_only -> загружаем папку.
                        full_c = predict_cloud_folder_path(dir_rel, self.profile.cloud_base)
                        self.client.create_folder(full_c)
                        report.folders_created_remote += 1
                        self.db.upsert_folder(
                            SyncFolderRecord(dir_rel, full_c, self._cloud_rel_for(full_c), "cloud_only", int(time.time()))
                        )
                elif base_rec:
                    self.db.delete_folder(dir_rel)
                continue

            # pol == 'both'
            if loc is not None and rem is not None:
                self.db.upsert_folder(
                    SyncFolderRecord(dir_rel, rem.path, self._cloud_rel_for(rem.path), "synced", int(time.time()))
                )
            elif loc is not None and rem is None:
                if base_rec and base_rec.state == "synced":
                    # Папка была удалена в облаке.
                    self._delete_local_path(dir_rel, is_dir=True)
                    self.db.delete_folder(dir_rel)
                else:
                    full_c = predict_cloud_folder_path(dir_rel, self.profile.cloud_base)
                    self.client.create_folder(full_c)
                    report.folders_created_remote += 1
                    self.db.upsert_folder(
                        SyncFolderRecord(dir_rel, full_c, self._cloud_rel_for(full_c), "synced", int(time.time()))
                    )
            elif loc is None and rem is not None:
                if base_rec and base_rec.state == "synced":
                    # Папка была удалена локально.
                    self.client.delete_folder(rem.path, use_trash=self.profile.trash_on_cloud_delete)
                    self.db.delete_folder(dir_rel)
                else:
                    self.suppression.suppress(dir_rel)
                    (self.local_root / dir_rel).mkdir(parents=True, exist_ok=True)
                    report.folders_created_local += 1
                    self.db.upsert_folder(
                        SyncFolderRecord(dir_rel, rem.path, self._cloud_rel_for(rem.path), "synced", int(time.time()))
                    )
            elif base_rec:
                self.db.delete_folder(dir_rel)

    def _reconcile_file(
        self,
        *,
        rel_path: str,
        policy: str,
        base: Optional[SyncItemRecord],
        local: Optional[LocalEntry],
        remote: Optional[RemoteFile],
        policies: dict,
        report: SyncReport,
    ) -> None:
        # -------- Автозащита файлов, зашифрованных отдельным паролем (scope == 'file') --------
        # Независимо от локальной политики не пытаемся скачивать и расшифровывать их мастер-паролем.
        # Оставляем на диске видимую заблокированную 0-байтную заглушку / placeholder (без открытых данных).
        if remote is not None and remote.locked and policy != "cloud_locked":
            fpath = self.local_root / rel_path
            parent_dir = fpath.parent
            parent_locked = parent_dir.exists() and is_local_path_locked(parent_dir)
            need_placeholder = True
            if local is not None and (
                local.is_dehydrated
                or (is_local_path_locked(fpath) and local.on_disk_size == 0)
            ):
                need_placeholder = False
            elif base is not None and base.state == "cloud_locked" and parent_locked:
                need_placeholder = False
            if need_placeholder:
                self._ensure_locked_placeholder(
                    rel_path,
                    plain_size=base.local_size if base else remote.size,
                    modified=remote.modified,
                )
            self.db.upsert_item(
                SyncItemRecord(
                    rel_path=rel_path,
                    cloud_path=remote.path,
                    cloud_rel_path=self._cloud_rel_for(remote.path),
                    local_size=base.local_size if base else None,
                    local_mtime_ns=None,
                    local_sha256=None,
                    cloud_size=remote.size,
                    cloud_modified=remote.modified,
                    state="cloud_locked",
                    updated_at=int(time.time()),
                )
            )
            report.skipped_cloud_locked += 1
            return

        # -------- Режим: В ОБЛАКЕ ПОД ПАРОЛЕМ (cloud_locked) --------
        if policy == "cloud_locked":
            lock_pw = self._find_pending_lock_password(rel_path)
            fpath = self.local_root / rel_path
            has_open_local = (
                local is not None
                and not local.is_dehydrated
                and not is_local_path_locked(fpath)
                and not (base is not None and base.state == "cloud_locked" and remote is not None and remote.locked)
                and (base is None or base.state != "cloud_locked" or local.size > 0)
            )
            if has_open_local:
                if lock_pw:
                    plaintext = fpath.read_bytes()
                    rec = self._upload_locked_bytes(
                        rel_path,
                        plaintext,
                        lock_pw,
                        local_size=len(plaintext),
                    )
                    self._ensure_locked_placeholder(
                        rel_path,
                        plain_size=len(plaintext),
                        modified=rec.cloud_modified,
                    )
                    report.uploaded += 1
                    report.uploaded_bytes += rec.cloud_size or 0
                    report.skipped_cloud_locked += 1
                    self.log(f"Зашифрован паролем и заблокирован на диске: {rel_path}")
                else:
                    report.missing_lock_password_paths.append(rel_path)
                    report.errors.append(
                        f"Файл «{rel_path}» находится в защищённой папке: задайте пароль в ModalCloud Drive для шифрования."
                    )
                return

            if remote is not None:
                if not remote.locked:
                    if not lock_pw:
                        report.errors.append(
                            f"Для защиты файла «{rel_path}» отдельным паролем укажите пароль в ModalCloud Drive."
                        )
                        return
                    if not self._master_password:
                        raise RuntimeError("Мастер-пароль отсутствует (диск отсоединён).")
                    raw = self.client.download_container(remote.path, cancel_event=self._cancel_event)
                    decrypted = decrypt_container(raw, self._master_password)
                    rec = self._upload_locked_bytes(
                        rel_path,
                        decrypted.data,
                        lock_pw,
                        local_size=len(decrypted.data),
                    )
                    self._ensure_locked_placeholder(
                        rel_path,
                        plain_size=len(decrypted.data),
                        modified=rec.cloud_modified,
                    )
                    report.uploaded += 1
                    report.uploaded_bytes += rec.cloud_size or 0
                    report.skipped_cloud_locked += 1
                    self.log(f"Перешифрован отдельным паролем и заблокирован на диске: {rel_path}")
                    return

                parent_dir = fpath.parent
                parent_locked = parent_dir.exists() and is_local_path_locked(parent_dir)
                need_placeholder = True
                if local is not None and (
                    local.is_dehydrated
                    or (is_local_path_locked(fpath) and local.on_disk_size == 0)
                ):
                    need_placeholder = False
                elif base is not None and base.state == "cloud_locked" and parent_locked:
                    need_placeholder = False
                if need_placeholder:
                    self._ensure_locked_placeholder(
                        rel_path,
                        plain_size=base.local_size if base else remote.size,
                        modified=remote.modified,
                    )
                self.db.upsert_item(
                    SyncItemRecord(
                        rel_path=rel_path,
                        cloud_path=remote.path,
                        cloud_rel_path=self._cloud_rel_for(remote.path),
                        local_size=base.local_size if base else None,
                        local_mtime_ns=None,
                        local_sha256=None,
                        cloud_size=remote.size,
                        cloud_modified=remote.modified,
                        state="cloud_locked",
                        updated_at=int(time.time()),
                    )
                )
                report.skipped_cloud_locked += 1
                return

            if base is not None and base.state == "cloud_locked":
                self._unlock_and_delete_local(rel_path, is_dir=False)
                self.db.delete_item(rel_path)
                report.deleted_local += 1
                return
            if local is not None and local.is_dehydrated:
                self._unlock_and_delete_local(rel_path, is_dir=False)
            if base is not None:
                self.db.delete_item(rel_path)
            return

        # -------- Режим: ТОЛЬКО НА ПК (local_only) --------
        if policy == "local_only":
            if local is not None:
                if remote is not None:
                    # Если политика переключилась с cloud_only (или файл дегидрирован) или в облаке новее версия при неизменном ПК ->
                    # сначала забираем актуальную версию на ПК, чтобы не потерять изменения.
                    if local.is_dehydrated or (base and base.state == "cloud_only"):
                        self._download_file(remote, target_rel_path=rel_path)
                        report.downloaded += 1
                        report.downloaded_bytes += remote.size
                    elif base and base.state == "synced":
                        l_changed, _ = self._local_changed(local, base)
                        r_changed = self._remote_changed(remote, base)
                        if not l_changed and r_changed:
                            self._download_file(remote, target_rel_path=rel_path)
                            report.downloaded += 1
                            report.downloaded_bytes += remote.size
                    self.client.delete_file(remote.path, use_trash=self.profile.trash_on_cloud_delete)
                    report.deleted_remote += 1
                st = (self.local_root / rel_path).stat()
                sha = base.local_sha256 if (base and base.local_size == st.st_size and base.local_mtime_ns == st.st_mtime_ns) else None
                self.db.upsert_item(
                    SyncItemRecord(
                        rel_path=rel_path,
                        cloud_path=None,
                        cloud_rel_path=None,
                        local_size=st.st_size,
                        local_mtime_ns=st.st_mtime_ns,
                        local_sha256=sha,
                        cloud_size=None,
                        cloud_modified=None,
                        state="local_only",
                        updated_at=int(time.time()),
                    )
                )
                report.skipped_local_only += 1
            elif remote is not None:
                # Файл в облаке, на ПК его ещё не было, но задано local_only -> скачиваем на ПК и убираем из облака.
                rec = self._download_file(remote, target_rel_path=rel_path)
                report.downloaded += 1
                report.downloaded_bytes += remote.size
                self.client.delete_file(remote.path, use_trash=self.profile.trash_on_cloud_delete)
                report.deleted_remote += 1
                rec.cloud_path = None
                rec.cloud_rel_path = None
                rec.cloud_size = None
                rec.cloud_modified = None
                rec.state = "local_only"
                self.db.upsert_item(rec)
            elif base is not None:
                self.db.delete_item(rel_path)
            return

        # -------- Режим: ТОЛЬКО В ОБЛАКЕ (cloud_only) --------
        if policy == "cloud_only":
            if self._cf_root is not None:
                self._reconcile_cloud_only_placeholder(
                    rel_path=rel_path,
                    base=base,
                    local=local,
                    remote=remote,
                    report=report,
                )
                return

            if local is not None:
                # Базовый режим без Cloud Files API: загружаем в облако и удаляем локальную копию.
                if remote is None:
                    rec = self._upload_file(rel_path, local)
                    report.uploaded += 1
                    report.uploaded_bytes += rec.cloud_size or 0
                    remote = RemoteFile(path=rec.cloud_path or "", name="", size=rec.cloud_size or 0, modified=rec.cloud_modified or 0)
                else:
                    l_changed, sha = self._local_changed(local, base)
                    if l_changed:
                        if base is None or not self._remote_changed(remote, base):
                            rec = self._upload_file(rel_path, local, known_sha=sha)
                            report.uploaded += 1
                            report.uploaded_bytes += rec.cloud_size or 0
                            remote = RemoteFile(path=rec.cloud_path or "", name="", size=rec.cloud_size or 0, modified=rec.cloud_modified or 0)
                        else:
                            self._save_conflict_copy_and_upload(rel_path, local)
                            report.conflicts += 1

                self._delete_local_path(rel_path, is_dir=False)
                self._prune_empty_local_parents(rel_path, policies)

            if remote is not None:
                self.db.upsert_item(
                    SyncItemRecord(
                        rel_path=rel_path,
                        cloud_path=remote.path,
                        cloud_rel_path=self._cloud_rel_for(remote.path),
                        local_size=None,
                        local_mtime_ns=None,
                        local_sha256=None,
                        cloud_size=remote.size,
                        cloud_modified=remote.modified,
                        state="cloud_only",
                        updated_at=int(time.time()),
                    )
                )
                report.skipped_cloud_only += 1
            elif base is not None:
                self.db.delete_item(rel_path)
            return

        # -------- Режим: В ОБОИХ МЕСТАХ (both) --------
        if local is not None and local.is_dehydrated and remote is not None:
            self._download_file(remote, target_rel_path=rel_path)
            report.downloaded += 1
            report.downloaded_bytes += remote.size
            self.log(f"Скачан на ПК (переведён в «Оба»): {rel_path}")
            return
        if local is not None and remote is not None:
            if base is not None and base.state == "synced":
                l_changed, sha = self._local_changed(local, base)
                r_changed = self._remote_changed(remote, base)

                if not l_changed and not r_changed:
                    report.unchanged += 1
                    return

                if l_changed and not r_changed:
                    rec = self._upload_file(rel_path, local, known_sha=sha)
                    report.uploaded += 1
                    report.uploaded_bytes += rec.cloud_size or 0
                    self.log(f"Обновлён в облаке: {rel_path}")
                    return

                if not l_changed and r_changed:
                    self._download_file(remote, target_rel_path=rel_path)
                    report.downloaded += 1
                    report.downloaded_bytes += remote.size
                    self.log(f"Обновлён с облака: {rel_path}")
                    return

                # Обе стороны изменились: проверяем содержимое перед созданием конфликта.
                self._resolve_both_changed(rel_path, local, remote, sha, report)
                return

            # Есть с обеих сторон, но в Base не было synced-записи (например, первое связывание папки).
            self._reconcile_without_synced_base(rel_path, base, local, remote, report)
            return

        if local is not None and remote is None:
            if base is not None and base.state == "synced":
                # Файл был синхронизирован и удалён в облаке.
                self._delete_local_path(rel_path, is_dir=False)
                self.db.delete_item(rel_path)
                report.deleted_local += 1
                self.log(f"Удалён локально (удалён в облаке): {rel_path}")
            else:
                rec = self._upload_file(rel_path, local)
                report.uploaded += 1
                report.uploaded_bytes += rec.cloud_size or 0
                self.log(f"Загружен в облако: {rel_path}")
            return

        if local is None and remote is not None:
            if base is not None and base.state == "synced":
                # Файл был синхронизирован, а затем удалён на ПК.
                self.client.delete_file(remote.path, use_trash=self.profile.trash_on_cloud_delete)
                self.db.delete_item(rel_path)
                report.deleted_remote += 1
                self.log(f"Удалён в облаке (удалён на ПК): {rel_path}")
            else:
                # Новый облачный файл или возврат из cloud_only в both.
                self._download_file(remote, target_rel_path=rel_path)
                report.downloaded += 1
                report.downloaded_bytes += remote.size
                self.log(f"Скачан на ПК: {rel_path}")
            return

        # Нет ни на ПК, ни в облаке.
        if base is not None:
            self.db.delete_item(rel_path)

    def _should_force_dehydrate(self, rel_path: str) -> bool:
        if not self._force_dehydrate_targets:
            return False
        norm = normalize_rel_path(rel_path)
        for target in self._force_dehydrate_targets:
            if not target or norm == target or norm.startswith(f"{target}/"):
                return True
        return False

    def _reconcile_cloud_only_placeholder(
        self,
        *,
        rel_path: str,
        base: Optional[SyncItemRecord],
        local: Optional[LocalEntry],
        remote: Optional[RemoteFile],
        report: SyncReport,
    ) -> None:
        """Синхронизация файла в режиме cloud_only через Windows Cloud Files placeholders (0 Б на диске)."""
        assert self._cf_root is not None

        if local is not None and local.is_dehydrated:
            if remote is None:
                if base is not None and base.state in ("synced", "cloud_only"):
                    self._delete_local_path(rel_path, is_dir=False)
                    self.db.delete_item(rel_path)
                    report.deleted_local += 1
                    self.log(f"Удалён локально (удалён в облаке): {rel_path}")
                return

            remote_changed = base is None or remote.size != base.cloud_size or remote.modified != base.cloud_modified
            if remote_changed:
                self.suppression.suppress(rel_path)
                try:
                    self._cf_root.update_placeholder_metadata(
                        rel_path,
                        base.local_size if (base and base.local_size) else remote.size,
                        remote.modified * 1_000_000_000,
                        dehydrate=True,
                    )
                except Exception:
                    pass
            self.db.upsert_item(
                SyncItemRecord(
                    rel_path=rel_path,
                    cloud_path=remote.path,
                    cloud_rel_path=self._cloud_rel_for(remote.path),
                    local_size=base.local_size if (base and base.local_size) else local.size,
                    local_mtime_ns=local.mtime_ns,
                    local_sha256=base.local_sha256 if base else None,
                    cloud_size=remote.size,
                    cloud_modified=remote.modified,
                    state="cloud_only",
                    updated_at=int(time.time()),
                )
            )
            report.skipped_cloud_only += 1
            return

        if local is not None:
            # Файл есть на диске (гидрирован или переведён из both/local_only).
            plain_size = local.size
            sha = None
            if remote is None:
                rec = self._upload_file(rel_path, local)
                report.uploaded += 1
                report.uploaded_bytes += rec.cloud_size or 0
                remote = RemoteFile(path=rec.cloud_path or "", name="", size=rec.cloud_size or 0, modified=rec.cloud_modified or 0)
                sha = rec.local_sha256
            else:
                if base is not None and base.state == "cloud_only":
                    # Файл мог быть гидрирован по запросу; проверяем, менялось ли содержимое.
                    if base.local_size == local.size and base.local_sha256:
                        cur_sha = compute_file_sha256(self.local_root / rel_path)
                        l_changed = cur_sha != base.local_sha256
                        sha = cur_sha
                    elif base.local_mtime_ns == local.mtime_ns and base.local_size == local.size:
                        l_changed = False
                        sha = base.local_sha256
                    else:
                        l_changed, sha = self._local_changed(local, base)
                else:
                    l_changed, sha = self._local_changed(local, base)

                if l_changed:
                    if base is None or not self._remote_changed(remote, base):
                        rec = self._upload_file(rel_path, local, known_sha=sha)
                        report.uploaded += 1
                        report.uploaded_bytes += rec.cloud_size or 0
                        remote = RemoteFile(path=rec.cloud_path or "", name="", size=rec.cloud_size or 0, modified=rec.cloud_modified or 0)
                        sha = rec.local_sha256
                    else:
                        self._save_conflict_copy_and_upload(rel_path, local)
                        report.conflicts += 1

            need_dehydrate = (base is None or base.state != "cloud_only") or self._should_force_dehydrate(rel_path)
            if need_dehydrate:
                self.suppression.suppress(rel_path)
                self._cf_root.dehydrate_file(rel_path, file_identity=rel_path)
                self.log(f"Освобождено место на ПК (только в облаке): {rel_path}")

            st = (self.local_root / rel_path).stat()
            self.db.upsert_item(
                SyncItemRecord(
                    rel_path=rel_path,
                    cloud_path=remote.path,
                    cloud_rel_path=self._cloud_rel_for(remote.path),
                    local_size=plain_size,
                    local_mtime_ns=st.st_mtime_ns,
                    local_sha256=sha or (base.local_sha256 if base else None),
                    cloud_size=remote.size,
                    cloud_modified=remote.modified,
                    state="cloud_only",
                    updated_at=int(time.time()),
                )
            )
            report.skipped_cloud_only += 1
            return

        # local is None
        if remote is not None:
            if base is not None and (
                base.state == "synced"
                or (base.state == "cloud_only" and base.local_mtime_ns is not None)
            ):
                # Пользователь удалил файл-заглушку (или синхронизированный файл) с диска M: -> удаляем в облаке.
                self.client.delete_file(remote.path, use_trash=self.profile.trash_on_cloud_delete)
                self.db.delete_item(rel_path)
                report.deleted_remote += 1
                self.log(f"Удалён в облаке (удалён на ПК): {rel_path}")
                return

            self.suppression.suppress(rel_path)
            self._cf_root.create_placeholder(
                rel_path,
                file_size=remote.size,
                mtime_ns=remote.modified * 1_000_000_000,
            )
            ph_st = (self.local_root / rel_path).stat()
            self.db.upsert_item(
                SyncItemRecord(
                    rel_path=rel_path,
                    cloud_path=remote.path,
                    cloud_rel_path=self._cloud_rel_for(remote.path),
                    local_size=None,
                    local_mtime_ns=ph_st.st_mtime_ns,
                    local_sha256=None,
                    cloud_size=remote.size,
                    cloud_modified=remote.modified,
                    state="cloud_only",
                    updated_at=int(time.time()),
                )
            )
            report.skipped_cloud_only += 1
        elif base is not None:
            self.db.delete_item(rel_path)

    def _save_conflict_copy_and_upload(self, rel_path: str, local: LocalEntry) -> None:
        stamp = time.strftime("%Y-%m-%d %H-%M-%S")
        p = Path(rel_path)
        conflict_name = f"{p.stem} (конфликт ПК {stamp}){p.suffix}"
        conflict_rel = f"{p.parent.as_posix()}/{conflict_name}" if p.parent.as_posix() != "." else conflict_name
        conflict_rel = normalize_rel_path(conflict_rel)

        src = self.local_root / rel_path
        dst = self.local_root / conflict_rel
        self.suppression.suppress(conflict_rel)
        shutil.copy2(src, dst)
        st = dst.stat()
        self._upload_file(conflict_rel, LocalEntry(conflict_rel, False, st.st_size, st.st_mtime_ns))

    def _resolve_both_changed(
        self,
        rel_path: str,
        local: LocalEntry,
        remote: RemoteFile,
        known_local_sha: Optional[str],
        report: SyncReport,
    ) -> None:
        assert self._master_password is not None
        raw = self.client.download_container(remote.path, cancel_event=self._cancel_event)
        decrypted = decrypt_container(raw, self._master_password)
        remote_sha = compute_bytes_sha256(decrypted.data)
        local_sha = known_local_sha or compute_file_sha256(self.local_root / rel_path)

        if local_sha == remote_sha:
            # Содержимое полностью идентично — просто фиксируем в Base без лишних копий!
            st = (self.local_root / rel_path).stat()
            self.db.upsert_item(
                SyncItemRecord(
                    rel_path=rel_path,
                    cloud_path=remote.path,
                    cloud_rel_path=self._cloud_rel_for(remote.path),
                    local_size=st.st_size,
                    local_mtime_ns=st.st_mtime_ns,
                    local_sha256=local_sha,
                    cloud_size=remote.size,
                    cloud_modified=remote.modified,
                    state="synced",
                    updated_at=int(time.time()),
                )
            )
            report.unchanged += 1
            return

        # Реальный конфликт: сохраняем локальную версию рядом, а облачную пишем в основной путь.
        self._save_conflict_copy_and_upload(rel_path, local)
        dest = self.local_root / rel_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        self.suppression.suppress(rel_path)
        dest.write_bytes(decrypted.data)
        st = dest.stat()
        self.db.upsert_item(
            SyncItemRecord(
                rel_path=rel_path,
                cloud_path=remote.path,
                cloud_rel_path=self._cloud_rel_for(remote.path),
                local_size=st.st_size,
                local_mtime_ns=st.st_mtime_ns,
                local_sha256=remote_sha,
                cloud_size=remote.size,
                cloud_modified=remote.modified,
                state="synced",
                updated_at=int(time.time()),
            )
        )
        report.conflicts += 1
        report.downloaded += 1
        report.downloaded_bytes += remote.size
        self.log(f"Конфликт версий: {rel_path} (сохранены обе версии)")

    def _reconcile_without_synced_base(
        self,
        rel_path: str,
        base: Optional[SyncItemRecord],
        local: LocalEntry,
        remote: RemoteFile,
        report: SyncReport,
    ) -> None:
        # Если в Base был статус cloud_only или local_only, но размер/время облака и локального не изменились:
        if base and base.local_sha256 and base.cloud_size == remote.size and base.cloud_modified == remote.modified:
            local_sha = compute_file_sha256(self.local_root / rel_path)
            if local_sha == base.local_sha256:
                st = (self.local_root / rel_path).stat()
                self.db.upsert_item(
                    SyncItemRecord(
                        rel_path=rel_path,
                        cloud_path=remote.path,
                        cloud_rel_path=self._cloud_rel_for(remote.path),
                        local_size=st.st_size,
                        local_mtime_ns=st.st_mtime_ns,
                        local_sha256=local_sha,
                        cloud_size=remote.size,
                        cloud_modified=remote.modified,
                        state="synced",
                        updated_at=int(time.time()),
                    )
                )
                report.unchanged += 1
                return

        self._resolve_both_changed(rel_path, local, remote, None, report)

    # ---------- Смена политик и построение дерева для UI ----------

    def set_policy(
        self,
        rel_path: str,
        policy: str,
        *,
        is_dir: bool = False,
        apply_recursive: bool = True,
        sync_immediately: bool = True,
        lock_password: Optional[str] = None,
    ) -> Optional[SyncReport]:
        """Меняет режим размещения ('both' / 'cloud_only' / 'cloud_locked' / 'local_only') для файла или папки."""
        norm = normalize_rel_path(rel_path)
        self.db.set_policy(norm, policy, is_dir=is_dir, clear_children=apply_recursive)
        self.log(f"Политика для «{norm or '/'}» изменена на: {policy}")
        if policy == "cloud_only" and self._cf_root is not None:
            self._force_dehydrate_targets.add(norm)
        if policy == "cloud_locked" and lock_password:
            with self._pending_lock_pw_lock:
                self._pending_lock_passwords[norm] = lock_password
                if is_dir:
                    self._session_lock_passwords[norm] = lock_password
        if sync_immediately and self._connected:
            try:
                return self.sync_once()
            finally:
                self._force_dehydrate_targets.discard(norm)
                if policy == "cloud_locked":
                    with self._pending_lock_pw_lock:
                        self._pending_lock_passwords.pop(norm, None)
        return None

    def decrypt_locked_file(
        self,
        rel_path: str,
        password: str,
        dest_path: Optional[Path] = None,
    ) -> tuple[bytes, str]:
        """Скачивает и расшифровывает защищённый отдельным паролем файл с Modal."""
        if not self._connected:
            raise RuntimeError("Диск не подключён.")
        if not password:
            raise ValueError("Введите пароль для расшифровки файла.")

        norm = normalize_rel_path(rel_path)
        rec = self.db.get_item(norm)
        cloud_path = (rec.cloud_path if rec and rec.cloud_path else None) or predict_cloud_path(norm, self.profile.cloud_base)
        self._emit_progress(f"Расшифровка: {norm}", 0, 1)
        raw = self.client.download_container(
            cloud_path,
            progress_cb=lambda done, total: self._emit_progress(f"Скачивание: {norm}", done, total),
            cancel_event=self._cancel_event,
        )
        decrypted = decrypt_container(raw, password)
        self._emit_progress("", 0, 0)

        if dest_path is not None:
            out_path = Path(dest_path)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = out_path.with_name(f".modalcloud_dec_{os.getpid()}_{int(time.time() * 1000)}")
            try:
                tmp.write_bytes(decrypted.data)
                os.replace(tmp, out_path)
            finally:
                if tmp.exists():
                    tmp.unlink(missing_ok=True)

        return decrypted.data, decrypted.name

    def unlock_to_policy(
        self,
        rel_path: str,
        new_policy: str,
        password: str,
        *,
        is_dir: bool = False,
        apply_recursive: bool = True,
    ) -> SyncReport:
        """Снимает защиту отдельным паролем и переводит файл/папку в выбранный режим."""
        if not self._connected:
            raise RuntimeError("Диск не подключён.")
        if not self._master_password:
            raise RuntimeError("Мастер-пароль отсутствует (диск отсоединён).")
        if new_policy not in ("both", "cloud_only", "local_only"):
            raise ValueError(f"Целевой режим должен быть both, cloud_only или local_only (получено: {new_policy}).")
        if not password:
            raise ValueError("Введите пароль для снятия защиты.")

        norm = normalize_rel_path(rel_path)
        with self._sync_lock:
            base_items = self.db.get_all_items()
            _, remote_files = self.client.list_remote_tree(self.profile.cloud_base)
            cloud_rel_to_rel = {
                rec.cloud_rel_path: rec.rel_path
                for rec in base_items.values()
                if rec.cloud_rel_path
            }

            targets: list[tuple[str, RemoteFile]] = []
            for c_rel, rf in remote_files.items():
                mapped = cloud_rel_to_rel.get(c_rel) or strip_container_suffix(c_rel)
                if is_dir:
                    matches = (not norm) or mapped == norm or mapped.startswith(f"{norm}/")
                else:
                    matches = mapped == norm
                if not matches:
                    continue
                rec = base_items.get(mapped)
                if rf.locked or (rec is not None and rec.state == "cloud_locked"):
                    targets.append((mapped, rf))

            # Сначала скачиваем и расшифровываем все защищённые файлы:
            # при неверном пароле прерываемся до любых изменений.
            unlocked: list[tuple[str, RemoteFile, bytes]] = []
            for mapped_rel, rf in targets:
                raw = self.client.download_container(rf.path, cancel_event=self._cancel_event)
                decrypted = decrypt_container(raw, password)
                unlocked.append((mapped_rel, rf, decrypted.data))

            if is_dir:
                target_dir = self.local_root / norm if norm else self.local_root
                self._unlock_parent_chain(f"{norm}/_" if norm else "_")
                if target_dir.is_dir():
                    unlock_local_path(target_dir)
                    for root_dir, dirs, files in os.walk(target_dir, topdown=True):
                        rp = Path(root_dir)
                        unlock_local_path(rp)
                        for d in dirs:
                            unlock_local_path(rp / d)
                        for f in files:
                            unlock_local_path(rp / f)

            for mapped_rel, rf, plaintext in unlocked:
                self._unlock_parent_chain(mapped_rel)
                dest = self.local_root / mapped_rel
                if dest.exists():
                    unlock_local_path(dest)
                if new_policy == "local_only":
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    self.suppression.suppress(mapped_rel)
                    tmp = dest.with_name(f".modalcloud_tmp_{os.getpid()}_{int(time.time() * 1000)}")
                    try:
                        tmp.write_bytes(plaintext)
                        os.replace(tmp, dest)
                    finally:
                        if tmp.exists():
                            tmp.unlink(missing_ok=True)
                    self.client.delete_file(rf.path, use_trash=self.profile.trash_on_cloud_delete)
                    st = dest.stat()
                    self.db.upsert_item(
                        SyncItemRecord(
                            rel_path=mapped_rel,
                            cloud_path=None,
                            cloud_rel_path=None,
                            local_size=st.st_size,
                            local_mtime_ns=st.st_mtime_ns,
                            local_sha256=compute_bytes_sha256(plaintext),
                            cloud_size=None,
                            cloud_modified=None,
                            state="local_only",
                            updated_at=int(time.time()),
                        )
                    )
                else:
                    filename = mapped_rel.split("/")[-1]
                    container = encrypt_bytes(
                        plaintext,
                        self._master_password,
                        original_name=filename,
                        scope="master",
                        epoch=self.client.key_id,
                    )
                    cloud_path, cloud_rel, cloud_size, cloud_modified = self._upload_container_bytes(
                        mapped_rel, container
                    )
                    if new_policy == "both":
                        dest = self.local_root / mapped_rel
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        self.suppression.suppress(mapped_rel)
                        tmp = dest.with_name(f".modalcloud_tmp_{os.getpid()}_{int(time.time() * 1000)}")
                        try:
                            tmp.write_bytes(plaintext)
                            os.replace(tmp, dest)
                        finally:
                            if tmp.exists():
                                tmp.unlink(missing_ok=True)
                        st = dest.stat()
                        self.db.upsert_item(
                            SyncItemRecord(
                                rel_path=mapped_rel,
                                cloud_path=cloud_path,
                                cloud_rel_path=cloud_rel,
                                local_size=st.st_size,
                                local_mtime_ns=st.st_mtime_ns,
                                local_sha256=compute_bytes_sha256(plaintext),
                                cloud_size=cloud_size,
                                cloud_modified=cloud_modified,
                                state="synced",
                                updated_at=int(time.time()),
                            )
                        )
                    else:
                        # cloud_only: без CFAPI убираем заглушку; с CFAPI sync_once обновит placeholder.
                        if self._cf_root is None and dest.exists():
                            self.suppression.suppress(mapped_rel)
                            dest.unlink(missing_ok=True)
                        self.db.upsert_item(
                            SyncItemRecord(
                                rel_path=mapped_rel,
                                cloud_path=cloud_path,
                                cloud_rel_path=cloud_rel,
                                local_size=len(plaintext),
                                local_mtime_ns=None,
                                local_sha256=compute_bytes_sha256(plaintext),
                                cloud_size=cloud_size,
                                cloud_modified=cloud_modified,
                                state="cloud_only",
                                updated_at=int(time.time()),
                            )
                        )

            self.db.set_policy(norm, new_policy, is_dir=is_dir, clear_children=apply_recursive)
            self.log(f"Защита паролем снята для «{norm or '/'}», новый режим: {new_policy}")
            if new_policy == "cloud_only" and self._cf_root is not None:
                self._force_dehydrate_targets.add(norm)
            try:
                return self.sync_once()
            finally:
                self._force_dehydrate_targets.discard(norm)

    def build_tree_view(self, include_remote: bool = True) -> list[TreeEntryView]:
        """Строит объединённый список всех папок и файлов (ПК + Облако + БД)."""
        policies = self.db.get_policies()
        base_items = self.db.get_all_items()
        base_folders = self.db.get_all_folders()
        local_folders, local_files = self.scan_local()

        remote_folders: dict[str, RemoteFolder] = {}
        remote_files: dict[str, RemoteFile] = {}
        if include_remote and self._connected:
            try:
                remote_folders, remote_files = self.client.list_remote_tree(self.profile.cloud_base)
            except Exception as exc:
                self.log(f"Не удалось обновить облачное дерево: {exc}")

        # Если отключены (офлайн), подставляем известные облачные объекты из снимка SQLite.
        if not include_remote or not self._connected:
            for rec in base_folders.values():
                if rec.cloud_rel_path and rec.state in ("synced", "cloud_only", "cloud_locked"):
                    remote_folders[rec.cloud_rel_path] = RemoteFolder(
                        path=rec.cloud_path or rec.cloud_rel_path,
                        name=rec.rel_path.split("/")[-1],
                        modified=rec.updated_at,
                    )
            for rec in base_items.values():
                if rec.cloud_rel_path and rec.state in ("synced", "cloud_only", "cloud_locked"):
                    remote_files[rec.cloud_rel_path] = RemoteFile(
                        path=rec.cloud_path or rec.cloud_rel_path,
                        name=rec.rel_path.split("/")[-1],
                        size=rec.cloud_size or 0,
                        modified=rec.cloud_modified or 0,
                        scope="file" if rec.state == "cloud_locked" else "master",
                        locked=(rec.state == "cloud_locked"),
                    )

        cloud_rel_to_rel = {
            rec.cloud_rel_path: rec.rel_path
            for rec in base_items.values()
            if rec.cloud_rel_path
        }
        cloud_dir_to_rel = {
            rec.cloud_rel_path: rec.rel_path
            for rec in base_folders.values()
            if rec.cloud_rel_path
        }

        rel_to_remote_file: dict[str, RemoteFile] = {}
        for c_rel, rf in remote_files.items():
            mapped = cloud_rel_to_rel.get(c_rel) or strip_container_suffix(c_rel)
            rel_to_remote_file[mapped] = rf

        rel_to_remote_dir: dict[str, RemoteFolder] = {}
        for c_rel, rd in remote_folders.items():
            mapped = cloud_dir_to_rel.get(c_rel) or c_rel
            rel_to_remote_dir[mapped] = rd

        file_entries: list[TreeEntryView] = []
        dirs_with_local_data: set[str] = set()

        all_files = sorted(set(local_files.keys()) | set(rel_to_remote_file.keys()))
        for f_rel in all_files:
            loc = local_files.get(f_rel)
            rem = rel_to_remote_file.get(f_rel)
            eff = resolve_effective_policy(f_rel, policies)
            exp = policies[f_rel][0] if f_rel in policies else None
            base_rec = base_items.get(f_rel)
            is_locked = bool(
                (rem and rem.locked)
                or eff == "cloud_locked"
                or (base_rec and base_rec.state == "cloud_locked")
            )
            if rem and rem.locked and eff != "cloud_locked":
                eff = "cloud_locked"
            if is_locked and (not loc or loc.is_dehydrated or is_local_path_locked(self.local_root / f_rel)):
                presence = "cloud_locked"
            elif loc and loc.is_dehydrated:
                presence = "cloud_only"
            elif loc and rem:
                presence = "both"
            elif rem:
                presence = "cloud_locked" if is_locked else "cloud_only"
            else:
                presence = "local_only"

            if presence in ("both", "local_only"):
                parts = f_rel.split("/")
                for idx in range(1, len(parts)):
                    dirs_with_local_data.add("/".join(parts[:idx]))

            file_entries.append(
                TreeEntryView(
                    rel_path=f_rel,
                    name=f_rel.split("/")[-1],
                    is_dir=False,
                    policy=eff,
                    explicit_policy=exp,
                    presence=presence,
                    local_size=loc.size if loc else None,
                    cloud_size=rem.size if rem else None,
                    cloud_path=rem.path if rem else None,
                    on_disk_size=loc.on_disk_size if loc else None,
                    locked=is_locked,
                )
            )

        all_dirs = sorted(set(local_folders.keys()) | set(rel_to_remote_dir.keys()))
        for d_rel in all_dirs:
            if d_rel in local_folders and d_rel not in rel_to_remote_dir:
                parts = d_rel.split("/")
                for idx in range(1, len(parts)):
                    dirs_with_local_data.add("/".join(parts[:idx]))

        dir_entries: list[TreeEntryView] = []
        for d_rel in all_dirs:
            loc = local_folders.get(d_rel)
            rem = rel_to_remote_dir.get(d_rel)
            eff = resolve_effective_policy(d_rel, policies)
            exp = policies[d_rel][0] if d_rel in policies else None
            base_f = base_folders.get(d_rel)
            is_dir_locked = bool(eff == "cloud_locked" or (base_f and base_f.state == "cloud_locked"))
            if is_dir_locked and rem:
                presence = "cloud_locked"
            elif loc and rem:
                if eff == "cloud_only" and d_rel not in dirs_with_local_data:
                    presence = "cloud_only"
                else:
                    presence = "both"
            elif rem:
                presence = "cloud_locked" if is_dir_locked else "cloud_only"
            else:
                presence = "local_only"
            dir_entries.append(
                TreeEntryView(
                    rel_path=d_rel,
                    name=d_rel.split("/")[-1],
                    is_dir=True,
                    policy=eff,
                    explicit_policy=exp,
                    presence=presence,
                    local_size=None,
                    cloud_size=None,
                    cloud_path=rem.path if rem else None,
                    locked=is_dir_locked,
                )
            )

        all_entries = dir_entries + file_entries
        entry_by_path = {e.rel_path: e for e in all_entries}
        children_by_parent: dict[str, list[TreeEntryView]] = {}
        for entry in all_entries:
            parts = entry.rel_path.split("/")
            parent_key = ""
            for idx in range(len(parts) - 1, 0, -1):
                cand = "/".join(parts[:idx])
                parent_entry = entry_by_path.get(cand)
                if parent_entry is not None and parent_entry.is_dir:
                    parent_key = cand
                    break
            children_by_parent.setdefault(parent_key, []).append(entry)

        for child_list in children_by_parent.values():
            child_list.sort(key=lambda e: (not e.is_dir, e.name.lower(), e.rel_path.lower()))

        ordered: list[TreeEntryView] = []
        visited: set[str] = set()

        def walk(parent_key: str) -> None:
            for child in children_by_parent.get(parent_key, ()):
                if child.rel_path in visited:
                    continue
                visited.add(child.rel_path)
                ordered.append(child)
                if child.is_dir:
                    walk(child.rel_path)

        walk("")
        for entry in all_entries:
            if entry.rel_path not in visited:
                ordered.append(entry)
        return ordered
