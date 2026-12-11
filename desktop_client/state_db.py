"""Локальная база состояния синхронизации (SQLite) и управление профилями.

Ключевые задачи:
1. Хранение снимка последней синхронизации (items и folders), включая
   локальный SHA-256, размер, mtime_ns и облачные size/modified/cloud_path.
2. Хранение правил размещения (policies): 'both', 'cloud_only', 'local_only'
   с поддержкой наследования для папок и точечных переопределений.
3. Сохранение всей базы при временном отсоединении диска, чтобы при повторном
   подключении неизменившиеся файлы не скачивались и не загружались заново.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Optional

from .crypto_container import normalize_rel_path

VALID_POLICIES = ("both", "cloud_only", "cloud_locked", "local_only")


def default_app_dir() -> Path:
    """Каталог данных приложения на диске пользователя."""
    local_app = os.environ.get("LOCALAPPDATA")
    if local_app:
        return Path(local_app) / "ModalCloudDrive"
    return Path.home() / ".modalcloud_drive"


def make_profile_id(server_url: str, local_dir: str, cloud_base: str = "") -> str:
    """Детерминированный идентификатор привязки (сервер + папка + облачная база).

    Позволяет автоматически подхватить сохранённый снимок синхронизации
    при повторном подключении той же папки к тому же облаку.
    """
    norm_url = (server_url or "").strip().rstrip("/").lower()
    norm_dir = str(Path(local_dir).resolve()).rstrip("\\/").lower()
    norm_base = normalize_rel_path(cloud_base)
    raw = f"{norm_url}|{norm_dir}|{norm_base}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


@dataclass
class VaultProfile:
    """Конфигурация подключённого (или временно отсоединённого) диска."""

    profile_id: str
    name: str
    server_url: str
    local_dir: str
    cloud_base: str = ""
    drive_letter: str = ""
    modal_profile: str = ""
    pin_explorer: bool = True
    trash_on_cloud_delete: bool = True
    trash_on_local_delete: bool = True
    clear_saved_password_on_detach: bool = False
    auto_cloud_only_new_folders: bool = True
    poll_interval_sec: int = 0
    status: str = "detached"  # 'connected' | 'detached'
    saved_password_dpapi: str = ""
    last_connected_at: int = 0
    last_detached_at: int = 0

    @classmethod
    def from_dict(cls, data: dict) -> "VaultProfile":
        valid_fields = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        filtered = {k: v for k, v in data.items() if k in valid_fields}
        return cls(**filtered)

    def to_dict(self) -> dict:
        return asdict(self)


class ProfileStore:
    """Хранилище списка профилей в config.json."""

    def __init__(self, app_dir: Optional[Path] = None):
        self.app_dir = Path(app_dir or default_app_dir())
        self.config_path = self.app_dir / "config.json"
        self.profiles_dir = self.app_dir / "profiles"
        self._lock = threading.Lock()

    def ensure_dirs(self) -> None:
        self.app_dir.mkdir(parents=True, exist_ok=True)
        self.profiles_dir.mkdir(parents=True, exist_ok=True)

    def db_path_for(self, profile_id: str) -> Path:
        self.ensure_dirs()
        return self.profiles_dir / f"{profile_id}.sqlite3"

    def load_config(self) -> dict:
        if not self.config_path.is_file():
            return {"active_profile_id": None, "profiles": {}}
        try:
            data = json.loads(self.config_path.read_text(encoding="utf-8"))
        except Exception:
            return {"active_profile_id": None, "profiles": {}}
        if not isinstance(data, dict):
            return {"active_profile_id": None, "profiles": {}}
        data.setdefault("active_profile_id", None)
        data.setdefault("profiles", {})
        return data

    def save_config(self, data: dict) -> None:
        self.ensure_dirs()
        tmp = self.config_path.with_name(".config.tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, self.config_path)

    def list_profiles(self) -> list[VaultProfile]:
        with self._lock:
            cfg = self.load_config()
            return [VaultProfile.from_dict(p) for p in cfg["profiles"].values()]

    def get_profile(self, profile_id: str) -> Optional[VaultProfile]:
        with self._lock:
            cfg = self.load_config()
            raw = cfg["profiles"].get(profile_id)
            return VaultProfile.from_dict(raw) if raw else None

    def set_active_profile(self, profile_id: Optional[str]) -> None:
        with self._lock:
            cfg = self.load_config()
            if profile_id is None or profile_id in cfg["profiles"]:
                cfg["active_profile_id"] = profile_id
                self.save_config(cfg)

    def get_active_profile(self) -> Optional[VaultProfile]:
        with self._lock:
            cfg = self.load_config()
            pid = cfg.get("active_profile_id")
            if pid and pid in cfg["profiles"]:
                return VaultProfile.from_dict(cfg["profiles"][pid])
            if cfg["profiles"]:
                first = next(iter(cfg["profiles"].values()))
                return VaultProfile.from_dict(first)
            return None

    def upsert_profile(self, profile: VaultProfile, set_active: bool = True) -> VaultProfile:
        with self._lock:
            cfg = self.load_config()
            cfg["profiles"][profile.profile_id] = profile.to_dict()
            if set_active or not cfg.get("active_profile_id"):
                cfg["active_profile_id"] = profile.profile_id
            self.save_config(cfg)
            return profile

    def remove_profile(self, profile_id: str, delete_db: bool = False) -> None:
        with self._lock:
            cfg = self.load_config()
            cfg["profiles"].pop(profile_id, None)
            if cfg.get("active_profile_id") == profile_id:
                cfg["active_profile_id"] = next(iter(cfg["profiles"]), None)
            self.save_config(cfg)
        if delete_db:
            db_path = self.db_path_for(profile_id)
            if db_path.exists():
                db_path.unlink(missing_ok=True)

    def get_window_state(self) -> dict:
        with self._lock:
            cfg = self.load_config()
            raw = cfg.get("window_state")
            return dict(raw) if isinstance(raw, dict) else {}

    def save_window_state(self, window_state: dict) -> None:
        if not isinstance(window_state, dict):
            return
        with self._lock:
            cfg = self.load_config()
            cfg["window_state"] = dict(window_state)
            self.save_config(cfg)


@dataclass(slots=True)
class SyncItemRecord:
    """Запись о файле в снимке синхронизации."""

    rel_path: str
    cloud_path: Optional[str]
    cloud_rel_path: Optional[str]
    local_size: Optional[int]
    local_mtime_ns: Optional[int]
    local_sha256: Optional[str]
    cloud_size: Optional[int]
    cloud_modified: Optional[int]
    state: str  # 'synced' | 'cloud_only' | 'cloud_locked' | 'local_only'
    updated_at: int


@dataclass(slots=True)
class SyncFolderRecord:
    """Запись о папке в снимке синхронизации."""

    rel_path: str
    cloud_path: Optional[str]
    cloud_rel_path: Optional[str]
    state: str  # 'synced' | 'cloud_only' | 'cloud_locked' | 'local_only'
    updated_at: int


class SyncStateDB:
    """SQLite-база состояния синхронизации одного профиля."""

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS meta (
                    key TEXT PRIMARY KEY,
                    value TEXT
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS items (
                    rel_path TEXT PRIMARY KEY,
                    cloud_path TEXT,
                    cloud_rel_path TEXT,
                    local_size INTEGER,
                    local_mtime_ns INTEGER,
                    local_sha256 TEXT,
                    cloud_size INTEGER,
                    cloud_modified INTEGER,
                    state TEXT NOT NULL,
                    updated_at INTEGER NOT NULL
                )
                """
            )
            cur.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_items_cloud_rel
                ON items(cloud_rel_path)
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS folders (
                    rel_path TEXT PRIMARY KEY,
                    cloud_path TEXT,
                    cloud_rel_path TEXT,
                    state TEXT NOT NULL,
                    updated_at INTEGER NOT NULL
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS policies (
                    rel_path TEXT PRIMARY KEY,
                    policy TEXT NOT NULL,
                    is_dir INTEGER NOT NULL DEFAULT 0,
                    updated_at INTEGER NOT NULL
                )
                """
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ---------- Meta ----------

    def get_meta(self, key: str, default: Optional[str] = None) -> Optional[str]:
        with self._lock:
            row = self._conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
            return row["value"] if row else default

    def set_meta(self, key: str, value: Optional[str]) -> None:
        with self._lock:
            if value is None:
                self._conn.execute("DELETE FROM meta WHERE key = ?", (key,))
            else:
                self._conn.execute(
                    "INSERT INTO meta(key, value) VALUES(?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (key, str(value)),
                )
            self._conn.commit()

    # ---------- Items ----------

    def get_all_items(self) -> dict[str, SyncItemRecord]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM items").fetchall()
            return {
                row["rel_path"]: SyncItemRecord(
                    rel_path=row["rel_path"],
                    cloud_path=row["cloud_path"],
                    cloud_rel_path=row["cloud_rel_path"],
                    local_size=row["local_size"],
                    local_mtime_ns=row["local_mtime_ns"],
                    local_sha256=row["local_sha256"],
                    cloud_size=row["cloud_size"],
                    cloud_modified=row["cloud_modified"],
                    state=row["state"],
                    updated_at=row["updated_at"],
                )
                for row in rows
            }

    def get_item(self, rel_path: str) -> Optional[SyncItemRecord]:
        norm = normalize_rel_path(rel_path)
        with self._lock:
            row = self._conn.execute("SELECT * FROM items WHERE rel_path = ?", (norm,)).fetchone()
            if not row:
                return None
            return SyncItemRecord(
                rel_path=row["rel_path"],
                cloud_path=row["cloud_path"],
                cloud_rel_path=row["cloud_rel_path"],
                local_size=row["local_size"],
                local_mtime_ns=row["local_mtime_ns"],
                local_sha256=row["local_sha256"],
                cloud_size=row["cloud_size"],
                cloud_modified=row["cloud_modified"],
                state=row["state"],
                updated_at=row["updated_at"],
            )

    def upsert_item(self, record: SyncItemRecord) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO items(
                    rel_path, cloud_path, cloud_rel_path,
                    local_size, local_mtime_ns, local_sha256,
                    cloud_size, cloud_modified, state, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(rel_path) DO UPDATE SET
                    cloud_path = excluded.cloud_path,
                    cloud_rel_path = excluded.cloud_rel_path,
                    local_size = excluded.local_size,
                    local_mtime_ns = excluded.local_mtime_ns,
                    local_sha256 = excluded.local_sha256,
                    cloud_size = excluded.cloud_size,
                    cloud_modified = excluded.cloud_modified,
                    state = excluded.state,
                    updated_at = excluded.updated_at
                """,
                (
                    normalize_rel_path(record.rel_path),
                    record.cloud_path,
                    record.cloud_rel_path,
                    record.local_size,
                    record.local_mtime_ns,
                    record.local_sha256,
                    record.cloud_size,
                    record.cloud_modified,
                    record.state,
                    int(record.updated_at or time.time()),
                ),
            )
            self._conn.commit()

    def delete_item(self, rel_path: str) -> None:
        norm = normalize_rel_path(rel_path)
        with self._lock:
            self._conn.execute("DELETE FROM items WHERE rel_path = ?", (norm,))
            self._conn.commit()

    # ---------- Folders ----------

    def get_all_folders(self) -> dict[str, SyncFolderRecord]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM folders").fetchall()
            return {
                row["rel_path"]: SyncFolderRecord(
                    rel_path=row["rel_path"],
                    cloud_path=row["cloud_path"],
                    cloud_rel_path=row["cloud_rel_path"],
                    state=row["state"],
                    updated_at=row["updated_at"],
                )
                for row in rows
            }

    def upsert_folder(self, record: SyncFolderRecord) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO folders(rel_path, cloud_path, cloud_rel_path, state, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(rel_path) DO UPDATE SET
                    cloud_path = excluded.cloud_path,
                    cloud_rel_path = excluded.cloud_rel_path,
                    state = excluded.state,
                    updated_at = excluded.updated_at
                """,
                (
                    normalize_rel_path(record.rel_path),
                    record.cloud_path,
                    record.cloud_rel_path,
                    record.state,
                    int(record.updated_at or time.time()),
                ),
            )
            self._conn.commit()

    def delete_folder(self, rel_path: str) -> None:
        norm = normalize_rel_path(rel_path)
        with self._lock:
            self._conn.execute("DELETE FROM folders WHERE rel_path = ?", (norm,))
            self._conn.commit()

    # ---------- Policies (both / cloud_only / local_only) ----------

    def get_policies(self) -> dict[str, tuple[str, bool]]:
        """Возвращает словарь {rel_path: (policy, is_dir)}."""
        with self._lock:
            rows = self._conn.execute("SELECT rel_path, policy, is_dir FROM policies").fetchall()
            return {
                row["rel_path"]: (row["policy"], bool(row["is_dir"]))
                for row in rows
            }

    def set_policy(
        self,
        rel_path: str,
        policy: str,
        *,
        is_dir: bool = False,
        clear_children: bool = True,
    ) -> None:
        if policy not in VALID_POLICIES:
            raise ValueError(f"Неизвестная политика: {policy}")
        norm = normalize_rel_path(rel_path)
        now = int(time.time())
        with self._lock:
            if is_dir and clear_children:
                if norm:
                    self._conn.execute(
                        "DELETE FROM policies WHERE rel_path LIKE ?",
                        (f"{norm}/%",),
                    )
                else:
                    self._conn.execute("DELETE FROM policies WHERE rel_path != ''")

            # Корень по умолчанию 'both', поэтому явную запись 'both' в корне можно не хранить,
            # а для дочерних путей проверяем политику родителя: если совпадает с родителем,
            # правило не нужно, но хранить явное правило тоже безопасно; убираем избыточные.
            parent_policy = self._effective_policy_unlocked(
                norm.rsplit("/", 1)[0] if "/" in norm else ""
            ) if norm else "both"

            if (norm == "" and policy == "both") or (norm != "" and not is_dir and policy == parent_policy):
                self._conn.execute("DELETE FROM policies WHERE rel_path = ?", (norm,))
            else:
                self._conn.execute(
                    """
                    INSERT INTO policies(rel_path, policy, is_dir, updated_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(rel_path) DO UPDATE SET
                        policy = excluded.policy,
                        is_dir = excluded.is_dir,
                        updated_at = excluded.updated_at
                    """,
                    (norm, policy, int(is_dir), now),
                )
            self._conn.commit()

    def remove_policy(self, rel_path: str) -> None:
        norm = normalize_rel_path(rel_path)
        with self._lock:
            self._conn.execute("DELETE FROM policies WHERE rel_path = ?", (norm,))
            self._conn.commit()

    def _effective_policy_unlocked(self, rel_path: str) -> str:
        norm = normalize_rel_path(rel_path)
        rows = self._conn.execute("SELECT rel_path, policy FROM policies").fetchall()
        policies = {r["rel_path"]: r["policy"] for r in rows}
        return resolve_effective_policy(norm, policies)

    # ---------- Rename / Move helpers ----------

    @staticmethod
    def _escape_like_prefix(prefix: str) -> str:
        escaped = prefix.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        return f"{escaped}/%"

    @staticmethod
    def _swap_prefix(value: Optional[str], old_prefix: Optional[str], new_prefix: Optional[str]) -> Optional[str]:
        if value is None or not old_prefix or new_prefix is None:
            return value
        norm_val = value.strip("/")
        norm_old = old_prefix.strip("/")
        norm_new = new_prefix.strip("/")
        if norm_val == norm_old:
            return norm_new
        if norm_val.startswith(f"{norm_old}/"):
            tail = norm_val[len(norm_old) + 1 :]
            return f"{norm_new}/{tail}" if norm_new else tail
        return value

    def rename_folder_tree(
        self,
        old_rel: str,
        new_rel: str,
        *,
        old_cloud_path: Optional[str] = None,
        new_cloud_path: Optional[str] = None,
        old_cloud_rel: Optional[str] = None,
        new_cloud_rel: Optional[str] = None,
    ) -> None:
        """Атомарно переносит записи папки, вложенных файлов и политик на новый путь."""
        src = normalize_rel_path(old_rel)
        dst = normalize_rel_path(new_rel)
        if not src or not dst or src == dst:
            return
        like_pat = self._escape_like_prefix(src)
        now = int(time.time())

        with self._lock:
            # 1. Папки
            folder_rows = self._conn.execute(
                "SELECT * FROM folders WHERE rel_path = ? OR rel_path LIKE ? ESCAPE '\\'",
                (src, like_pat),
            ).fetchall()
            if folder_rows:
                self._conn.execute(
                    "DELETE FROM folders WHERE rel_path = ? OR rel_path LIKE ? ESCAPE '\\'",
                    (src, like_pat),
                )
                for row in folder_rows:
                    mapped_rel = self._swap_prefix(row["rel_path"], src, dst) or dst
                    mapped_cp = self._swap_prefix(row["cloud_path"], old_cloud_path, new_cloud_path)
                    mapped_cr = self._swap_prefix(row["cloud_rel_path"], old_cloud_rel, new_cloud_rel)
                    self._conn.execute(
                        """
                        INSERT INTO folders(rel_path, cloud_path, cloud_rel_path, state, updated_at)
                        VALUES (?, ?, ?, ?, ?)
                        ON CONFLICT(rel_path) DO UPDATE SET
                            cloud_path = excluded.cloud_path,
                            cloud_rel_path = excluded.cloud_rel_path,
                            state = excluded.state,
                            updated_at = excluded.updated_at
                        """,
                        (mapped_rel, mapped_cp, mapped_cr, row["state"], now),
                    )

            # 2. Файлы внутри папки
            item_rows = self._conn.execute(
                "SELECT * FROM items WHERE rel_path LIKE ? ESCAPE '\\'",
                (like_pat,),
            ).fetchall()
            if item_rows:
                self._conn.execute(
                    "DELETE FROM items WHERE rel_path LIKE ? ESCAPE '\\'",
                    (like_pat,),
                )
                for row in item_rows:
                    mapped_rel = self._swap_prefix(row["rel_path"], src, dst) or row["rel_path"]
                    mapped_cp = self._swap_prefix(row["cloud_path"], old_cloud_path, new_cloud_path)
                    mapped_cr = self._swap_prefix(row["cloud_rel_path"], old_cloud_rel, new_cloud_rel)
                    self._conn.execute(
                        """
                        INSERT INTO items(
                            rel_path, cloud_path, cloud_rel_path,
                            local_size, local_mtime_ns, local_sha256,
                            cloud_size, cloud_modified, state, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(rel_path) DO UPDATE SET
                            cloud_path = excluded.cloud_path,
                            cloud_rel_path = excluded.cloud_rel_path,
                            local_size = excluded.local_size,
                            local_mtime_ns = excluded.local_mtime_ns,
                            local_sha256 = excluded.local_sha256,
                            cloud_size = excluded.cloud_size,
                            cloud_modified = excluded.cloud_modified,
                            state = excluded.state,
                            updated_at = excluded.updated_at
                        """,
                        (
                            mapped_rel,
                            mapped_cp,
                            mapped_cr,
                            row["local_size"],
                            row["local_mtime_ns"],
                            row["local_sha256"],
                            row["cloud_size"],
                            row["cloud_modified"],
                            row["state"],
                            now,
                        ),
                    )

            # 3. Политики на папке и её дочерних элементах
            pol_rows = self._conn.execute(
                "SELECT * FROM policies WHERE rel_path = ? OR rel_path LIKE ? ESCAPE '\\'",
                (src, like_pat),
            ).fetchall()
            if pol_rows:
                self._conn.execute(
                    "DELETE FROM policies WHERE rel_path = ? OR rel_path LIKE ? ESCAPE '\\'",
                    (src, like_pat),
                )
                for row in pol_rows:
                    mapped_rel = self._swap_prefix(row["rel_path"], src, dst) or dst
                    self._conn.execute(
                        """
                        INSERT INTO policies(rel_path, policy, is_dir, updated_at)
                        VALUES (?, ?, ?, ?)
                        ON CONFLICT(rel_path) DO UPDATE SET
                            policy = excluded.policy,
                            is_dir = excluded.is_dir,
                            updated_at = excluded.updated_at
                        """,
                        (mapped_rel, row["policy"], row["is_dir"], now),
                    )

            self._conn.commit()

    def rename_item_record(
        self,
        old_rel: str,
        new_rel: str,
        *,
        new_cloud_path: Optional[str] = None,
        new_cloud_rel: Optional[str] = None,
    ) -> None:
        """Атомарно переносит запись одного файла и его явную политику на новый путь."""
        src = normalize_rel_path(old_rel)
        dst = normalize_rel_path(new_rel)
        if not src or not dst or src == dst:
            return
        now = int(time.time())

        with self._lock:
            row = self._conn.execute("SELECT * FROM items WHERE rel_path = ?", (src,)).fetchone()
            if row:
                self._conn.execute("DELETE FROM items WHERE rel_path = ?", (src,))
                cp = new_cloud_path if new_cloud_path is not None else row["cloud_path"]
                cr = new_cloud_rel if new_cloud_rel is not None else row["cloud_rel_path"]
                self._conn.execute(
                    """
                    INSERT INTO items(
                        rel_path, cloud_path, cloud_rel_path,
                        local_size, local_mtime_ns, local_sha256,
                        cloud_size, cloud_modified, state, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(rel_path) DO UPDATE SET
                        cloud_path = excluded.cloud_path,
                        cloud_rel_path = excluded.cloud_rel_path,
                        local_size = excluded.local_size,
                        local_mtime_ns = excluded.local_mtime_ns,
                        local_sha256 = excluded.local_sha256,
                        cloud_size = excluded.cloud_size,
                        cloud_modified = excluded.cloud_modified,
                        state = excluded.state,
                        updated_at = excluded.updated_at
                    """,
                    (
                        dst,
                        cp,
                        cr,
                        row["local_size"],
                        row["local_mtime_ns"],
                        row["local_sha256"],
                        row["cloud_size"],
                        row["cloud_modified"],
                        row["state"],
                        now,
                    ),
                )

            pol_row = self._conn.execute("SELECT * FROM policies WHERE rel_path = ?", (src,)).fetchone()
            if pol_row:
                self._conn.execute("DELETE FROM policies WHERE rel_path = ?", (src,))
                self._conn.execute(
                    """
                    INSERT INTO policies(rel_path, policy, is_dir, updated_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(rel_path) DO UPDATE SET
                        policy = excluded.policy,
                        is_dir = excluded.is_dir,
                        updated_at = excluded.updated_at
                    """,
                    (dst, pol_row["policy"], pol_row["is_dir"], now),
                )

            self._conn.commit()


def resolve_effective_policy(rel_path: str, policies: dict[str, str] | dict[str, tuple[str, bool]]) -> str:
    """Определяет эффективную политику пути по наиболее длинному совпадающему префиксу."""
    norm = normalize_rel_path(rel_path)
    candidates: list[str] = []
    if norm:
        parts = norm.split("/")
        for idx in range(len(parts), 0, -1):
            candidates.append("/".join(parts[:idx]))
    candidates.append("")

    for cand in candidates:
        if cand in policies:
            val = policies[cand]
            return val[0] if isinstance(val, tuple) else val
    return "both"


def has_explicit_non_root_policy(
    rel_path: str,
    policies: dict[str, str] | dict[str, tuple[str, bool]],
) -> bool:
    """Возвращает True, если для пути или его не-корневого предка явно задано правило."""
    norm = normalize_rel_path(rel_path)
    if not norm:
        return False
    parts = norm.split("/")
    for idx in range(len(parts), 0, -1):
        cand = "/".join(parts[:idx])
        if cand in policies:
            return True
    return False


def has_child_policy(dir_rel_path: str, policies: dict[str, tuple[str, bool]], target_policies: set[str]) -> bool:
    """Проверяет, есть ли внутри папки дочерние правила с заданными политиками."""
    norm = normalize_rel_path(dir_rel_path)
    prefix = f"{norm}/" if norm else ""
    for path, (pol, _) in policies.items():
        if not path:
            continue
        if (not prefix or path.startswith(prefix)) and path != norm and pol in target_policies:
            return True
    return False
