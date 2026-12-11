"""Интеграция с Windows Cloud Files API (cldapi.dll) для ModalCloud Drive.

Обеспечивает работу режима «Только в облаке» по модели Google Диск / OneDrive:
- файлы отображаются в Проводнике Windows (в т.ч. на диске M:) с реальным именем;
- дегидрированные файлы-заглушки (placeholders) занимают 0 байт на локальном диске;
- при открытии файла любым приложением Windows ядро вызывает callback FETCH_DATA,
  клиент скачивает и расшифровывает файл с Modal и передаёт данные в CfExecute;
- при переводе файла обратно в «Только в облаке» вызывается дегидрация
  (CfConvertToPlaceholder / CfDehydratePlaceholder), освобождающая место на диске
  без удаления файла из Проводника.
"""

from __future__ import annotations

import ctypes
import os
import threading
import time
import uuid
from ctypes import wintypes
from pathlib import Path
from typing import Callable, Optional

IS_WINDOWS = os.name == "nt"

# ================= Константы Win32 / Cloud Files API =================

CF_REGISTER_FLAG_NONE = 0x00000000
CF_REGISTER_FLAG_UPDATE = 0x00000001

CF_HYDRATION_POLICY_FULL = 0x0002
CF_HYDRATION_POLICY_MODIFIER_NONE = 0x0000
CF_HYDRATION_POLICY_MODIFIER_AUTO_DEHYDRATION_ALLOWED = 0x0004
CF_POPULATION_POLICY_FULL = 0x0002
CF_POPULATION_POLICY_ALWAYS_FULL = 0x0003
CF_POPULATION_POLICY_MODIFIER_NONE = 0x0000
CF_IN_SYNC_POLICY_NONE = 0x00000000
CF_HARDLINK_POLICY_NONE = 0x00000000
CF_PLACEHOLDER_MANAGEMENT_POLICY_DEFAULT = 0x00000000

CF_CONNECT_FLAG_NONE = 0x00000000
CF_CONNECT_FLAG_REQUIRE_PROCESS_INFO = 0x00000002
CF_CONNECT_FLAG_REQUIRE_FULL_FILE_PATH = 0x00000004

CF_CREATE_FLAG_NONE = 0x00000000
CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC = 0x00000002
CF_PLACEHOLDER_CREATE_FLAG_OVERWRITE = 0x00000008

CF_CONVERT_FLAG_NONE = 0x00000000
CF_CONVERT_FLAG_MARK_IN_SYNC = 0x00000001
CF_CONVERT_FLAG_DEHYDRATE = 0x00000002

CF_UPDATE_FLAG_NONE = 0x00000000
CF_UPDATE_FLAG_MARK_IN_SYNC = 0x00000002
CF_UPDATE_FLAG_DEHYDRATE = 0x00000004

CF_DEHYDRATE_FLAG_NONE = 0x00000000
CF_HYDRATE_FLAG_NONE = 0x00000000

CF_CALLBACK_TYPE_FETCH_DATA = 0
CF_CALLBACK_TYPE_CANCEL_FETCH_DATA = 2
CF_CALLBACK_TYPE_NONE = 0xFFFFFFFF

CF_OPERATION_TYPE_TRANSFER_DATA = 0
CF_OPERATION_TRANSFER_DATA_FLAG_NONE = 0x00000000

CF_PLACEHOLDER_STATE_NO_STATES = 0x00000000
CF_PLACEHOLDER_STATE_PLACEHOLDER = 0x00000001
CF_PLACEHOLDER_STATE_SYNC_ROOT = 0x00000002
CF_PLACEHOLDER_STATE_ESSENTIAL_PROP_PRESENT = 0x00000004
CF_PLACEHOLDER_STATE_IN_SYNC = 0x00000008
CF_PLACEHOLDER_STATE_PARTIAL = 0x00000010
CF_PLACEHOLDER_STATE_PARTIALLY_ON_DISK = 0x00000020
CF_PLACEHOLDER_STATE_INVALID = 0xFFFFFFFF

FILE_ATTRIBUTE_NORMAL = 0x00000080
FILE_ATTRIBUTE_OFFLINE = 0x00001000
FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x00400000
INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002
FILE_SHARE_DELETE = 0x00000004
OPEN_EXISTING = 3
FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value
INVALID_FILE_SIZE = 0xFFFFFFFF

STATUS_SUCCESS = 0x00000000
STATUS_UNSUCCESSFUL = -1073741823  # 0xC0000001
STATUS_CANCELLED = -1073741536  # 0xC0000120

# Эпоха FILETIME (1601-01-01) -> Unix epoch (1970-01-01) в 100-нс интервалах.
_EPOCH_AS_FILETIME = 116444736000000000


# ================= Структуры ctypes =================

class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]

    @classmethod
    def from_uuid(cls, u: uuid.UUID) -> "GUID":
        b = u.bytes_le
        g = cls()
        ctypes.memmove(ctypes.byref(g), b, 16)
        return g


class CF_SYNC_REGISTRATION(ctypes.Structure):
    _fields_ = [
        ("StructSize", wintypes.ULONG),
        ("ProviderName", wintypes.LPCWSTR),
        ("ProviderVersion", wintypes.LPCWSTR),
        ("SyncRootIdentity", ctypes.c_void_p),
        ("SyncRootIdentityLength", wintypes.DWORD),
        ("FileIdentity", ctypes.c_void_p),
        ("FileIdentityLength", wintypes.DWORD),
        ("ProviderId", GUID),
    ]


class CF_HYDRATION_POLICY(ctypes.Structure):
    _fields_ = [("Primary", wintypes.USHORT), ("Modifier", wintypes.USHORT)]


class CF_POPULATION_POLICY(ctypes.Structure):
    _fields_ = [("Primary", wintypes.USHORT), ("Modifier", wintypes.USHORT)]


class CF_SYNC_POLICIES(ctypes.Structure):
    _fields_ = [
        ("StructSize", wintypes.ULONG),
        ("Hydration", CF_HYDRATION_POLICY),
        ("Population", CF_POPULATION_POLICY),
        ("InSync", wintypes.ULONG),
        ("HardLink", wintypes.ULONG),
        ("PlaceholderManagement", wintypes.ULONG),
    ]


class CF_FS_METADATA(ctypes.Structure):
    class _BasicInfo(ctypes.Structure):
        _fields_ = [
            ("CreationTime", ctypes.c_int64),
            ("LastAccessTime", ctypes.c_int64),
            ("LastWriteTime", ctypes.c_int64),
            ("ChangeTime", ctypes.c_int64),
            ("FileAttributes", wintypes.DWORD),
        ]

    _fields_ = [("BasicInfo", _BasicInfo), ("FileSize", ctypes.c_int64)]


class CF_PLACEHOLDER_CREATE_INFO(ctypes.Structure):
    _fields_ = [
        ("RelativeFileName", wintypes.LPCWSTR),
        ("FsMetadata", CF_FS_METADATA),
        ("FileIdentity", ctypes.c_void_p),
        ("FileIdentityLength", wintypes.DWORD),
        ("Flags", wintypes.ULONG),
        ("Result", ctypes.c_long),
        ("CreateUsn", ctypes.c_int64),
    ]


class CF_PROCESS_INFO(ctypes.Structure):
    _fields_ = [
        ("StructSize", wintypes.ULONG),
        ("ProcessId", wintypes.DWORD),
        ("ImagePath", wintypes.LPCWSTR),
        ("PackageName", wintypes.LPCWSTR),
        ("ApplicationId", wintypes.LPCWSTR),
        ("CommandLine", wintypes.LPCWSTR),
        ("SessionId", wintypes.DWORD),
    ]


_BACKGROUND_FETCH_PROCESSES = frozenset({
    "explorer.exe",
    "searchhost.exe",
    "searchprotocolhost.exe",
    "searchindexer.exe",
    "searchfilterhost.exe",
    "msmpeng.exe",
    "nissrv.exe",
    "dllhost.exe",
    "prevhost.exe",
    "shellexperiencehost.exe",
    "startmenuexperiencehost.exe",
    "pickerhost.exe",
    "runtimebroker.exe",
    "backgroundtaskhost.exe",
    "svchost.exe",
    "taskhostw.exe",
    "consent.exe",
    "smartscreen.exe",
    "compattelrunner.exe",
    "werfault.exe",
})


class CF_CALLBACK_INFO(ctypes.Structure):
    _fields_ = [
        ("StructSize", wintypes.ULONG),
        ("ConnectionKey", ctypes.c_int64),
        ("CallbackContext", ctypes.c_void_p),
        ("VolumeGuidName", wintypes.LPCWSTR),
        ("VolumeDosName", wintypes.LPCWSTR),
        ("VolumeSerialNumber", wintypes.DWORD),
        ("SyncRootFileId", ctypes.c_int64),
        ("SyncRootIdentity", ctypes.c_void_p),
        ("SyncRootIdentityLength", wintypes.DWORD),
        ("FileId", ctypes.c_int64),
        ("FileSize", ctypes.c_int64),
        ("FileIdentity", ctypes.c_void_p),
        ("FileIdentityLength", wintypes.DWORD),
        ("NormalizedPath", wintypes.LPCWSTR),
        ("TransferKey", ctypes.c_int64),
        ("PriorityHint", ctypes.c_ubyte),
        ("CorrelationVector", ctypes.c_void_p),
        ("ProcessInfo", ctypes.c_void_p),
        ("RequestKey", ctypes.c_int64),
    ]


class _FetchDataParam(ctypes.Structure):
    _fields_ = [
        ("Flags", wintypes.ULONG),
        ("RequiredFileOffset", ctypes.c_int64),
        ("RequiredLength", ctypes.c_int64),
        ("OptionalFileOffset", ctypes.c_int64),
        ("OptionalLength", ctypes.c_int64),
        ("LastAccessTime", ctypes.c_int64),
    ]


class _ParamUnion(ctypes.Union):
    _fields_ = [("FetchData", _FetchDataParam), ("_raw", ctypes.c_byte * 64)]


class CF_CALLBACK_PARAMETERS(ctypes.Structure):
    _fields_ = [("ParamSize", wintypes.ULONG), ("Param", _ParamUnion)]


CF_CALLBACK = ctypes.WINFUNCTYPE(
    None,
    ctypes.POINTER(CF_CALLBACK_INFO),
    ctypes.POINTER(CF_CALLBACK_PARAMETERS),
)


class CF_CALLBACK_REGISTRATION(ctypes.Structure):
    _fields_ = [("Type", wintypes.ULONG), ("Callback", CF_CALLBACK)]


class CF_OPERATION_INFO(ctypes.Structure):
    _fields_ = [
        ("StructSize", wintypes.ULONG),
        ("Type", wintypes.ULONG),
        ("ConnectionKey", ctypes.c_int64),
        ("TransferKey", ctypes.c_int64),
        ("CorrelationVector", ctypes.c_void_p),
        ("SyncStatus", ctypes.c_void_p),
        ("RequestKey", ctypes.c_int64),
    ]


class _TransferDataOp(ctypes.Structure):
    _fields_ = [
        ("Flags", wintypes.ULONG),
        ("CompletionStatus", ctypes.c_long),
        ("Buffer", ctypes.c_void_p),
        ("Offset", ctypes.c_int64),
        ("Length", ctypes.c_int64),
    ]


class _OpParamUnion(ctypes.Union):
    _fields_ = [("TransferData", _TransferDataOp), ("_raw", ctypes.c_byte * 64)]


class CF_OPERATION_PARAMETERS(ctypes.Structure):
    _fields_ = [("ParamSize", wintypes.ULONG), ("Param", _OpParamUnion)]


class _WIN32_FIND_DATAW(ctypes.Structure):
    _fields_ = [
        ("dwFileAttributes", wintypes.DWORD),
        ("ftCreationTime", wintypes.FILETIME),
        ("ftLastAccessTime", wintypes.FILETIME),
        ("ftLastWriteTime", wintypes.FILETIME),
        ("nFileSizeHigh", wintypes.DWORD),
        ("nFileSizeLow", wintypes.DWORD),
        ("dwReserved0", wintypes.DWORD),
        ("dwReserved1", wintypes.DWORD),
        ("cFileName", wintypes.WCHAR * 260),
        ("cAlternateFileName", wintypes.WCHAR * 14),
    ]


# ================= Загрузка DLL =================

_cldapi = None
_kernel32 = None


def _ensure_dlls():
    global _cldapi, _kernel32
    if not IS_WINDOWS:
        return None, None
    if _cldapi is None:
        try:
            c = ctypes.WinDLL("cldapi.dll")
            c.CfRegisterSyncRoot.restype = ctypes.c_long
            c.CfUnregisterSyncRoot.restype = ctypes.c_long
            c.CfConnectSyncRoot.restype = ctypes.c_long
            c.CfDisconnectSyncRoot.restype = ctypes.c_long
            c.CfCreatePlaceholders.restype = ctypes.c_long
            c.CfConvertToPlaceholder.restype = ctypes.c_long
            c.CfUpdatePlaceholder.restype = ctypes.c_long
            c.CfDehydratePlaceholder.restype = ctypes.c_long
            c.CfHydratePlaceholder.restype = ctypes.c_long
            c.CfExecute.restype = ctypes.c_long
            c.CfGetPlaceholderStateFromAttributeTag.restype = wintypes.ULONG
            _cldapi = c
        except OSError:
            _cldapi = False
    if _kernel32 is None:
        k = ctypes.WinDLL("kernel32.dll", use_last_error=True)
        k.CreateFileW.restype = wintypes.HANDLE
        k.CreateFileW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.HANDLE,
        ]
        k.CloseHandle.argtypes = [wintypes.HANDLE]
        k.GetFileAttributesW.restype = wintypes.DWORD
        k.GetFileAttributesW.argtypes = [wintypes.LPCWSTR]
        k.GetCompressedFileSizeW.restype = wintypes.DWORD
        k.GetCompressedFileSizeW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD)]
        k.FindFirstFileW.restype = wintypes.HANDLE
        k.FindFirstFileW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(_WIN32_FIND_DATAW)]
        k.FindClose.argtypes = [wintypes.HANDLE]
        _kernel32 = k
    return (_cldapi if _cldapi else None), _kernel32


def is_cfapi_supported() -> bool:
    """Возвращает True, если Windows Cloud Files API (cldapi.dll) доступен."""
    if not IS_WINDOWS:
        return False
    c, _ = _ensure_dlls()
    return c is not None


def _ns_to_filetime(ns: int) -> int:
    if ns <= 0:
        return 0
    return _EPOCH_AS_FILETIME + (ns // 100)


def _check_hr(hr: int, op: str) -> None:
    if hr < 0:
        raise OSError(f"{op} failed: HRESULT 0x{hr & 0xFFFFFFFF:08x}")


def get_on_disk_size(path: Path) -> int:
    """Возвращает физически занимаемый размер файла на диске в байтах (0 для дегидрированного placeholder)."""
    if not IS_WINDOWS:
        try:
            return path.stat().st_size
        except OSError:
            return 0
    _, k = _ensure_dlls()
    if k is None:
        return 0
    high = wintypes.DWORD(0)
    low = k.GetCompressedFileSizeW(str(path), ctypes.byref(high))
    if low == INVALID_FILE_SIZE and ctypes.get_last_error() != 0:
        try:
            return path.stat().st_size
        except OSError:
            return 0
    return (high.value << 32) | low


def get_placeholder_state(path: Path) -> int:
    """Возвращает битовую маску CF_PLACEHOLDER_STATE для файла."""
    c, k = _ensure_dlls()
    if not c or not k:
        return CF_PLACEHOLDER_STATE_NO_STATES
    fd = _WIN32_FIND_DATAW()
    h = k.FindFirstFileW(str(path), ctypes.byref(fd))
    if h == INVALID_HANDLE_VALUE:
        return CF_PLACEHOLDER_STATE_NO_STATES
    k.FindClose(h)
    return int(c.CfGetPlaceholderStateFromAttributeTag(fd.dwFileAttributes, fd.dwReserved0))


def is_placeholder(path: Path) -> bool:
    """Проверяет, является ли файл cloud-placeholder (гидрированным или дегидрированным)."""
    if not IS_WINDOWS:
        return False
    state = get_placeholder_state(path)
    return bool(state != CF_PLACEHOLDER_STATE_INVALID and (state & CF_PLACEHOLDER_STATE_PLACEHOLDER))


def is_dehydrated_placeholder(path: Path) -> bool:
    """Возвращает True, если файл — дегидрированный placeholder (данные в облаке, подгружается по запросу)."""
    if not IS_WINDOWS:
        return False
    state = get_placeholder_state(path)
    if state != CF_PLACEHOLDER_STATE_INVALID and (state & CF_PLACEHOLDER_STATE_PLACEHOLDER):
        return bool(state & CF_PLACEHOLDER_STATE_PARTIAL)
    _, k = _ensure_dlls()
    if not k:
        return False
    attrs = k.GetFileAttributesW(str(path))
    if attrs == INVALID_FILE_ATTRIBUTES:
        return False
    if attrs & (FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | FILE_ATTRIBUTE_OFFLINE):
        return get_on_disk_size(path) == 0
    return False


# ================= SyncRoot провайдер =================

class CloudFilesSyncRoot:
    """Управляет SyncRoot в Windows Cloud Files API для локальной папки ModalCloud."""

    PROVIDER_GUID = uuid.UUID("7A1E9D4F-2026-4E12-B8C3-8F6C2B405D9A")

    def __init__(
        self,
        local_root: Path,
        fetch_cb: Callable[[str], bytes],
        *,
        provider_name: str = "ModalCloudDrive",
        provider_version: str = "1.0",
        sync_root_id: Optional[str] = None,
        log_cb: Optional[Callable[[str], None]] = None,
        hydrated_cb: Optional[Callable[[str, int], None]] = None,
        is_locked_cb: Optional[Callable[[str], bool]] = None,
    ) -> None:
        self.local_root = Path(local_root).resolve()
        self.fetch_cb = fetch_cb
        self.provider_name = provider_name
        self.provider_version = provider_version
        self.sync_root_id = (sync_root_id or "").strip()
        self.log_cb = log_cb
        self.hydrated_cb = hydrated_cb
        self.is_locked_cb = is_locked_cb

        self._conn_key: Optional[int] = None
        self._cb_table = None
        self._fetch_cb_ref = None
        self._cancel_cb_ref = None
        self._lock = threading.Lock()
        # Краткоживущий кэш для многочастейных FETCH_DATA одного файла.
        self._fetch_cache: dict[str, tuple[float, bytes]] = {}
        self._cache_lock = threading.Lock()
        self._inflight_locks: dict[str, threading.Lock] = {}

    def _log(self, msg: str) -> None:
        if self.log_cb:
            try:
                self.log_cb(msg)
            except Exception:
                pass

    @property
    def is_connected(self) -> bool:
        return self._conn_key is not None

    def connect(self) -> None:
        """Регистрирует (или обновляет) SyncRoot и подключает обработчик FETCH_DATA."""
        c, _ = _ensure_dlls()
        if not c:
            raise RuntimeError("Windows Cloud Files API (cldapi.dll) недоступен.")

        with self._lock:
            if self._conn_key is not None:
                return
            self.local_root.mkdir(parents=True, exist_ok=True)

            reg = CF_SYNC_REGISTRATION()
            reg.StructSize = ctypes.sizeof(CF_SYNC_REGISTRATION)
            reg.ProviderName = self.provider_name
            reg.ProviderVersion = self.provider_version
            reg.ProviderId = GUID.from_uuid(self.PROVIDER_GUID)
            sync_root_id_buf = None
            if self.sync_root_id:
                raw_id = self.sync_root_id.encode("utf-8")
                sync_root_id_buf = ctypes.create_string_buffer(raw_id, len(raw_id))
                reg.SyncRootIdentity = ctypes.cast(sync_root_id_buf, ctypes.c_void_p)
                reg.SyncRootIdentityLength = len(raw_id)

            pol = CF_SYNC_POLICIES()
            pol.StructSize = ctypes.sizeof(CF_SYNC_POLICIES)
            pol.Hydration.Primary = CF_HYDRATION_POLICY_FULL
            pol.Hydration.Modifier = CF_HYDRATION_POLICY_MODIFIER_AUTO_DEHYDRATION_ALLOWED
            pol.Population.Primary = CF_POPULATION_POLICY_ALWAYS_FULL
            pol.Population.Modifier = CF_POPULATION_POLICY_MODIFIER_NONE
            pol.InSync = CF_IN_SYNC_POLICY_NONE
            pol.HardLink = CF_HARDLINK_POLICY_NONE
            pol.PlaceholderManagement = CF_PLACEHOLDER_MANAGEMENT_POLICY_DEFAULT

            hr = c.CfRegisterSyncRoot(
                str(self.local_root),
                ctypes.byref(reg),
                ctypes.byref(pol),
                CF_REGISTER_FLAG_UPDATE,
            )
            _check_hr(hr, "CfRegisterSyncRoot")

            self._fetch_cb_ref = CF_CALLBACK(self._on_fetch_data)
            self._cancel_cb_ref = CF_CALLBACK(self._on_cancel_fetch_data)
            self._cb_table = (CF_CALLBACK_REGISTRATION * 3)(
                CF_CALLBACK_REGISTRATION(CF_CALLBACK_TYPE_FETCH_DATA, self._fetch_cb_ref),
                CF_CALLBACK_REGISTRATION(CF_CALLBACK_TYPE_CANCEL_FETCH_DATA, self._cancel_cb_ref),
                CF_CALLBACK_REGISTRATION(CF_CALLBACK_TYPE_NONE, CF_CALLBACK()),
            )

            conn_key = ctypes.c_int64(0)
            hr = c.CfConnectSyncRoot(
                str(self.local_root),
                self._cb_table,
                None,
                CF_CONNECT_FLAG_REQUIRE_FULL_FILE_PATH | CF_CONNECT_FLAG_REQUIRE_PROCESS_INFO,
                ctypes.byref(conn_key),
            )
            _check_hr(hr, "CfConnectSyncRoot")
            self._conn_key = conn_key.value

    def disconnect(self) -> None:
        """Отключает обработчик SyncRoot (placeholders остаются на диске)."""
        c, _ = _ensure_dlls()
        with self._lock:
            if self._conn_key is not None and c:
                try:
                    c.CfDisconnectSyncRoot(ctypes.c_int64(self._conn_key))
                except Exception:
                    pass
                self._conn_key = None
            self._cb_table = None
            self._fetch_cb_ref = None
            self._cancel_cb_ref = None
        with self._cache_lock:
            self._fetch_cache.clear()

    def unregister(self) -> None:
        """Полностью снимает регистрацию SyncRoot для папки."""
        self.disconnect()
        c, _ = _ensure_dlls()
        if c:
            try:
                c.CfUnregisterSyncRoot(str(self.local_root))
            except Exception:
                pass

    def _resolve_rel_from_cb(self, info: CF_CALLBACK_INFO) -> str:
        # Приоритетно берём актуальный NormalizedPath (после переименования папки/файла
        # Windows сразу отдаёт новый путь, даже если FileIdentity ещё не обновлён).
        if info.NormalizedPath:
            norm = str(info.NormalizedPath).replace("\\", "/")
            root_tail = str(self.local_root).replace("\\", "/")
            if ":" in root_tail:
                root_tail = root_tail.split(":", 1)[1]
            root_tail = root_tail.rstrip("/")
            if root_tail and norm.lower().startswith(root_tail.lower() + "/"):
                rel = norm[len(root_tail) + 1 :].strip("/")
                if rel:
                    return rel
        if info.FileIdentity and info.FileIdentityLength > 0:
            raw = ctypes.string_at(info.FileIdentity, info.FileIdentityLength)
            try:
                ident = raw.decode("utf-8").strip("/")
                if ident:
                    return ident
            except UnicodeDecodeError:
                pass
        return ""

    def _get_cached_payload(self, rel_path: str) -> bytes:
        with self._cache_lock:
            now = time.monotonic()
            # Чистим устаревшие записи (> 15 сек).
            expired = [k for k, (ts, _) in self._fetch_cache.items() if now - ts > 15.0]
            for k in expired:
                self._fetch_cache.pop(k, None)
            hit = self._fetch_cache.get(rel_path)
            if hit is not None:
                return hit[1]
            file_lock = self._inflight_locks.setdefault(rel_path, threading.Lock())

        with file_lock:
            with self._cache_lock:
                hit = self._fetch_cache.get(rel_path)
                if hit is not None:
                    return hit[1]
            data = self.fetch_cb(rel_path)
            with self._cache_lock:
                self._fetch_cache[rel_path] = (time.monotonic(), data)
            return data

    def _on_cancel_fetch_data(self, cb_info_ptr, cb_params_ptr) -> None:
        return

    @staticmethod
    def _extract_process_name(info: CF_CALLBACK_INFO) -> str:
        if not info.ProcessInfo:
            return ""
        try:
            proc_info = CF_PROCESS_INFO.from_address(info.ProcessInfo)
            img = str(proc_info.ImagePath or "")
            if not img:
                return ""
            return img.replace("\\", "/").rsplit("/", 1)[-1].lower()
        except Exception:
            return ""

    def _on_fetch_data(self, cb_info_ptr, cb_params_ptr) -> None:
        c, _ = _ensure_dlls()
        if not c:
            return
        info = cb_info_ptr.contents
        params = cb_params_ptr.contents.Param.FetchData
        rel_path = self._resolve_rel_from_cb(info)
        req_off = int(params.RequiredFileOffset)
        req_len = int(params.RequiredLength)

        if self.is_locked_cb and rel_path:
            proc_name = self._extract_process_name(info)
            try:
                is_locked = bool(self.is_locked_cb(rel_path))
            except Exception:
                is_locked = False
            if is_locked:
                if not proc_name or proc_name in _BACKGROUND_FETCH_PROCESSES:
                    self._log(
                        f"Пропущен фоновый запрос ({proc_name or 'system'}) к защищённому файлу «{rel_path}»"
                    )
                    self._transfer_data(
                        c,
                        info.ConnectionKey,
                        info.TransferKey,
                        info.RequestKey,
                        req_off,
                        b"",
                        STATUS_CANCELLED,
                        length=req_len,
                    )
                    return
                self._log(f"Запрос доступа к защищённому файлу «{rel_path}» (процесс: {proc_name})")

        try:
            payload = self._get_cached_payload(rel_path)
            total_len = len(payload)

            # Если размер расшифрованного файла меньше оценки (например, при первом открытии),
            # корректируем передачу в рамках доступных байт без выхода за пределы буфера.
            end = min(req_off + req_len, total_len)
            chunk = payload[req_off:end] if req_off < total_len else b""

            # Если файл оказался меньше ожидаемого FileSize placeholder-а,
            # обновляем FileSize? Нет, TransferData требует ровно req_len (или завершаем сколько есть).
            # Чтобы TransferData не вернул ошибку при остатке, если req_len > len(chunk) из-за оценки:
            if len(chunk) < req_len:
                # Добиваем нулями? Нет, лучше заранее передавать точный размер или
                # обновить placeholder после гидрации — но для точного совпадения
                # дополним только если иначе Windows заблокирует чтение; на практике
                # лучше предварительно передавать точный plain_size когда он известен.
                chunk = chunk + (b"\x00" * (req_len - len(chunk)))

            hr = self._transfer_data(
                c,
                info.ConnectionKey,
                info.TransferKey,
                info.RequestKey,
                req_off,
                chunk,
                STATUS_SUCCESS,
            )
            if hr < 0:
                self._log(
                    f"CfExecute(TRANSFER_DATA) failed for «{rel_path}»: HRESULT 0x{hr & 0xFFFFFFFF:08x}"
                )
            if self.hydrated_cb and rel_path and req_off + req_len >= info.FileSize:
                try:
                    self.hydrated_cb(rel_path, total_len)
                except Exception:
                    pass
        except PermissionError as exc:
            self._log(f"Требуется пароль для «{rel_path}»: {exc}")
            self._transfer_data(
                c,
                info.ConnectionKey,
                info.TransferKey,
                info.RequestKey,
                req_off,
                b"",
                STATUS_CANCELLED,
                length=req_len,
            )
        except Exception as exc:
            self._log(f"Ошибка подгрузки по запросу «{rel_path}»: {exc}")
            hr = self._transfer_data(
                c,
                info.ConnectionKey,
                info.TransferKey,
                info.RequestKey,
                req_off,
                b"",
                STATUS_UNSUCCESSFUL,
                length=req_len,
            )
            if hr < 0:
                self._log(
                    f"CfExecute(TRANSFER_DATA/error) failed for «{rel_path}»: HRESULT 0x{hr & 0xFFFFFFFF:08x}"
                )

    @staticmethod
    def _transfer_data(
        c,
        conn_key: int,
        transfer_key: int,
        request_key: int,
        offset: int,
        data: bytes,
        status: int,
        length: Optional[int] = None,
    ) -> int:
        op_info = CF_OPERATION_INFO()
        op_info.StructSize = ctypes.sizeof(CF_OPERATION_INFO)
        op_info.Type = CF_OPERATION_TYPE_TRANSFER_DATA
        op_info.ConnectionKey = conn_key
        op_info.TransferKey = transfer_key
        op_info.RequestKey = request_key

        op_params = CF_OPERATION_PARAMETERS()
        op_params.ParamSize = CF_OPERATION_PARAMETERS.Param.offset + ctypes.sizeof(_TransferDataOp)
        op_params.Param.TransferData.Flags = CF_OPERATION_TRANSFER_DATA_FLAG_NONE
        op_params.Param.TransferData.CompletionStatus = status

        if status == STATUS_SUCCESS and data:
            buf = ctypes.create_string_buffer(data, len(data))
            op_params.Param.TransferData.Buffer = ctypes.cast(buf, ctypes.c_void_p)
            op_params.Param.TransferData.Offset = offset
            op_params.Param.TransferData.Length = len(data)
        else:
            op_params.Param.TransferData.Buffer = None
            op_params.Param.TransferData.Offset = offset
            op_params.Param.TransferData.Length = int(length if length is not None else len(data))

        return int(c.CfExecute(ctypes.byref(op_info), ctypes.byref(op_params)))

    def _open_reparse_handle(self, path: Path, write: bool = True):
        _, k = _ensure_dlls()
        access = GENERIC_READ | (GENERIC_WRITE if write else 0)
        h = k.CreateFileW(
            str(path),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
        if h == INVALID_HANDLE_VALUE:
            err = ctypes.get_last_error()
            raise OSError(f"CreateFileW({path}) failed: winerror={err}")
        return h

    def create_placeholder(self, rel_path: str, file_size: int, mtime_ns: int = 0) -> bool:
        """Создаёт дегидрированный файл-заглушку (0 Б на диске) в local_root."""
        c, _ = _ensure_dlls()
        if not c:
            return False

        rel_norm = rel_path.replace("\\", "/").strip("/")
        if not rel_norm:
            return False

        target = self.local_root / rel_norm
        target.parent.mkdir(parents=True, exist_ok=True)

        if target.exists():
            return self.dehydrate_file(rel_norm, file_identity=rel_norm)

        ft = _ns_to_filetime(mtime_ns)
        ident = rel_norm.encode("utf-8")
        ident_buf = ctypes.create_string_buffer(ident, len(ident))

        item = CF_PLACEHOLDER_CREATE_INFO()
        item.RelativeFileName = target.name
        item.FsMetadata.BasicInfo.FileAttributes = FILE_ATTRIBUTE_NORMAL
        item.FsMetadata.BasicInfo.CreationTime = ft
        item.FsMetadata.BasicInfo.LastAccessTime = ft
        item.FsMetadata.BasicInfo.LastWriteTime = ft
        item.FsMetadata.BasicInfo.ChangeTime = ft
        item.FsMetadata.FileSize = max(0, int(file_size))
        item.FileIdentity = ctypes.cast(ident_buf, ctypes.c_void_p)
        item.FileIdentityLength = len(ident)
        item.Flags = CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC | CF_PLACEHOLDER_CREATE_FLAG_OVERWRITE

        processed = wintypes.DWORD(0)
        hr = c.CfCreatePlaceholders(
            str(target.parent),
            ctypes.byref(item),
            1,
            CF_CREATE_FLAG_NONE,
            ctypes.byref(processed),
        )
        _check_hr(hr, f"CfCreatePlaceholders({rel_norm})")
        _check_hr(item.Result, f"CfCreatePlaceholders.Item({rel_norm})")
        return True

    def dehydrate_file(self, rel_path: str, file_identity: Optional[str] = None) -> bool:
        """Конвертирует локальный файл в placeholder (если ещё нет) и дегидрирует его (0 Б на диске)."""
        c, k = _ensure_dlls()
        if not c or not k:
            return False

        rel_norm = rel_path.replace("\\", "/").strip("/")
        target = self.local_root / rel_norm
        if not target.is_file():
            return False

        if is_dehydrated_placeholder(target):
            return True

        ident = (file_identity or rel_norm).encode("utf-8")
        ident_buf = ctypes.create_string_buffer(ident, len(ident))

        h = self._open_reparse_handle(target, write=True)
        try:
            if not is_placeholder(target):
                usn = ctypes.c_int64(0)
                hr = c.CfConvertToPlaceholder(
                    h,
                    ctypes.cast(ident_buf, ctypes.c_void_p),
                    len(ident),
                    CF_CONVERT_FLAG_MARK_IN_SYNC | CF_CONVERT_FLAG_DEHYDRATE,
                    ctypes.byref(usn),
                    None,
                )
                _check_hr(hr, f"CfConvertToPlaceholder({rel_norm})")
            else:
                hr = c.CfDehydratePlaceholder(
                    h,
                    ctypes.c_int64(0),
                    ctypes.c_int64(-1),
                    CF_DEHYDRATE_FLAG_NONE,
                    None,
                )
                if hr < 0:
                    # Windows (0x800701b2) может временно запрещать дегидрацию сразу после чтения:
                    # пересоздаём дегидрированный placeholder с теми же метаданными.
                    st = target.stat()
                    k.CloseHandle(h)
                    h = None
                    target.unlink(missing_ok=True)
                    return self.create_placeholder(rel_norm, st.st_size, st.st_mtime_ns)
            return True
        finally:
            if h is not None:
                k.CloseHandle(h)

    def hydrate_file(self, rel_path: str) -> bool:
        """Принудительно гидрирует placeholder (скачивает содержимое на диск)."""
        c, k = _ensure_dlls()
        if not c or not k:
            return False

        rel_norm = rel_path.replace("\\", "/").strip("/")
        target = self.local_root / rel_norm
        if not target.is_file():
            return False

        h = self._open_reparse_handle(target, write=False)
        try:
            hr = c.CfHydratePlaceholder(
                h,
                ctypes.c_int64(0),
                ctypes.c_int64(-1),
                CF_HYDRATE_FLAG_NONE,
                None,
            )
            _check_hr(hr, f"CfHydratePlaceholder({rel_norm})")
            return True
        finally:
            k.CloseHandle(h)

    def update_placeholder_metadata(
        self,
        rel_path: str,
        file_size: int,
        mtime_ns: int = 0,
        *,
        dehydrate: bool = True,
    ) -> bool:
        """Обновляет метаданные (размер/время) существующего placeholder-а."""
        c, k = _ensure_dlls()
        if not c or not k:
            return False

        rel_norm = rel_path.replace("\\", "/").strip("/")
        target = self.local_root / rel_norm
        if not target.is_file():
            return False

        ident = rel_norm.encode("utf-8")
        ident_buf = ctypes.create_string_buffer(ident, len(ident))
        ft = _ns_to_filetime(mtime_ns)
        meta = CF_FS_METADATA()
        meta.BasicInfo.FileAttributes = FILE_ATTRIBUTE_NORMAL
        meta.BasicInfo.CreationTime = ft
        meta.BasicInfo.LastAccessTime = ft
        meta.BasicInfo.LastWriteTime = ft
        meta.BasicInfo.ChangeTime = ft
        meta.FileSize = max(0, int(file_size))

        flags = CF_UPDATE_FLAG_MARK_IN_SYNC | (CF_UPDATE_FLAG_DEHYDRATE if dehydrate else 0)
        h = self._open_reparse_handle(target, write=True)
        try:
            usn = ctypes.c_int64(0)
            hr = c.CfUpdatePlaceholder(
                h,
                ctypes.byref(meta),
                ctypes.cast(ident_buf, ctypes.c_void_p),
                len(ident),
                None,
                0,
                flags,
                ctypes.byref(usn),
                None,
            )
            _check_hr(hr, f"CfUpdatePlaceholder({rel_norm})")
            return True
        finally:
            k.CloseHandle(h)
