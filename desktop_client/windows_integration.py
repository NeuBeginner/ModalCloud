"""Интеграция ModalCloud Drive с Windows и Проводником.

Включает только безопасные механизмы уровня текущего пользователя (без прав администратора):
- шифрование сохранённого пароля через Windows DPAPI (CryptProtectData);
- подключение и отключение буквы диска через DefineDosDeviceW;
- удаление локальных файлов в Корзину Windows (SHFileOperationW);
- генерация иконки, оформление папки (desktop.ini), закрепление в левой панели
  Проводника Windows (HKCU CLSID) и опциональное контекстное меню Проводника;
- локальный IPC-канал (127.0.0.1) для мгновенной передачи команд из контекстного меню.
"""

from __future__ import annotations

import base64
import ctypes
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import webbrowser
from ctypes import wintypes
from pathlib import Path
from typing import Callable, Optional

from PIL import Image, ImageDraw

IS_WINDOWS = os.name == "nt"

# Уникальный стабильный GUID для отображения ModalCloud в левой панели Проводника (HKCU).
EXPLORER_CLSID = "{8F6C2B40-5D9A-4E12-B8C3-7A1E9D4F2026}"
SHELL_FOLDER_INSTANCE_CLSID = "{0E5AAE11-A475-4c5b-AB00-C66DE400274E}"
CONTEXT_MENU_CLSID = "{9A4E8F12-3B7D-4C91-A2E5-8F6C2B402026}"
APP_USER_MODEL_ID = "ModalCloud.Drive.Desktop"


def set_process_app_user_model_id(app_id: str = APP_USER_MODEL_ID) -> bool:
    """Задаёт уникальный AppUserModelID процесса в Windows.

    Нужно вызывать до создания GUI-окон, чтобы Windows не группировала окно
    ModalCloud Drive под чужие закреплённые ярлыки pythonw.exe на панели задач.
    """
    if not IS_WINDOWS:
        return False
    try:
        hr = ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(str(app_id))
        return hr == 0
    except Exception:
        return False


# ================= Windows DPAPI (шифрование пароля под учётку Windows) =================

class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_char)),
    ]


def dpapi_encrypt(plaintext: str) -> str:
    """Шифрует строку с помощью Windows DPAPI (доступна только текущему пользователю Windows)."""
    if not plaintext:
        return ""
    if not IS_WINDOWS:
        raise RuntimeError("DPAPI доступен только в Windows.")

    raw = plaintext.encode("utf-8")
    in_buf = ctypes.create_string_buffer(raw, len(raw))
    in_blob = _DATA_BLOB(len(raw), ctypes.cast(in_buf, ctypes.POINTER(ctypes.c_char)))
    out_blob = _DATA_BLOB()

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    if not crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "ModalCloudDrive",
        None,
        None,
        None,
        0x01,  # CRYPTPROTECT_UI_FORBIDDEN
        ctypes.byref(out_blob),
    ):
        raise OSError("Не удалось зашифровать пароль через Windows DPAPI.")

    try:
        encrypted = ctypes.string_at(out_blob.pbData, out_blob.cbData)
        return base64.b64encode(encrypted).decode("ascii")
    finally:
        kernel32.LocalFree(out_blob.pbData)


def dpapi_decrypt(token_b64: str) -> str:
    """Расшифровывает строку, зашифрованную через dpapi_encrypt."""
    if not token_b64:
        return ""
    if not IS_WINDOWS:
        return ""

    raw = base64.b64decode(token_b64)
    in_buf = ctypes.create_string_buffer(raw, len(raw))
    in_blob = _DATA_BLOB(len(raw), ctypes.cast(in_buf, ctypes.POINTER(ctypes.c_char)))
    out_blob = _DATA_BLOB()

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    if not crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        None,
        None,
        None,
        0x01,
        ctypes.byref(out_blob),
    ):
        raise OSError("Не удалось расшифровать сохранённый пароль (DPAPI).")

    try:
        decrypted = ctypes.string_at(out_blob.pbData, out_blob.cbData)
        return decrypted.decode("utf-8")
    finally:
        kernel32.LocalFree(out_blob.pbData)


# ================= Буква диска в Проводнике Windows (DefineDosDeviceW) =================

def list_used_drive_letters() -> set[str]:
    """Возвращает множество занятых букв дисков (например {'C:', 'D:'})."""
    if not IS_WINDOWS:
        return set()
    mask = ctypes.windll.kernel32.GetLogicalDrives()
    used: set[str] = set()
    for i in range(26):
        if mask & (1 << i):
            used.add(f"{chr(65 + i)}:")
    return used


def _normalize_drive_letter(letter: str) -> str:
    clean = (letter or "").strip().upper().rstrip("\\/")
    if len(clean) == 1 and clean.isalpha():
        clean = f"{clean}:"
    if len(clean) == 2 and clean[0].isalpha() and clean[1] == ":":
        return clean
    return ""


def query_dos_device(letter: str) -> str:
    if not IS_WINDOWS:
        return ""
    norm = _normalize_drive_letter(letter)
    if not norm:
        return ""
    buf = ctypes.create_unicode_buffer(1024)
    res = ctypes.windll.kernel32.QueryDosDeviceW(norm, buf, 1024)
    if res == 0:
        return ""
    return buf.value


def pick_free_drive_letter(preferred: str = "M:", exclude: Optional[set[str]] = None) -> str:
    """Выбирает предпочтительную или первую свободную букву диска (M..Z, D..L)."""
    used = list_used_drive_letters()
    if exclude:
        used |= {_normalize_drive_letter(x) for x in exclude if _normalize_drive_letter(x)}
    pref = _normalize_drive_letter(preferred)
    if pref and pref not in used:
        return pref
    candidates = [f"{chr(c)}:" for c in range(ord("M"), ord("Z") + 1)] + [
        f"{chr(c)}:" for c in range(ord("D"), ord("M"))
    ]
    for cand in candidates:
        if cand not in used:
            return cand
    return ""


def _notify_shell_drive(letter: str, added: bool) -> None:
    if not IS_WINDOWS:
        return
    try:
        shcne = 0x00000100 if added else 0x00000080  # SHCNE_DRIVEADD / SHCNE_DRIVEREMOVED
        shcnf_pathw = 0x0005
        ctypes.windll.shell32.SHChangeNotify(shcne, shcnf_pathw, f"{letter}\\", None)
    except Exception:
        pass


def mount_drive_letter(local_dir: Path, preferred_letter: str = "AUTO") -> tuple[bool, str]:
    """Подключает локальную папку как букву диска в Проводнике Windows."""
    if not IS_WINDOWS:
        return False, "Подключение буквы диска поддерживается только в Windows."

    target_dir = str(Path(local_dir).resolve())
    norm = _normalize_drive_letter(preferred_letter)
    if not norm or preferred_letter.strip().upper() == "AUTO":
        norm = pick_free_drive_letter("M:")
        if not norm:
            return False, "Нет свободных букв дисков."
    else:
        existing = query_dos_device(norm)
        if existing:
            expected_prefix = f"\\??\\{target_dir}".lower()
            if existing.lower().rstrip("\\") == expected_prefix.rstrip("\\"):
                return True, norm
            alt = pick_free_drive_letter(norm)
            if not alt:
                return False, f"Буква {norm} уже занята."
            norm = alt

    ok = ctypes.windll.kernel32.DefineDosDeviceW(0, norm, target_dir)
    if not ok:
        err = ctypes.get_last_error()
        return False, f"Ошибка DefineDosDeviceW ({err})."
    _notify_shell_drive(norm, added=True)
    return True, norm


def unmount_drive_letter(letter: str) -> bool:
    """Отключает виртуальную букву диска из Проводника Windows."""
    if not IS_WINDOWS:
        return False
    norm = _normalize_drive_letter(letter)
    if not norm:
        return False
    ok = bool(ctypes.windll.kernel32.DefineDosDeviceW(0x00000002, norm, None))  # DDD_REMOVE_DEFINITION
    if ok:
        _notify_shell_drive(norm, added=False)
    return ok


# ================= Корзина Windows (безопасное удаление) =================

class _SHFILEOPSTRUCTW(ctypes.Structure):
    _fields_ = [
        ("hwnd", wintypes.HWND),
        ("wFunc", wintypes.UINT),
        ("pFrom", wintypes.LPCWSTR),
        ("pTo", wintypes.LPCWSTR),
        ("fFlags", wintypes.WORD),
        ("fAnyOperationsAborted", wintypes.BOOL),
        ("hNameMappings", ctypes.c_void_p),
        ("lpszProgressTitle", wintypes.LPCWSTR),
    ]


def move_to_windows_recycle_bin(path: Path) -> bool:
    """Отправляет файл или папку в Корзину Windows. Возвращает False при недоступности."""
    if not IS_WINDOWS or not path.exists():
        return False
    try:
        full = str(path.resolve())
        op = _SHFILEOPSTRUCTW()
        op.hwnd = None
        op.wFunc = 3  # FO_DELETE
        op.pFrom = full + "\0\0"
        op.pTo = None
        op.fFlags = 0x0040 | 0x0010 | 0x0400 | 0x0004  # ALLOWUNDO | NOCONFIRMATION | NOERRORUI | SILENT
        res = ctypes.windll.shell32.SHFileOperationW(ctypes.byref(op))
        return res == 0 and not path.exists()
    except Exception:
        return False


# ================= Иконка, папка, панель навигации и контекстное меню =================

def create_modalcloud_icon_image(size: int = 128) -> Image.Image:
    """Рисует значок ModalCloud (зелёный щит/облако на тёмном фоне)."""
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    pad = max(2, size // 16)
    radius = size // 4
    draw.rounded_rectangle(
        [pad, pad, size - pad, size - pad],
        radius=radius,
        fill=(16, 24, 18, 255),
        outline=(52, 211, 153, 255),
        width=max(2, size // 24),
    )
    # Облако
    c = (52, 211, 153, 255)
    draw.ellipse([size * 0.20, size * 0.44, size * 0.50, size * 0.72], fill=c)
    draw.ellipse([size * 0.34, size * 0.30, size * 0.68, size * 0.64], fill=c)
    draw.ellipse([size * 0.52, size * 0.42, size * 0.80, size * 0.72], fill=c)
    draw.rectangle([size * 0.32, size * 0.52, size * 0.68, size * 0.72], fill=c)
    # Замок в центре облака
    lock_dark = (16, 24, 18, 255)
    draw.arc([size * 0.42, size * 0.44, size * 0.58, size * 0.58], 180, 360, fill=lock_dark, width=max(2, size // 28))
    draw.rounded_rectangle(
        [size * 0.40, size * 0.52, size * 0.60, size * 0.66],
        radius=max(2, size // 32),
        fill=lock_dark,
    )
    return img


def ensure_icon_file(app_dir: Path) -> Path:
    """Создаёт файл modalcloud.ico в каталоге приложения."""
    app_dir.mkdir(parents=True, exist_ok=True)
    ico_path = app_dir / "modalcloud.ico"
    if not ico_path.is_file():
        img = create_modalcloud_icon_image(256)
        img.save(str(ico_path), format="ICO", sizes=[(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
    return ico_path


def apply_folder_icon(local_dir: Path, icon_path: Path) -> None:
    """Настраивает иконку папки для Проводника Windows через desktop.ini."""
    if not IS_WINDOWS:
        return
    try:
        local_dir.mkdir(parents=True, exist_ok=True)
        ini_path = local_dir / "desktop.ini"
        content = (
            "[.ShellClassInfo]\r\n"
            f"IconResource={icon_path},0\r\n"
            "InfoTip=ModalCloud Private Vault\r\n"
        )
        # Если файл уже скрытый/системный, снимаем атрибуты перед перезаписью.
        if ini_path.exists():
            ctypes.windll.kernel32.SetFileAttributesW(str(ini_path), 0x80)  # NORMAL
        ini_path.write_text(content, encoding="utf-16")
        ctypes.windll.kernel32.SetFileAttributesW(str(ini_path), 0x02 | 0x04)  # HIDDEN | SYSTEM
        ctypes.windll.kernel32.SetFileAttributesW(str(local_dir), 0x01)  # READONLY (признак custom desktop.ini)
    except Exception:
        pass


def open_in_explorer(path: Path | str) -> None:
    """Открывает папку или диск в Проводнике Windows."""
    target = str(path)
    if IS_WINDOWS:
        subprocess.Popen(["explorer.exe", target])
    elif sys.platform == "darwin":
        subprocess.Popen(["open", target])
    else:
        subprocess.Popen(["xdg-open", target])


def resolve_profile_rel_path(local_dir: Path | str, target_path: Path | str, drive_letter: str = "") -> Optional[str]:
    """Преобразует путь файла/папки (включая путь через букву диска M:\\...) в rel_path."""
    root = Path(local_dir).resolve()
    target = Path(target_path)
    try:
        rel = target.resolve().relative_to(root)
        text = str(rel).replace("\\", "/")
        return "" if text == "." else text
    except ValueError:
        pass

    norm_drive = _normalize_drive_letter(drive_letter)
    if norm_drive:
        raw_str = str(target).replace("/", "\\")
        prefix = f"{norm_drive}\\"
        if raw_str.upper().startswith(prefix.upper()):
            tail = raw_str[len(prefix) :].replace("\\", "/").strip("/")
            return tail
        if raw_str.rstrip("\\").upper() == norm_drive.upper():
            return ""
    return None


def register_explorer_nav_pane(local_dir: Path, icon_path: Path, name: str = "ModalCloud") -> tuple[bool, str]:
    """Добавляет папку ModalCloud в левую панель навигации Проводника Windows (только HKCU)."""
    if not IS_WINDOWS:
        return False, "Доступно только в Windows."
    try:
        import winreg

        target = str(Path(local_dir).resolve())
        base_key = rf"Software\Classes\CLSID\{EXPLORER_CLSID}"

        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, base_key) as k:
            winreg.SetValueEx(k, None, 0, winreg.REG_SZ, name)
            winreg.SetValueEx(k, "System.IsPinnedToNameSpaceTree", 0, winreg.REG_DWORD, 1)
            winreg.SetValueEx(k, "SortOrderIndex", 0, winreg.REG_DWORD, 0x42)

        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, rf"{base_key}\DefaultIcon") as k:
            winreg.SetValueEx(k, None, 0, winreg.REG_SZ, f"{icon_path},0")

        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, rf"{base_key}\InProcServer32") as k:
            winreg.SetValueEx(k, None, 0, winreg.REG_EXPAND_SZ, r"%SystemRoot%\system32\shell32.dll")
            winreg.SetValueEx(k, "ThreadingModel", 0, winreg.REG_SZ, "Apartment")

        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, rf"{base_key}\Instance") as k:
            winreg.SetValueEx(k, "CLSID", 0, winreg.REG_SZ, SHELL_FOLDER_INSTANCE_CLSID)

        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, rf"{base_key}\Instance\InitPropertyBag") as k:
            winreg.SetValueEx(k, "Attributes", 0, winreg.REG_DWORD, 0x11)
            winreg.SetValueEx(k, "TargetFolderPath", 0, winreg.REG_SZ, target)

        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, rf"{base_key}\ShellFolder") as k:
            winreg.SetValueEx(k, "FolderValueFlags", 0, winreg.REG_DWORD, 0x28)
            winreg.SetValueEx(k, "Attributes", 0, winreg.REG_DWORD, 0xF080004D)

        ns_key = rf"Software\Microsoft\Windows\CurrentVersion\Explorer\Desktop\NameSpace\{EXPLORER_CLSID}"
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, ns_key) as k:
            winreg.SetValueEx(k, None, 0, winreg.REG_SZ, name)

        hide_key = r"Software\Microsoft\Windows\CurrentVersion\Explorer\HideDesktopIcons\NewStartPanel"
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, hide_key) as k:
            winreg.SetValueEx(k, EXPLORER_CLSID, 0, winreg.REG_DWORD, 1)

        apply_folder_icon(Path(target), icon_path)
        ctypes.windll.shell32.SHChangeNotify(0x08000000, 0x0000, None, None)  # SHCNE_ASSOCCHANGED
        return True, "Значок ModalCloud добавлен в левую панель Проводника."
    except Exception as exc:
        return False, f"Ошибка записи в реестр HKCU: {exc}"


def is_explorer_nav_pane_registered() -> bool:
    if not IS_WINDOWS:
        return False
    try:
        import winreg
        ns_key = rf"Software\Microsoft\Windows\CurrentVersion\Explorer\Desktop\NameSpace\{EXPLORER_CLSID}"
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, ns_key):
            return True
    except OSError:
        return False


def _delete_reg_tree(root, subkey: str) -> None:
    import winreg
    try:
        with winreg.OpenKey(root, subkey, 0, winreg.KEY_ALL_ACCESS) as key:
            while True:
                try:
                    child = winreg.EnumKey(key, 0)
                    _delete_reg_tree(root, f"{subkey}\\{child}")
                except OSError:
                    break
        winreg.DeleteKey(root, subkey)
    except OSError:
        pass


def unregister_explorer_nav_pane() -> tuple[bool, str]:
    """Удаляет значок ModalCloud из левой панели Проводника Windows."""
    if not IS_WINDOWS:
        return False, "Доступно только в Windows."
    try:
        import winreg
        _delete_reg_tree(winreg.HKEY_CURRENT_USER, rf"Software\Classes\CLSID\{EXPLORER_CLSID}")
        _delete_reg_tree(
            winreg.HKEY_CURRENT_USER,
            rf"Software\Microsoft\Windows\CurrentVersion\Explorer\Desktop\NameSpace\{EXPLORER_CLSID}",
        )
        try:
            hide_key = r"Software\Microsoft\Windows\CurrentVersion\Explorer\HideDesktopIcons\NewStartPanel"
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, hide_key, 0, winreg.KEY_ALL_ACCESS) as k:
                winreg.DeleteValue(k, EXPLORER_CLSID)
        except OSError:
            pass
        ctypes.windll.shell32.SHChangeNotify(0x08000000, 0x0000, None, None)
        return True, "Значок ModalCloud удалён из панели Проводника."
    except Exception as exc:
        return False, f"Ошибка удаления из реестра: {exc}"


def _pythonw_executable() -> str:
    exe = Path(sys.executable)
    pw = exe.with_name("pythonw.exe")
    return str(pw) if pw.is_file() else str(exe)


def _compile_shell_extension(project_root: Path, out_dll: Path) -> None:
    """Компилирует COM Shell Extension (.NET 4 x64) с помощью встроенного csc.exe."""
    csc = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "Microsoft.NET" / "Framework64" / "v4.0.30319" / "csc.exe"
    if not csc.is_file():
        raise RuntimeError(f"Не найден компилятор {csc}")
    src = Path(project_root).resolve() / "desktop_client" / "shell_ext" / "ModalCloudShellExt.cs"
    if not src.is_file():
        raise RuntimeError(f"Не найден исходный файл {src}")
    out_dll.parent.mkdir(parents=True, exist_ok=True)
    res = subprocess.run(
        [str(csc), "/nologo", "/target:library", "/platform:x64", "/optimize+", f"/out:{out_dll}", str(src)],
        capture_output=True,
        text=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if res.returncode != 0:
        raise RuntimeError(f"Ошибка компиляции ShellExt: {(res.stdout or '') + (res.stderr or '')}")


def register_context_menu(project_root: Path, icon_path: Path) -> tuple[bool, str]:
    """Регистрирует динамическое контекстное меню 'ModalCloud Drive' с отметкой текущего статуса (HKCU)."""
    if not IS_WINDOWS:
        return False, "Доступно только в Windows."
    try:
        import winreg
        from .state_db import default_app_dir

        app_dir = default_app_dir()
        app_dir.mkdir(parents=True, exist_ok=True)
        py_exe = _pythonw_executable()
        runner_script = str(Path(project_root).resolve() / "desktop_client" / "main.py")
        (app_dir / "shell_ext_runner.txt").write_text(f"{py_exe}\n{runner_script}\n", encoding="utf-8")

        dll_path = app_dir / "ModalCloudShellExt.dll"
        src_path = Path(project_root).resolve() / "desktop_client" / "shell_ext" / "ModalCloudShellExt.cs"
        if not dll_path.is_file() or src_path.stat().st_mtime > dll_path.stat().st_mtime:
            try:
                _compile_shell_extension(project_root, dll_path)
            except Exception:
                # Если старая DLL заблокирована explorer.exe — собираем рядом под новым именем.
                dll_path = app_dir / f"ModalCloudShellExt_{int(time.time())}.dll"
                _compile_shell_extension(project_root, dll_path)

        codebase = dll_path.resolve().as_uri()
        clsid_key = rf"Software\Classes\CLSID\{CONTEXT_MENU_CLSID}"
        inproc_key = rf"{clsid_key}\InprocServer32"

        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, clsid_key) as k:
            winreg.SetValueEx(k, None, 0, winreg.REG_SZ, "ModalCloudShellExt.ModalCloudContextMenu")
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, inproc_key) as k:
            winreg.SetValueEx(k, None, 0, winreg.REG_SZ, "mscoree.dll")
            winreg.SetValueEx(k, "ThreadingModel", 0, winreg.REG_SZ, "Both")
            winreg.SetValueEx(k, "Class", 0, winreg.REG_SZ, "ModalCloudShellExt.ModalCloudContextMenu")
            winreg.SetValueEx(k, "Assembly", 0, winreg.REG_SZ, "ModalCloudShellExt, Version=0.0.0.0, Culture=neutral, PublicKeyToken=null")
            winreg.SetValueEx(k, "RuntimeVersion", 0, winreg.REG_SZ, "v4.0.30319")
            winreg.SetValueEx(k, "CodeBase", 0, winreg.REG_SZ, codebase)

        for target_class in ("*", "Directory"):
            # Удаляем старое статическое меню, чтобы не дублировалось.
            _delete_reg_tree(winreg.HKEY_CURRENT_USER, rf"Software\Classes\{target_class}\shell\ModalCloudDrive")
            handler_key = rf"Software\Classes\{target_class}\shellex\ContextMenuHandlers\ModalCloudDrive"
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, handler_key) as k:
                winreg.SetValueEx(k, None, 0, winreg.REG_SZ, CONTEXT_MENU_CLSID)

        ctypes.windll.shell32.SHChangeNotify(0x08000000, 0x0000, None, None)
        return True, "Динамическое контекстное меню ModalCloud (со статусом файла) зарегистрировано в Проводнике."
    except Exception as exc:
        return False, f"Ошибка добавления контекстного меню: {exc}"


def is_context_menu_registered() -> bool:
    if not IS_WINDOWS:
        return False
    try:
        import winreg
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Classes\*\shellex\ContextMenuHandlers\ModalCloudDrive",
        ):
            return True
    except OSError:
        return False


def unregister_context_menu() -> tuple[bool, str]:
    """Удаляет пункты ModalCloud из контекстного меню Проводника (HKCU)."""
    if not IS_WINDOWS:
        return False, "Доступно только в Windows."
    try:
        import winreg
        for target_class in ("*", "Directory"):
            _delete_reg_tree(winreg.HKEY_CURRENT_USER, rf"Software\Classes\{target_class}\shell\ModalCloudDrive")
            _delete_reg_tree(
                winreg.HKEY_CURRENT_USER,
                rf"Software\Classes\{target_class}\shellex\ContextMenuHandlers\ModalCloudDrive",
            )
        _delete_reg_tree(winreg.HKEY_CURRENT_USER, rf"Software\Classes\CLSID\{CONTEXT_MENU_CLSID}")
        ctypes.windll.shell32.SHChangeNotify(0x08000000, 0x0000, None, None)
        return True, "Контекстное меню ModalCloud удалено."
    except Exception as exc:
        return False, f"Ошибка удаления контекстного меню: {exc}"


# ================= Локальный IPC-сервер (для контекстного меню) =================

class LocalIpcServer:
    """Принимает локальные команды (например, из контекстного меню Проводника)."""

    def __init__(self, app_dir: Path, handler: Callable[[dict], dict]):
        self.app_dir = Path(app_dir)
        self.ipc_file = self.app_dir / "ipc.json"
        self.handler = handler
        self._token = secrets.token_hex(16)
        self._sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()

    def start(self) -> None:
        self.app_dir.mkdir(parents=True, exist_ok=True)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        sock.listen(5)
        sock.settimeout(0.8)
        self._sock = sock
        port = sock.getsockname()[1]

        self.ipc_file.write_text(
            json.dumps({"port": port, "token": self._token}),
            encoding="utf-8",
        )

        def serve() -> None:
            while not self._stop.is_set():
                try:
                    conn, _ = sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                with conn:
                    try:
                        raw = conn.recv(65536).decode("utf-8")
                        req = json.loads(raw)
                        if req.get("token") != self._token:
                            res = {"ok": False, "error": "unauthorized"}
                        else:
                            res = self.handler(req)
                    except Exception as exc:
                        res = {"ok": False, "error": str(exc)}
                    try:
                        conn.sendall(json.dumps(res, ensure_ascii=False).encode("utf-8"))
                    except OSError:
                        pass

        self._thread = threading.Thread(target=serve, name="ModalCloudIPC", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self.ipc_file.exists():
            self.ipc_file.unlink(missing_ok=True)


def send_ipc_command(app_dir: Path, payload: dict, timeout: float = 3.0) -> Optional[dict]:
    """Отправляет команду уже запущенному окну ModalCloud Drive."""
    ipc_file = Path(app_dir) / "ipc.json"
    if not ipc_file.is_file():
        return None
    try:
        info = json.loads(ipc_file.read_text(encoding="utf-8"))
        msg = dict(payload)
        msg["token"] = info["token"]
        with socket.create_connection(("127.0.0.1", int(info["port"])), timeout=timeout) as conn:
            conn.sendall(json.dumps(msg, ensure_ascii=False).encode("utf-8"))
            raw = conn.recv(65536).decode("utf-8")
            return json.loads(raw)
    except Exception:
        return None


# ================= Перезапуск приложения и ожидание завершения PID =================

def wait_for_process_exit(pid: int, timeout: float = 10.0) -> bool:
    """Дожидается завершения процесса с указанным PID (безопасно для 64-битных HANDLE)."""
    if pid <= 0 or pid == os.getpid():
        return True

    if IS_WINDOWS:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        kernel32.WaitForSingleObject.restype = wintypes.DWORD
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        synchronize = 0x00100000
        handle = kernel32.OpenProcess(synchronize, False, int(pid))
        if not handle:
            return True
        try:
            timeout_ms = int(max(0.0, timeout) * 1000)
            res = kernel32.WaitForSingleObject(handle, timeout_ms)
            return res == 0
        finally:
            kernel32.CloseHandle(handle)

    deadline = time.monotonic() + max(0.0, timeout)
    while True:
        try:
            os.kill(int(pid), 0)
        except ProcessLookupError:
            return True
        except PermissionError:
            return False
        except OSError:
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.05)


def build_restart_command(
    project_root: Path,
    *,
    wait_pid: int = 0,
    reconnect_profile_ids: Optional[list[str]] = None,
    executable: Optional[str] = None,
) -> list[str]:
    """Собирает команду запуска нового экземпляра ModalCloud Drive."""
    exe = executable or (_pythonw_executable() if IS_WINDOWS else sys.executable)
    script = str(Path(project_root).resolve() / "desktop_client" / "main.py")
    cmd = [exe, script]
    if wait_pid and wait_pid > 0:
        cmd.extend(["--wait-pid", str(int(wait_pid))])
    if reconnect_profile_ids:
        unique_ids = list(dict.fromkeys(str(p).strip() for p in reconnect_profile_ids if str(p).strip()))
        for pid in unique_ids:
            cmd.extend(["--reconnect", pid])
    return cmd


def spawn_restart_process(
    project_root: Path,
    *,
    wait_pid: int = 0,
    reconnect_profile_ids: Optional[list[str]] = None,
    executable: Optional[str] = None,
) -> subprocess.Popen:
    """Запускает новый процесс ModalCloud Drive для перезагрузки приложения."""
    root = Path(project_root).resolve()
    cmd = build_restart_command(
        root,
        wait_pid=wait_pid,
        reconnect_profile_ids=reconnect_profile_ids,
        executable=executable,
    )
    if not Path(cmd[1]).is_file():
        raise FileNotFoundError(f"Не найден файл запуска приложения: {cmd[1]}")

    kwargs: dict = {
        "cwd": str(root),
        "close_fds": True,
    }
    if IS_WINDOWS:
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        kwargs["start_new_session"] = True
    return subprocess.Popen(cmd, **kwargs)


# ================= Открытие URL в нужном профиле Google Chrome =================

def find_chrome_executable() -> Optional[Path]:
    """Ищет исполняемый файл Google Chrome в стандартных каталогах Windows и PATH."""
    candidates: list[Path] = []
    if IS_WINDOWS:
        for env_name in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"):
            base = os.environ.get(env_name)
            if base:
                candidates.append(Path(base) / "Google" / "Chrome" / "Application" / "chrome.exe")
    for cand in candidates:
        if cand.is_file():
            return cand
    for bin_name in ("chrome", "chrome.exe", "google-chrome"):
        found = shutil.which(bin_name)
        if found:
            return Path(found)
    return None


def default_chrome_local_state_path() -> Optional[Path]:
    """Возвращает путь к файлу Local State Google Chrome текущего пользователя."""
    local_app = os.environ.get("LOCALAPPDATA")
    if not local_app:
        return None
    return Path(local_app) / "Google" / "Chrome" / "User Data" / "Local State"


def find_chrome_profile_directory(
    profile_hint: str,
    local_state_path: Optional[Path] = None,
) -> Optional[str]:
    """Находит имя папки профиля Chrome (например 'Profile 141') по имени профиля или email.

    Поиск выполняется строго по приоритетам (регистронезависимо), без удаления точек
    из email, чтобы профили вроде 'usgoogl20266' и 'u.sgoogl20266@gmail.com' не путались:
      1. Точное совпадение отображаемого имени профиля (info['name']).
      2. Точное совпадение полного email (info['user_name']).
      3. Точное совпадение локальной части email до '@' (info['user_name']).
      4. Точное совпадение имени аккаунта Google (info['gaia_name']).
      5. Точное совпадение имени самой директории профиля (например 'Profile 141').
    """
    target = (profile_hint or "").strip().lower()
    if not target:
        return None

    path = Path(local_state_path) if local_state_path is not None else default_chrome_local_state_path()
    if path is None or not path.is_file():
        return None

    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return None

    info_cache = (data.get("profile") or {}).get("info_cache")
    if not isinstance(info_cache, dict):
        return None

    entries: list[tuple[str, dict]] = [
        (str(dir_name), info)
        for dir_name, info in info_cache.items()
        if isinstance(info, dict)
    ]

    # 1. Точное совпадение name
    for dir_name, info in entries:
        if str(info.get("name") or "").strip().lower() == target:
            return dir_name

    # 2. Точное совпадение полного user_name
    for dir_name, info in entries:
        if str(info.get("user_name") or "").strip().lower() == target:
            return dir_name

    # 3. Точное совпадение локальной части user_name до '@'
    for dir_name, info in entries:
        user_name = str(info.get("user_name") or "").strip().lower()
        if "@" in user_name and user_name.split("@", 1)[0] == target:
            return dir_name

    # 4. Точное совпадение gaia_name
    for dir_name, info in entries:
        if str(info.get("gaia_name") or "").strip().lower() == target:
            return dir_name

    # 5. Точное совпадение имени директории
    for dir_name, _info in entries:
        if dir_name.strip().lower() == target:
            return dir_name

    return None


def open_url_in_browser_profile(
    url: str,
    profile_hint: str = "",
    *,
    chrome_exe: Optional[Path] = None,
    local_state_path: Optional[Path] = None,
) -> tuple[bool, str]:
    """Открывает URL в Google Chrome с профилем, соответствующим profile_hint.

    Если подходящий профиль не найден — открывает в Chrome по умолчанию
    (или в системном браузере, если Chrome не установлен).
    """
    clean_url = (url or "").strip()
    if not clean_url:
        return False, "Не удалось определить URL для открытия."

    exe = Path(chrome_exe) if chrome_exe is not None else find_chrome_executable()
    profile_dir = (
        find_chrome_profile_directory(profile_hint, local_state_path=local_state_path)
        if profile_hint
        else None
    )

    if exe and exe.is_file():
        cmd = [str(exe)]
        if profile_dir:
            cmd.append(f"--profile-directory={profile_dir}")
        cmd.append(clean_url)
        try:
            subprocess.Popen(cmd, close_fds=True)
        except Exception as exc:
            return False, f"Не удалось запустить Google Chrome: {exc}"
        if profile_dir:
            return True, f"Открыто в Chrome (профиль {profile_dir}): {clean_url}"
        if profile_hint:
            return True, f"Профиль Chrome для «{profile_hint}» не найден; открыто в Chrome: {clean_url}"
        return True, f"Открыто в Chrome: {clean_url}"

    try:
        webbrowser.open(clean_url)
        return True, f"Chrome не найден; открыто в браузере по умолчанию: {clean_url}"
    except Exception as exc:
        return False, f"Не удалось открыть браузер: {exc}"
