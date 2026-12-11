"""Работа с профилями Modal (~/.modal.toml), деплой modal_app.py и чтение setup-кода."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable, Optional
from urllib.parse import quote, urlsplit

DEFAULT_MODAL_VOLUME_NAME = "modalcloud-vault-volume"
DEFAULT_MODAL_ENVIRONMENT = "main"

_SECTION_RE = re.compile(r"^\s*\[([^\]]+)\]\s*$")
_ACTIVE_RE = re.compile(r"^\s*active\s*=\s*true\b", re.IGNORECASE)
_MODAL_URL_RE = re.compile(r"https://[a-zA-Z0-9._-]+--modalcloud-web(?:\.[a-zA-Z0-9._-]+)?\.modal\.run")
_ANY_MODAL_URL_RE = re.compile(r"https://[a-zA-Z0-9._-]+\.modal\.run")


def default_modal_toml_path() -> Path:
    """Путь к конфигу профилей Modal CLI."""
    return Path.home() / ".modal.toml"


def list_modal_profiles(toml_path: Optional[Path] = None) -> tuple[list[str], str]:
    """Читает профили из ~/.modal.toml.

    Возвращает кортеж (список имён профилей, имя активного профиля или "").
    """
    path = Path(toml_path) if toml_path is not None else default_modal_toml_path()
    if not path.is_file():
        return [], ""

    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return [], ""

    profiles: list[str] = []
    seen: set[str] = set()
    active_profile = ""
    current = ""

    for line in text.splitlines():
        m = _SECTION_RE.match(line)
        if m:
            name = m.group(1).strip().strip('"').strip("'")
            current = name
            if name and name not in seen:
                seen.add(name)
                profiles.append(name)
            continue
        if current and _ACTIVE_RE.match(line):
            active_profile = current

    return profiles, active_profile


def infer_modal_profile_from_url(url: str) -> str:
    """Пытается извлечь имя профиля/workspace Modal из URL вида https://<name>--modalcloud-web..."""
    raw = (url or "").strip()
    if not raw:
        return ""
    if "://" not in raw:
        raw = "https://" + raw
    host = urlsplit(raw).hostname or ""
    if "--" in host:
        return host.split("--", 1)[0].strip()
    return ""


def build_modal_storage_url(
    modal_profile: str,
    cloud_base: str = "",
    volume_name: str = DEFAULT_MODAL_VOLUME_NAME,
    environment: str = DEFAULT_MODAL_ENVIRONMENT,
) -> str:
    """Строит URL папки хранилища в веб-интерфейсе Modal Storage.

    Пример:
    https://modal.com/storage/usgoogl202612/main/volumes/modalcloud-vault-volume/vault
    """
    workspace = (modal_profile or "").strip()
    if not workspace:
        return ""
    env = (environment or DEFAULT_MODAL_ENVIRONMENT).strip().strip("/")
    vol = (volume_name or DEFAULT_MODAL_VOLUME_NAME).strip().strip("/")
    base_url = f"https://modal.com/storage/{quote(workspace, safe='')}/{quote(env, safe='')}/volumes/{quote(vol, safe='')}/vault"

    rel = (cloud_base or "").replace("\\", "/").strip("/")
    if not rel:
        return base_url
    parts = [quote(seg, safe="") for seg in rel.split("/") if seg and seg != "."]
    if not parts:
        return base_url
    return base_url + "/" + "/".join(parts)


def _modal_cli_cmd() -> list[str]:
    """Возвращает базовую команду для запуска Modal CLI."""
    found = shutil.which("modal")
    if found:
        return [found]

    exe_dir = Path(sys.executable).resolve().parent
    prefix_dir = Path(sys.prefix).resolve()
    for cand in (
        exe_dir / "modal.exe",
        exe_dir / "Scripts" / "modal.exe",
        prefix_dir / "modal.exe",
        prefix_dir / "Scripts" / "modal.exe",
    ):
        if cand.is_file():
            return [str(cand)]

    py_exe = Path(sys.executable)
    if py_exe.name.lower() != "python.exe":
        for cand_py in (py_exe.with_name("python.exe"), prefix_dir / "python.exe"):
            if cand_py.is_file():
                py_exe = cand_py
                break
    return [str(py_exe), "-m", "modal"]


def _subprocess_env(profile_name: str) -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUTF8"] = "1"
    env["MODAL_PROFILE"] = profile_name
    return env


def deploy_modal_profile(
    project_root: Path,
    profile_name: str,
    on_log: Optional[Callable[[str], None]] = None,
) -> str:
    """Разворачивает modal_app.py на указанном профиле Modal и возвращает URL веб-приложения."""
    prof = (profile_name or "").strip()
    if not prof:
        raise ValueError("Не указано имя профиля Modal.")

    root = Path(project_root).resolve()
    app_file = root / "modal_app.py"
    if not app_file.is_file():
        raise FileNotFoundError(f"Не найден файл {app_file}")

    cmd = _modal_cli_cmd() + ["deploy", "--profile", prof, str(app_file)]
    if on_log:
        on_log(f"Запуск развёртывания ModalCloud на профиле «{prof}»...")

    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    proc = subprocess.Popen(
        cmd,
        cwd=str(root),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=_subprocess_env(prof),
        creationflags=creationflags,
    )

    lines: list[str] = []
    detected_url = ""
    fallback_url = ""

    assert proc.stdout is not None
    for raw_line in proc.stdout:
        line = raw_line.rstrip("\r\n")
        if not line:
            continue
        lines.append(line)
        if on_log:
            on_log(line)
        m = _MODAL_URL_RE.search(line)
        if m:
            detected_url = m.group(0).rstrip("/")
        elif not fallback_url:
            fm = _ANY_MODAL_URL_RE.search(line)
            if fm:
                fallback_url = fm.group(0).rstrip("/")

    ret = proc.wait()
    if ret != 0:
        tail = "\n".join(lines[-8:]) if lines else f"код выхода {ret}"
        raise RuntimeError(f"Ошибка modal deploy для профиля «{prof}»:\n{tail}")

    final_url = detected_url or fallback_url
    if not final_url:
        raise RuntimeError(
            f"Развёртывание на профиле «{prof}» завершилось, но не удалось определить URL приложения."
        )
    return final_url


def fetch_setup_code_from_volume(
    profile_name: str,
    volume_name: str = "modalcloud-vault-volume",
) -> Optional[str]:
    """Читает код первичной настройки из /vault/.meta/setup.json в Modal Volume."""
    prof = (profile_name or "").strip()
    if not prof:
        return None

    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    with tempfile.TemporaryDirectory(prefix="mc_setup_") as tmp_dir:
        out_path = Path(tmp_dir) / "setup.json"
        cmd = _modal_cli_cmd() + [
            "volume",
            "get",
            "--profile",
            prof,
            "--force",
            volume_name,
            "vault/.meta/setup.json",
            str(out_path),
        ]
        try:
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=45,
                env=_subprocess_env(prof),
                creationflags=creationflags,
            )
            if res.returncode != 0 or not out_path.is_file():
                return None
            data = json.loads(out_path.read_text(encoding="utf-8"))
            code = str(data.get("code") or "").strip()
            return code or None
        except Exception:
            return None


_KV_RE = re.compile(r'^\s*([a-zA-Z0-9_]+)\s*=\s*"([^"]*)"\s*$')


def get_modal_profile_credentials(
    profile_name: str,
    toml_path: Optional[Path] = None,
) -> Optional[tuple[str, str]]:
    """Читает (token_id, token_secret) для указанного профиля из ~/.modal.toml."""
    prof = (profile_name or "").strip()
    if not prof:
        return None
    path = Path(toml_path) if toml_path is not None else default_modal_toml_path()
    if not path.is_file():
        return None
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None

    in_target = False
    token_id = ""
    token_secret = ""
    for line in text.splitlines():
        m = _SECTION_RE.match(line)
        if m:
            name = m.group(1).strip().strip('"').strip("'")
            if in_target and token_id and token_secret:
                return token_id, token_secret
            in_target = name.lower() == prof.lower()
            token_id = ""
            token_secret = ""
            continue
        if not in_target:
            continue
        kv = _KV_RE.match(line)
        if not kv:
            continue
        k, v = kv.group(1), kv.group(2)
        if k == "token_id":
            token_id = v.strip()
        elif k == "token_secret":
            token_secret = v.strip()

    if in_target and token_id and token_secret:
        return token_id, token_secret
    return None


def resolve_modal_web_url(
    profile_name: str,
    app_name: str = "modalcloud",
    function_name: str = "web",
    toml_path: Optional[Path] = None,
) -> str:
    """Определяет URL веб-приложения для указанного профиля Modal."""
    prof = (profile_name or "").strip()
    if not prof:
        return ""
    creds = get_modal_profile_credentials(prof, toml_path=toml_path)
    if creds is not None:
        tid, tsec = creds
        try:
            import modal

            client = modal.Client.from_credentials(tid, tsec)
            fn = modal.Function.from_name(app_name, function_name, client=client).hydrate()
            url = fn.get_web_url()
            if url:
                return str(url).rstrip("/")
        except Exception:
            pass
    return f"https://{prof}--{app_name}-{function_name}.modal.run"
