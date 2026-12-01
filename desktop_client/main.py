"""Точка входа десктопного клиента ModalCloud Drive."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

# Обеспечиваем корректный импорт при запуске напрямую `python desktop_client/main.py`.
PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from desktop_client.state_db import ProfileStore, SyncStateDB, VALID_POLICIES, default_app_dir  # noqa: E402
from desktop_client.windows_integration import (  # noqa: E402
    resolve_profile_rel_path,
    send_ipc_command,
    set_process_app_user_model_id,
    wait_for_process_exit,
)


def _apply_policy_offline_or_ipc(target_path: str, policy: str) -> int:
    app_dir = default_app_dir()
    resp = send_ipc_command(
        app_dir,
        {"action": "set_policy", "path": target_path, "policy": policy},
    )
    if resp and resp.get("ok"):
        return 0
    if policy == "cloud_locked":
        print("Для режима «cloud_locked» запустите ModalCloud Drive, чтобы задать пароль шифрования.")
        return 1

    # Если GUI не запущен — ищем профиль среди всех настроенных и записываем правило напрямую в SQLite.
    store = ProfileStore(app_dir)
    profiles = store.list_profiles()
    if not profiles:
        print("Нет настроенного профиля ModalCloud Drive.")
        return 1

    target = Path(target_path)
    matched_profile = None
    matched_rel = None
    for prof in profiles:
        rel = resolve_profile_rel_path(prof.local_dir, target, prof.drive_letter)
        if rel is not None:
            matched_profile = prof
            matched_rel = rel
            break

    if matched_profile is None or matched_rel is None:
        print("Выбранный объект находится вне папки ModalCloud Drive.")
        return 1

    db = SyncStateDB(store.db_path_for(matched_profile.profile_id))
    try:
        db.set_policy(matched_rel, policy, is_dir=target.is_dir(), clear_children=True)
    finally:
        db.close()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ModalCloud Drive для Windows")
    parser.add_argument(
        "--set-policy",
        nargs=2,
        metavar=("POLICY", "PATH"),
        help="Установить режим размещения (both | cloud_only | cloud_locked | local_only) для пути.",
    )
    parser.add_argument(
        "--wait-pid",
        type=int,
        default=0,
        help="Дождаться завершения процесса с указанным PID перед запуском.",
    )
    parser.add_argument(
        "--reconnect",
        action="append",
        default=[],
        metavar="PROFILE_ID",
        help="Автоматически подключить указанный профиль после запуска.",
    )
    args = parser.parse_args(argv)

    if args.set_policy:
        policy, target_path = args.set_policy
        if policy not in VALID_POLICIES:
            print(f"Неизвестный режим: {policy}")
            return 2
        return _apply_policy_offline_or_ipc(target_path, policy)

    if args.wait_pid and args.wait_pid > 0:
        wait_for_process_exit(args.wait_pid, timeout=10.0)

    # Если приложение уже открыто — просто показываем окно.
    already = send_ipc_command(default_app_dir(), {"action": "show"}, timeout=2.0)
    if already and already.get("ok"):
        return 0

    set_process_app_user_model_id()

    from desktop_client.gui import ModalCloudDriveApp  # noqa: E402

    app = ModalCloudDriveApp(PROJECT_ROOT, reconnect_profile_ids=args.reconnect)
    app.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
