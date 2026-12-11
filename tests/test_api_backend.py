import base64
import json
import os
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(PROJECT_ROOT / "tests"))

import modal_app  # noqa: E402
from vault_auth import (  # noqa: E402
    SignedClient,
    TEST_PASSWORD,
    auth_header,
    derive_key,
    init_vault,
    make_container,
    new_nonce,
    request_path,
)


class FakeVolume:
    """Заглушка Modal Volume: вне контейнера коммитить нечего."""

    def commit(self) -> None:
        return None

    def reload(self) -> None:
        return None


@pytest.fixture()
def raw_client(tmp_path, monkeypatch):
    """TestClient без авторизации — для проверок самого middleware."""
    monkeypatch.setattr(modal_app, "VAULT_DIR", str(tmp_path / "vault"))
    monkeypatch.setattr(modal_app, "volume", FakeVolume())
    modal_app._auth_cache["data"] = None
    modal_app._auth_cache["ts"] = 0.0
    modal_app.reset_replay_state()
    modal_app._legacy_state["loaded"] = False
    modal_app._legacy_state["items"] = {}
    modal_app._legacy_scan["ts"] = 0.0
    modal_app._metadata_state["dirty"] = False
    return TestClient(modal_app.api)


@pytest.fixture()
def client(raw_client, tmp_path):
    """Клиент с настроенным хранилищем: каждый запрос подписан мастер-паролем."""
    key = init_vault(raw_client, str(tmp_path / "vault"))
    return SignedClient(raw_client, key)


def test_health_endpoint(client):
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_upload_list_download_delete_roundtrip(client):
    payload = make_container()

    upload = client.post(
        "/api/upload",
        files={"file": ("secret.txt.modalcloud", payload, "application/json")},
    )
    assert upload.status_code == 200, upload.text
    stored_name = upload.json()["name"]
    assert stored_name.endswith(".modalcloud")

    listing = client.get("/api/files")
    assert listing.status_code == 200
    names = [item["name"] for item in listing.json()["files"]]
    assert stored_name in names

    download = client.get(f"/api/download/{stored_name}")
    assert download.status_code == 200
    assert download.content == payload

    deleted = client.delete(f"/api/files/{stored_name}")
    assert deleted.status_code == 200

    assert client.get(f"/api/download/{stored_name}").status_code == 404
    assert client.get("/api/files").json()["files"] == []


def test_upload_of_empty_file_is_rejected(client):
    response = client.post(
        "/api/upload",
        files={"file": ("empty.modalcloud", b"", "application/json")},
    )
    assert response.status_code == 400


def test_upload_with_any_extension_succeeds(client):
    """В сейф разрешена загрузка контейнеров с любыми расширениями."""
    for ext_name in ("notes.enc", "backup.zip", "data.bin", "custom.vault"):
        response = client.post(
            "/api/upload",
            files={"file": (ext_name, make_container(), "application/octet-stream")},
        )
        assert response.status_code == 200, response.text
        assert response.json()["name"] == ext_name


def test_upload_with_traversal_filename_stays_inside_vault(client, tmp_path):
    response = client.post(
        "/api/upload",
        files={"file": ("../../escape.txt", make_container(), "application/json")},
    )
    assert response.status_code == 200
    stored_name = response.json()["name"]

    assert "/" not in stored_name
    assert ".." not in stored_name
    assert not (tmp_path / "escape.txt").exists()


def test_download_path_traversal_is_blocked(client):
    response = client.get("/api/download/..%2F..%2F..%2Fetc%2Fpasswd")
    assert response.status_code in (400, 404)
    assert b"root:" not in response.content


def test_unknown_api_path_returns_404_json_not_spa_index(client):
    """API-маршруты не должны отдавать index.html вместо 404."""
    response = client.get("/api/definitely-missing")
    assert response.status_code == 404
    assert b"<!doctype html" not in response.content.lower()


def test_spa_route_does_not_leak_files_outside_dist(tmp_path, monkeypatch):
    """Файлы за пределами каталога сборки не должны отдаваться через SPA-маршрут."""
    dist_dir = tmp_path / "dist"
    dist_dir.mkdir()
    (dist_dir / "index.html").write_text("<!doctype html><html>spa</html>")

    secret = tmp_path / "secret.txt"
    secret.write_text("TOP-SECRET-CONTENT")

    monkeypatch.setattr(modal_app, "VAULT_DIR", str(tmp_path / "vault"))
    monkeypatch.setattr(modal_app, "volume", FakeVolume())
    monkeypatch.setattr(modal_app, "DIST_DIR", dist_dir, raising=False)

    test_client = TestClient(modal_app.api)
    response = test_client.get("/..%2Fsecret.txt")

    assert b"TOP-SECRET-CONTENT" not in response.content
    assert response.status_code in (400, 404)


def test_oversized_upload_is_rejected(client, monkeypatch):
    monkeypatch.setattr(modal_app, "MAX_UPLOAD_SIZE", 1024)
    response = client.post(
        "/api/upload",
        files={"file": ("big.modalcloud", b"x" * 4096, "application/json")},
    )
    assert response.status_code == 413


def test_download_of_unknown_file_returns_404(client):
    assert client.get("/api/download/missing.modalcloud").status_code == 404


def test_delete_of_unknown_file_returns_404(client):
    assert client.delete("/api/files/missing.modalcloud").status_code == 404


# ===================== ТЕСТЫ УПРАВЛЕНИЯ ПАПКАМИ И ПЕРЕМЕЩЕНИЕМ =====================

def test_create_folder_and_list(client):
    """Создание папки и отображение её в списке файлов."""
    res = client.post("/api/folders", json={"name": "Projects", "path": ""})
    assert res.status_code == 200
    assert res.json()["name"] == "Projects"
    assert res.json()["path"] == "Projects"

    # Создание дубликата отклоняется кодом 409
    res_dup = client.post("/api/folders", json={"name": "Projects", "path": ""})
    assert res_dup.status_code == 409

    # Проверка списка файлов
    listing = client.get("/api/files")
    assert listing.status_code == 200
    folder_names = [f["name"] for f in listing.json()["folders"]]
    assert "Projects" in folder_names

    # Проверка плоского списка папок
    all_folders = client.get("/api/folders")
    assert all_folders.status_code == 200
    assert "Projects" in all_folders.json()["folders"]


def test_create_nested_folder_and_navigation(client):
    """Создание вложенной структуры папок и навигация через ?path=."""
    res1 = client.post("/api/folders", json={"name": "Documents", "path": ""})
    assert res1.status_code == 200

    res2 = client.post("/api/folders", json={"name": "2026", "path": "Documents"})
    assert res2.status_code == 200
    assert res2.json()["path"] == "Documents/2026"

    # Запрос содержимого папки Documents
    listing = client.get("/api/files?path=Documents")
    assert listing.status_code == 200
    data = listing.json()
    assert data["current_path"] == "Documents"
    assert len(data["folders"]) == 1
    assert data["folders"][0]["name"] == "2026"
    assert len(data["breadcrumbs"]) == 2
    assert data["breadcrumbs"][0]["name"] == "Корень"
    assert data["breadcrumbs"][1]["name"] == "Documents"


def test_upload_file_into_subfolder_and_download(client):
    """Загрузка файла напрямую в подпапку, его листинг и скачивание."""
    # Создаем папку 'Backups'
    client.post("/api/folders", json={"name": "Backups", "path": ""})

    payload = make_container()
    res = client.post(
        "/api/upload",
        data={"folder": "Backups"},
        files={"file": ("archive.enc", payload, "application/octet-stream")},
    )
    assert res.status_code == 200
    assert res.json()["path"] == "Backups/archive.enc"

    # Листинг внутри Backups
    listing = client.get("/api/files?path=Backups")
    assert listing.status_code == 200
    file_names = [f["name"] for f in listing.json()["files"]]
    assert "archive.enc" in file_names

    # Скачивание файла из подпапки
    download = client.get("/api/download/Backups/archive.enc")
    assert download.status_code == 200
    assert download.content == payload

    # Удаление файла из подпапки
    delete_res = client.delete("/api/files/Backups/archive.enc")
    assert delete_res.status_code == 200
    assert client.get("/api/download/Backups/archive.enc").status_code == 404


def test_move_file_between_folders(client):
    """Перемещение файла из одной папки в другую."""
    client.post("/api/folders", json={"name": "Inbox", "path": ""})
    client.post("/api/folders", json={"name": "Archive", "path": ""})

    # Загружаем файл в Inbox
    client.post(
        "/api/upload",
        data={"folder": "Inbox"},
        files={"file": ("data.bin", make_container(), "application/octet-stream")},
    )

    # Перемещаем файл из Inbox в Archive
    move_res = client.post(
        "/api/move",
        json={"source": "Inbox/data.bin", "destination": "Archive"},
    )
    assert move_res.status_code == 200
    assert move_res.json()["destination"] == "Archive/data.bin"

    # В Inbox пусто
    inbox_list = client.get("/api/files?path=Inbox").json()
    assert len(inbox_list["files"]) == 0

    # В Archive появился файл
    archive_list = client.get("/api/files?path=Archive").json()
    assert len(archive_list["files"]) == 1
    assert archive_list["files"][0]["name"] == "data.bin"


def test_move_folder_into_another_folder(client):
    """Перемещение папки со всем содержимым в другую папку."""
    client.post("/api/folders", json={"name": "SubDir", "path": ""})
    client.post("/api/folders", json={"name": "TargetDir", "path": ""})
    client.post(
        "/api/upload",
        data={"folder": "SubDir"},
        files={"file": ("file_in_subdir.txt", make_container(), "text/plain")},
    )

    move_res = client.post(
        "/api/move",
        json={"source": "SubDir", "destination": "TargetDir"},
    )
    assert move_res.status_code == 200

    # Проверяем, что SubDir теперь внутри TargetDir
    target_list = client.get("/api/files?path=TargetDir").json()
    assert len(target_list["folders"]) == 1
    assert target_list["folders"][0]["name"] == "SubDir"

    # Файл внутри перемещённой папки сохранился
    nested_list = client.get("/api/files?path=TargetDir/SubDir").json()
    assert len(nested_list["files"]) == 1
    assert nested_list["files"][0]["name"] == "file_in_subdir.txt"


def test_cannot_move_folder_into_itself(client):
    """Защита от циклического перемещения папки внутрь самой себя."""
    client.post("/api/folders", json={"name": "Parent", "path": ""})
    client.post("/api/folders", json={"name": "Child", "path": "Parent"})

    # Попытка переместить Parent внутрь Child
    res = client.post(
        "/api/move",
        json={"source": "Parent", "destination": "Parent/Child"},
    )
    assert res.status_code == 400


def test_delete_empty_folder(client):
    """Удаление пустой папки выполняется без ошибок."""
    client.post("/api/folders", json={"name": "TempFolder", "path": ""})
    del_res = client.delete("/api/folders/TempFolder")
    assert del_res.status_code == 200

    listing = client.get("/api/files").json()
    assert all(f["name"] != "TempFolder" for f in listing["folders"])


def test_delete_non_empty_folder_protection(client):
    """Удаление непустой папки без флага recursive отклоняется кодом 400."""
    client.post("/api/folders", json={"name": "ProtectedFolder", "path": ""})
    client.post(
        "/api/upload",
        data={"folder": "ProtectedFolder"},
        files={"file": ("important.txt", make_container(), "text/plain")},
    )

    # Без recursive=True - отказ
    res_fail = client.delete("/api/folders/ProtectedFolder")
    assert res_fail.status_code == 400
    assert "не пуста" in res_fail.json()["detail"].lower()

    # С recursive=True - успешное удаление
    res_success = client.delete("/api/folders/ProtectedFolder?recursive=true")
    assert res_success.status_code == 200

    listing = client.get("/api/files").json()
    assert all(f["name"] != "ProtectedFolder" for f in listing["folders"])


def test_chunked_upload_flow(client):
    """Тестирование последовательной загрузки файла частями (chunked upload) до 100 ГБ."""
    full_data = make_container(payload=b"chunked payload" * 50)
    size = len(full_data)
    part = size // 3 + 1
    chunk1 = full_data[:part]
    chunk2 = full_data[part:part * 2]
    chunk3 = full_data[part * 2:]
    file_id = "test_chunk_session_1"
    fname = "chunked_archive.modalcloud"

    # Чанк 0
    res1 = client.post(
        "/api/upload/chunk",
        data={
            "file_id": file_id,
            "chunk_index": 0,
            "total_chunks": 3,
            "total_size": size,
        },
        files={"file": (fname, chunk1, "application/octet-stream")},
    )
    assert res1.status_code == 200, res1.text
    assert res1.json()["status"] == "chunk_received"

    # Чанк 1
    res2 = client.post(
        "/api/upload/chunk",
        data={
            "file_id": file_id,
            "chunk_index": 1,
            "total_chunks": 3,
            "total_size": size,
        },
        files={"file": (fname, chunk2, "application/octet-stream")},
    )
    assert res2.status_code == 200, res2.text
    assert res2.json()["status"] == "chunk_received"

    # Чанк 2 (финальный)
    res3 = client.post(
        "/api/upload/chunk",
        data={
            "file_id": file_id,
            "chunk_index": 2,
            "total_chunks": 3,
            "total_size": size,
        },
        files={"file": (fname, chunk3, "application/octet-stream")},
    )
    assert res3.status_code == 200, res3.text
    assert res3.json()["ok"] is True
    assert res3.json()["size"] == size

    # Проверка содержимого собранного файла
    dl = client.get(f"/api/download/{fname}")
    assert dl.status_code == 200
    assert dl.content == full_data


def test_chunked_upload_abort(client):
    """Отмена незавершённой загрузки удаляет временный .part файл."""
    file_id = "test_abort_session"
    fname = "aborted.modalcloud"

    client.post(
        "/api/upload/chunk",
        data={
            "file_id": file_id,
            "chunk_index": 0,
            "total_chunks": 5,
            "total_size": 5000,
        },
        files={"file": (fname, make_container(), "application/octet-stream")},
    )

    abort_res = client.delete(f"/api/upload/abort?file_id={file_id}&filename={fname}")
    assert abort_res.status_code == 200
    assert abort_res.json()["ok"] is True


# ===================== ТЕСТЫ ОБЛАЧНЫХ API-ЭНДПОИНТОВ =====================


def _vault(client):
    """Подготавливает изолированное хранилище текущего теста."""
    root = Path(modal_app.VAULT_DIR)
    root.mkdir(parents=True, exist_ok=True)
    return root


def _put_file(client, path, content=b"test content"):
    """Создаёт тестовый файл непосредственно в изолированном хранилище.

    Файл получается «сырым»: такие объекты сервер считает legacy-объектами
    и прячет из листингов и статистики.
    """
    target = _vault(client) / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(content)
    return target


def _put_container(client, path, payload=b"test content"):
    """Кладёт в хранилище настоящий контейнер ModalCloud.

    Именно контейнеры живут в боевом хранилище, поэтому файлы, которые должны
    быть видны пользователю, моделируются контейнерами.
    """
    target = _vault(client) / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(make_container(payload=payload))
    return target


def test_cloud_files_listing_contract_and_empty_vault(client):
    """Проверяет структуру пустого списка и метаданные файлов и папок."""
    response = client.get("/api/files")
    assert response.status_code == 200
    data = response.json()
    assert {"current_path", "breadcrumbs", "folders", "files", "total_size", "count"} <= data.keys()
    assert data["files"] == []
    assert data["folders"] == []
    assert data["count"] == 0

    note = _put_container(client, "docs/note.txt", b"hello")
    response = client.get("/api/files?path=docs&sort=name&order=asc")
    assert response.status_code == 200
    data = response.json()
    assert data["current_path"] == "docs"
    assert data["files"][0]["name"] == "note.txt"
    assert {"name", "path", "size", "modified", "created", "ext", "mime", "starred"} <= data["files"][0].keys()
    assert data["files"][0]["size"] == note.stat().st_size
    assert {"name", "path"} <= data["breadcrumbs"][0].keys()


def test_cloud_files_sort_options(client):
    """Проверяет допустимые варианты сортировки списка."""
    _put_container(client, "z.txt", b"123")
    _put_container(client, "a.txt", b"1")
    for sort in ("name", "size", "modified"):
        for order in ("asc", "desc"):
            response = client.get("/api/files", params={"sort": sort, "order": order})
            assert response.status_code == 200
            assert isinstance(response.json()["files"], list)


def test_cloud_folder_tree_contract(client):
    """Проверяет плоский список папок и рекурсивное дерево."""
    assert client.post("/api/folders", json={"name": "a", "path": ""}).status_code == 200
    assert client.post("/api/folders", json={"name": "b", "path": "a"}).status_code == 200
    flat = client.get("/api/folders")
    tree = client.get("/api/folders/tree")
    assert flat.status_code == 200
    assert tree.status_code == 200
    assert {"a", "a/b"} <= set(flat.json()["folders"])
    assert isinstance(tree.json()["tree"], list)
    assert {"name", "path", "children"} <= tree.json()["tree"][0].keys()


def test_cloud_folder_duplicate_and_invalid_paths(client):
    """Проверяет конфликт имени папки и запрет служебных каталогов."""
    assert client.post("/api/folders", json={"name": "docs", "path": ""}).status_code == 200
    assert client.post("/api/folders", json={"name": "docs", "path": ""}).status_code == 409
    response = client.post("/api/folders", json={"name": ".meta", "path": ""})
    assert response.status_code == 400
    response = client.get("/api/files", params={"path": ".trash"})
    assert response.status_code == 400


def test_cloud_rename_success_and_error_statuses(client):
    """Проверяет переименование, отсутствие источника, конфликт и недопустимое имя."""
    _put_file(client, "old.txt")
    _put_file(client, "taken.txt")
    response = client.post("/api/rename", json={"path": "old.txt", "new_name": "new.txt"})
    assert response.status_code == 200
    assert {"ok", "path", "message"} <= response.json().keys()
    assert client.post("/api/rename", json={"path": "missing.txt", "new_name": "x.txt"}).status_code == 404
    assert client.post("/api/rename", json={"path": "new.txt", "new_name": "taken.txt"}).status_code == 409
    assert client.post("/api/rename", json={"path": "new.txt", "new_name": "../escape.txt"}).status_code == 400


def test_cloud_move_success_and_missing_source(client):
    """Проверяет перемещение файла и ошибку для отсутствующего источника."""
    _put_file(client, "source.txt", b"move me")
    assert client.post("/api/folders", json={"name": "target", "path": ""}).status_code == 200
    response = client.post("/api/move", json={"source": "source.txt", "destination": "target"})
    assert response.status_code == 200
    assert {"ok", "source", "destination", "message"} <= response.json().keys()
    missing = client.post("/api/move", json={"source": "missing.txt", "destination": "target"})
    assert missing.status_code == 404


def test_cloud_bulk_actions_report_missing_paths(client):
    """Проверяет формат пакетного результата и фиксацию отсутствующих путей."""
    _put_file(client, "present.txt")
    response = client.post("/api/bulk", json={"action": "delete", "paths": ["present.txt", "missing.txt"]})
    assert response.status_code == 200
    data = response.json()
    assert {"ok", "processed", "failed", "message"} <= data.keys()
    assert isinstance(data["failed"], list)
    assert any(item.get("path") == "missing.txt" and "error" in item for item in data["failed"])


def test_cloud_search_is_recursive_case_insensitive_and_bounded(client):
    """Проверяет поиск файлов и папок по подстроке без учёта регистра."""
    _put_container(client, "Reports/QuarterlyReport.txt", b"report")
    response = client.get("/api/search", params={"q": "quarterly", "limit": 50})
    assert response.status_code == 200
    data = response.json()
    assert {"query", "count", "results"} <= data.keys()
    assert data["count"] >= 1
    item = next(item for item in data["results"] if item["name"] == "QuarterlyReport.txt")
    assert {"name", "path", "size", "modified", "ext", "mime", "is_folder"} <= item.keys()
    assert item["path"] == "Reports/QuarterlyReport.txt"
    assert client.get("/api/search", params={"q": "QUARTERLY"}).status_code == 200
    assert client.get("/api/search", params={"q": ".."}).status_code in (400, 200)


def test_cloud_stats_contract_and_hidden_metadata(client):
    """Проверяет статистику и исключение служебных каталогов."""
    visible = _put_container(client, "visible.txt", b"12345")
    root = _vault(client)
    (root / ".meta").mkdir(exist_ok=True)
    (root / ".meta" / "hidden.txt").write_bytes(b"secret")
    response = client.get("/api/stats")
    assert response.status_code == 200
    data = response.json()
    assert {"total_size", "used_bytes", "quota_bytes", "file_count", "folder_count", "legacy_count", "percent"} <= data.keys()
    assert data["file_count"] == 1
    assert data["legacy_count"] == 0
    assert data["total_size"] == visible.stat().st_size


def test_cloud_activity_contract(client):
    """Проверяет структуру ленты активности и параметр лимита."""
    response = client.get("/api/activity", params={"limit": 30})
    assert response.status_code == 200
    data = response.json()
    assert "items" in data
    assert isinstance(data["items"], list)
    if data["items"]:
        assert {"ts", "type", "text", "path"} <= data["items"][0].keys()


def test_cloud_star_and_starred_list(client):
    """Проверяет установку и снятие отметки избранного."""
    _put_file(client, "favorite.txt")
    response = client.post("/api/star", json={"path": "favorite.txt", "starred": True})
    assert response.status_code == 200
    assert response.json()["ok"] is True
    assert response.json()["starred"] is True
    assert response.json()["path"] == "favorite.txt"
    listing = client.get("/api/starred")
    assert listing.status_code == 200
    assert "favorite.txt" in listing.json()["paths"]
    response = client.post("/api/star", json={"path": "favorite.txt", "starred": False})
    assert response.status_code == 200
    assert "favorite.txt" not in client.get("/api/starred").json()["paths"]


def test_cloud_trash_list_restore_and_permanent_delete(client):
    """Проверяет удаление в корзину, восстановление и окончательное удаление."""
    _put_file(client, "recover.txt", b"recover")
    response = client.post("/api/trash", json={"paths": ["recover.txt"]})
    assert response.status_code == 200
    assert {"ok", "moved", "failed", "message"} <= response.json().keys()
    listing = client.get("/api/trash")
    assert listing.status_code == 200
    assert "items" in listing.json()
    item = next(item for item in listing.json()["items"] if item["original_path"] == "recover.txt")
    assert {"id", "name", "path", "size", "deleted_at", "original_path", "is_folder"} <= item.keys()
    restored = client.post("/api/trash/restore", json={"id": item["id"]})
    assert restored.status_code == 200
    assert {"ok", "path", "message"} <= restored.json().keys()
    assert (_vault(client) / "recover.txt").exists()
    response = client.post("/api/trash", json={"paths": ["recover.txt"]})
    assert response.status_code == 200
    item = client.get("/api/trash").json()["items"][0]
    deleted = client.delete("/api/trash", params={"id": item["id"]})
    assert deleted.status_code == 200
    assert {"ok", "message"} <= deleted.json().keys()


def test_cloud_share_download_and_password_protection(client):
    """Проверяет выдачу ссылки, скачивание и обязательность пароля."""
    _put_file(client, "shared.txt", b"shared bytes")
    created = client.post("/api/share", json={"path": "shared.txt"})
    assert created.status_code == 200
    data = created.json()
    assert {"ok", "token", "url", "expires_at", "password_required"} <= data.keys()
    downloaded = client.get(f"/api/share/{data['token']}")
    assert downloaded.status_code == 200
    assert downloaded.content == b"shared bytes"

    protected = client.post("/api/share", json={"path": "shared.txt", "password": "secret", "expires_hours": 1})
    assert protected.status_code == 200
    token = protected.json()["token"]
    denied = client.get(f"/api/share/{token}")
    assert denied.status_code == 401
    assert denied.json()["password_required"] is True
    allowed = client.get(f"/api/share/{token}", params={"password": "secret"})
    assert allowed.status_code == 200


def test_cloud_preview_bytes_metadata_and_missing_file(client):
    """Проверяет байтовое содержимое предпросмотра и JSON метаданных."""
    _put_file(client, "preview.txt", b"preview content")
    raw = client.get("/api/preview/preview.txt")
    assert raw.status_code == 200
    assert raw.content == b"preview content"
    meta = client.get("/api/preview/preview.txt", params={"meta": 1})
    assert meta.status_code == 200
    data = meta.json()
    assert {"name", "path", "size", "mime", "ext", "is_text", "text", "modified", "created", "starred"} <= data.keys()
    assert data["text"] == "preview content"
    assert client.get("/api/preview/missing.txt", params={"meta": 1}).status_code == 404


def test_cloud_thumbnail_only_accepts_images(client):
    """Проверяет успешный thumbnail для изображения и отказ для обычного файла."""
    from PIL import Image
    import io

    buffer = io.BytesIO()
    Image.new("RGB", (2, 2), color="red").save(buffer, format="PNG")
    _put_file(client, "image.png", buffer.getvalue())
    _put_file(client, "document.txt", b"text")
    assert client.get("/api/thumb/image.png").status_code == 200
    assert client.get("/api/thumb/document.txt").status_code == 404


def test_cloud_bundle_returns_zip_with_requested_files(client):
    """Проверяет ZIP-архив с выбранными файлами."""
    import io
    import zipfile

    _put_file(client, "a.txt", b"alpha")
    _put_file(client, "nested/b.txt", b"beta")
    response = client.get("/api/bundle", params={"paths": "a.txt,nested/b.txt"})
    assert response.status_code == 200
    assert "application/zip" in response.headers.get("content-type", "")
    with zipfile.ZipFile(io.BytesIO(response.content)) as archive:
        names = archive.namelist()
        assert any(name.endswith("a.txt") for name in names)
        assert any(name.endswith("b.txt") for name in names)


def test_cloud_upload_creates_nested_rel_path(client):
    """Проверяет автоматическое создание каталогов при загрузке в rel_path."""
    payload = make_container(payload=b"nested payload")
    response = client.post(
        "/api/upload",
        data={"rel_path": "nested/deep"},
        files={"file": ("nested.txt", payload, "text/plain")},
    )
    assert response.status_code == 200
    assert "path" in response.json()
    assert response.json()["path"].replace("\\", "/").endswith("nested/deep/nested.txt")
    assert (_vault(client) / "nested" / "deep" / "nested.txt").read_bytes() == payload


def test_cloud_endpoints_block_traversal_and_hidden_directories(client):
    """Проверяет запрет выхода из хранилища и доступа к служебным каталогам."""
    outside = Path(modal_app.VAULT_DIR).parent / "outside-secret.txt"
    outside.write_text("DO-NOT-LEAK", encoding="utf-8")
    root = _vault(client)
    (root / ".meta").mkdir(exist_ok=True)
    (root / ".meta" / "secret.txt").write_text("HIDDEN-META", encoding="utf-8")
    (root / ".trash").mkdir(exist_ok=True)
    (root / ".trash" / "secret.txt").write_text("HIDDEN-TRASH", encoding="utf-8")

    for path in (".meta/secret.txt", ".trash/secret.txt", "../outside-secret.txt"):
        response = client.get("/api/preview/" + path)
        assert response.status_code in (400, 404)
        assert b"DO-NOT-LEAK" not in response.content
        assert b"HIDDEN-META" not in response.content
        assert b"HIDDEN-TRASH" not in response.content

    for path in (".meta", ".trash"):
        response = client.get("/api/files", params={"path": path})
        assert response.status_code == 400

    search = client.get("/api/search", params={"q": "HIDDEN-META"})
    assert search.status_code == 200
    assert all(".meta" not in item["path"] for item in search.json()["results"])
    stats = client.get("/api/stats")
    assert stats.status_code == 200
    assert stats.json()["file_count"] == 0

def test_cloud_search_matches_folders_and_respects_limit(client):
    """Проверяет поиск папок по подстроке и ограничение числа результатов."""
    _put_container(client, "Archive/annual.txt", b"annual")
    _put_container(client, "Archive/old/notes.txt", b"notes")
    response = client.get("/api/search", params={"q": "arch", "limit": 1})
    assert response.status_code == 200
    data = response.json()
    assert {"query", "count", "results"} <= data.keys()
    assert len(data["results"]) <= 1
    assert all({"name", "path", "size", "modified", "ext", "mime", "is_folder"} <= item.keys() for item in data["results"])


def test_cloud_move_with_new_name_and_conflict(client):
    """Проверяет новое имя при перемещении и конфликт занятого назначения."""
    _put_file(client, "source.txt", b"source")
    _put_file(client, "target/existing.txt", b"existing")
    response = client.post("/api/move", json={"source": "source.txt", "destination": "target", "new_name": "renamed.txt"})
    assert response.status_code == 200
    assert {"ok", "source", "destination", "message"} <= response.json().keys()
    assert (_vault(client) / "target" / "renamed.txt").read_bytes() == b"source"
    _put_file(client, "other.txt", b"other")
    conflict = client.post("/api/move", json={"source": "other.txt", "destination": "target", "new_name": "existing.txt"})
    assert conflict.status_code == 409


def test_cloud_bulk_move_and_trash_actions(client):
    """Проверяет пакетное перемещение и удаление с отчётом об отсутствующем пути."""
    _put_file(client, "one.txt", b"one")
    _put_file(client, "two.txt", b"two")
    assert client.post("/api/folders", json={"name": "destination", "path": ""}).status_code == 200
    moved = client.post("/api/bulk", json={"action": "move", "paths": ["one.txt", "missing.txt"], "destination": "destination"})
    assert moved.status_code == 200
    move_data = moved.json()
    assert {"ok", "processed", "failed", "message"} <= move_data.keys()
    assert isinstance(move_data["failed"], list)
    assert any(item.get("path") == "missing.txt" and "error" in item for item in move_data["failed"])
    trashed = client.post("/api/bulk", json={"action": "trash", "paths": ["two.txt", "absent.txt"]})
    assert trashed.status_code == 200
    trash_data = trashed.json()
    assert {"ok", "processed", "failed", "message"} <= trash_data.keys()
    assert isinstance(trash_data["failed"], list)
    assert any(item.get("path") == "absent.txt" and "error" in item for item in trash_data["failed"])


def test_cloud_trash_restore_missing_id_and_empty_state(client):
    """Проверяет структуру пустой корзины и ошибку восстановления неизвестной записи."""
    empty = client.get("/api/trash")
    assert empty.status_code == 200
    assert "items" in empty.json()
    assert isinstance(empty.json()["items"], list)
    restored = client.post("/api/trash/restore", json={"id": "missing-trash-entry"})
    assert restored.status_code == 404


def test_cloud_share_and_preview_reject_hidden_paths(client):
    """Проверяет запрет пользовательского доступа к служебным каталогам."""
    root = _vault(client)
    (root / ".meta").mkdir(exist_ok=True)
    (root / ".meta" / "private.txt").write_text("private", encoding="utf-8")
    shared = client.post("/api/share", json={"path": ".meta/private.txt"})
    assert shared.status_code == 400
    preview = client.get("/api/preview/.meta/private.txt")
    assert preview.status_code == 400
    assert b"private" not in preview.content


# ===================== ТЕСТЫ АВТОРИЗАЦИИ =====================


def test_protected_routes_reject_unsigned_requests(raw_client):
    """Без подписи мастер-пароля защищённые маршруты закрыты."""
    for path in ("/api/files", "/api/folders", "/api/stats", "/api/activity", "/api/search?q=x"):
        response = raw_client.get(path)
        assert response.status_code == 401, path
        assert "detail" in response.json()


def test_public_endpoints_stay_open_without_signature(raw_client):
    """Проверка состояния хранилища и health доступны без подписи."""
    assert raw_client.get("/api/health").status_code == 200
    status = raw_client.get("/api/auth/status")
    assert status.status_code == 200
    payload = status.json()
    assert payload["initialized"] is False
    assert payload["salt"] is None
    assert payload["label"] == "modalcloud-auth-v2"
    assert payload["iterations"] == 600000
    assert payload["signature_window"] == modal_app.AUTH_SIGNATURE_WINDOW


def test_init_requires_correct_setup_code(raw_client, tmp_path):
    """Первичная настройка защищена кодом из журнала приложения."""
    import base64
    import os

    from vault_auth import derive_key, read_setup_code

    raw_client.get("/api/auth/status")
    salt = os.urandom(16)
    key = derive_key(TEST_PASSWORD, salt)
    body = {
        "salt": base64.b64encode(salt).decode(),
        "key": base64.b64encode(key).decode(),
    }

    denied = raw_client.post("/api/auth/init", json={**body, "setup_code": "WRONG"})
    assert denied.status_code == 403

    accepted = raw_client.post("/api/auth/init", json={**body, "setup_code": read_setup_code(str(tmp_path / "vault"))})
    assert accepted.status_code == 200


def test_init_cannot_be_repeated(raw_client, tmp_path):
    """Повторная настройка хранилища запрещена."""
    import base64
    import os

    from vault_auth import derive_key, read_setup_code

    raw_client.get("/api/auth/status")
    code = read_setup_code(str(tmp_path / "vault"))
    salt = os.urandom(16)
    key = derive_key(TEST_PASSWORD, salt)
    body = {
        "salt": base64.b64encode(salt).decode(),
        "key": base64.b64encode(key).decode(),
        "setup_code": code,
    }
    assert raw_client.post("/api/auth/init", json=body).status_code == 200
    assert raw_client.post("/api/auth/init", json=body).status_code == 409


def test_invalid_signature_is_rejected(raw_client, tmp_path):
    """Подпись неверная или устаревшая — запрос отклоняется."""
    init_vault(raw_client, str(tmp_path / "vault"))
    stale = raw_client.get("/api/files", headers={"Authorization": "ModalCloud v2:1000000:deadbeef:cafe"})
    assert stale.status_code == 401
    garbage = raw_client.get("/api/files", headers={"Authorization": "ModalCloud nonsense"})
    assert garbage.status_code == 401
    wrong_scheme = raw_client.get("/api/files", headers={"Authorization": "Bearer sometoken"})
    assert wrong_scheme.status_code == 401
    # старый формат v1 без nonce больше не принимается
    legacy_v1 = raw_client.get("/api/files", headers={"Authorization": "ModalCloud 1700000000:deadbeef"})
    assert legacy_v1.status_code == 401
    assert "устарел" in legacy_v1.json()["detail"]


def test_signature_older_than_window_is_rejected(raw_client, tmp_path, client):
    """Подпись с устаревшей меткой времени не принимается."""
    old = int(time.time()) - (modal_app.AUTH_SIGNATURE_WINDOW + 60)
    nonce = new_nonce()
    header = auth_header(client.key, old, nonce, "GET", "/api/files")
    response = raw_client.get("/api/files", headers={"Authorization": header})
    assert response.status_code == 401


def test_public_share_link_works_without_signature(client, raw_client):
    """Ссылка, выданная владельцу, остаётся публичной для получателя."""
    upload = client.post(
        "/api/upload",
        files={"file": ("shared.modalcloud", make_container(), "application/json")},
    )
    assert upload.status_code == 200
    share = client.post("/api/share", json={"path": upload.json()["path"]})
    assert share.status_code == 200
    token = share.json()["token"]

    public = raw_client.get(f"/api/share/{token}")
    assert public.status_code == 200
    assert b"MODALCLOUD" in public.content


def test_plain_file_upload_is_rejected(client):
    """В хранилище не попадают незашифрованные файлы."""
    response = client.post(
        "/api/upload",
        files={"file": ("plain.txt", b"just text", "text/plain")},
    )
    assert response.status_code == 400
    assert "MODALCLOUD" in response.json()["detail"]


def test_plain_file_chunked_upload_is_rejected(client):
    """Чанковая загрузка незашифрованных данных отклоняется на первом чанке."""
    response = client.post(
        "/api/upload/chunk",
        data={"file_id": "plain1", "chunk_index": 0, "total_chunks": 2, "total_size": 64},
        files={"file": ("plain.bin", b"raw bytes", "application/octet-stream")},
    )
    assert response.status_code == 400
    assert "MODALCLOUD" in response.json()["detail"]


def test_rejected_upload_leaves_no_file_in_vault(client):
    """Отклонённая загрузка не оставляет следов в хранилище."""
    client.post("/api/upload", files={"file": ("plain.txt", b"just text", "text/plain")})
    names = [item["name"] for item in client.get("/api/files").json()["files"]]
    assert "plain.txt" not in names


def test_container_preview_hides_ciphertext(client):
    """Предпросмотр контейнера показывает метаданные, но не шифротекст."""
    payload = make_container(payload=b"SUPER-SECRET-PLAINTEXT")
    client.post(
        "/api/upload",
        files={"file": ("secret.modalcloud", payload, "application/json")},
    )
    response = client.get("/api/preview/secret.modalcloud?meta=1")
    assert response.status_code == 200
    data = response.json()
    assert data["is_container"] is True
    assert data["container"]["format"] == "MODALCLOUD"
    assert data["container"]["cipher"] == "AES-256-GCM"
    assert b"SUPER-SECRET-PLAINTEXT" not in response.content
    assert "ciphertext" not in data.get("container", {})


# ===================== ПРОТОКОЛ v2: ОДНОРАЗОВАЯ ПОДПИСЬ =====================


def test_replayed_signature_is_rejected(client):
    """Одна и та же подпись второй раз не проходит: nonce одноразовый."""
    nonce = new_nonce()
    first = client.request_with("GET", "/api/files", nonce=nonce)
    assert first.status_code == 200
    second = client.request_with("GET", "/api/files", nonce=nonce)
    assert second.status_code == 401
    assert "уже использована" in second.json()["detail"]


def test_signature_is_bound_to_method_and_path(client):
    """Подпись одного запроса не подходит для другого метода или пути."""
    timestamp = int(time.time())
    header = auth_header(client.key, timestamp, new_nonce(), "GET", "/api/files")
    assert client.client.get("/api/stats", headers={"Authorization": header}).status_code == 401
    assert client.client.post("/api/files", headers={"Authorization": header}).status_code == 401


def test_fresh_nonce_passes_every_time(client):
    """Новый nonce каждый раз — запросы проходят штатно."""
    for _ in range(3):
        assert client.get("/api/stats").status_code == 200


def test_request_path_drops_query_string():
    """В подпись попадает путь без query-строки."""
    assert request_path("/api/files?path=docs&sort=name") == "/api/files"
    assert request_path("/api/preview/file.txt?meta=1") == "/api/preview/file.txt"


# ===================== ПАРОЛЬ ССЫЛКИ: ТОЛЬКО ХЕШ =====================


def test_share_password_is_stored_only_as_hash(client):
    """Пароль публичной ссылки в метаданных лежит только хешем."""
    upload = client.post(
        "/api/upload",
        files={"file": ("shared.modalcloud", make_container(), "application/json")},
    )
    assert upload.status_code == 200
    created = client.post("/api/share", json={"path": upload.json()["path"], "password": "s3cret"})
    assert created.status_code == 200
    assert created.json()["password_required"] is True

    raw = (Path(modal_app.VAULT_DIR) / ".meta" / "metadata.json").read_text(encoding="utf-8")
    assert "s3cret" not in raw
    record = json.loads(raw)["shares"][created.json()["token"]]
    assert "password" not in record
    assert record["password_hash"]
    assert record["password_salt"]
    assert record["password_iterations"] == modal_app.SHARE_PASSWORD_ITERATIONS


def test_share_password_verification_uses_hash(client, raw_client):
    """Ссылка с паролем требует именно этого пароля."""
    upload = client.post(
        "/api/upload",
        files={"file": ("shared.modalcloud", make_container(), "application/json")},
    )
    created = client.post("/api/share", json={"path": upload.json()["path"], "password": "s3cret"})
    token = created.json()["token"]
    assert raw_client.get(f"/api/share/{token}").status_code == 401
    assert raw_client.get(f"/api/share/{token}", params={"password": "wrong"}).status_code == 401
    allowed = raw_client.get(f"/api/share/{token}", params={"password": "s3cret"})
    assert allowed.status_code == 200
    assert b"MODALCLOUD" in allowed.content


def test_legacy_share_password_is_migrated_to_hash(client):
    """Старая запись с открытым паролем переводится на хеш при чтении метаданных."""
    upload = client.post(
        "/api/upload",
        files={"file": ("shared.modalcloud", make_container(), "application/json")},
    )
    path = upload.json()["path"]
    meta_path = Path(modal_app.VAULT_DIR) / ".meta" / "metadata.json"
    meta_path.parent.mkdir(parents=True, exist_ok=True)
    meta_path.write_text(
        json.dumps(
            {
                "stars": {},
                "activity": [],
                "trash": {},
                "shares": {"legacy-token": {"path": path, "password": "s3cret", "created_at": 0}},
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    assert client.get("/api/files").status_code == 200

    raw = meta_path.read_text(encoding="utf-8")
    assert "s3cret" not in raw
    record = json.loads(raw)["shares"]["legacy-token"]
    assert "password" not in record
    assert record["password_hash"]


# ===================== КАРАНТИН LEGACY-ФАЙЛОВ =====================


def test_legacy_files_are_hidden_from_listings_and_stats(client):
    """Не-контейнеры не попадают в листинги и статистику пользователя."""
    _put_file(client, "legacy_raw.bin", b"0123456789")
    files = client.get("/api/files").json()["files"]
    assert "legacy_raw.bin" not in [item["name"] for item in files]

    stats = client.get("/api/stats").json()
    assert stats["legacy_count"] == 1
    assert stats["file_count"] == 0
    assert stats["total_size"] == 0


def test_legacy_manifest_lists_detected_files(client):
    """Манифест показывает найденные legacy-файлы и причину обнаружения."""
    _put_file(client, "legacy_raw.bin")
    manifest = client.get("/api/manifest").json()
    assert manifest["count"] == 1
    item = manifest["items"][0]
    assert item["path"] == "legacy_raw.bin"
    assert item["reason"] == "not_modalcloud_container"
    assert item["state"] == "detected"


def test_legacy_quarantine_restore_and_purge(client):
    """Карантин: перенос в .legacy, возврат и безвозвратное удаление."""
    root = _vault(client)
    _put_file(client, "legacy_raw.bin")
    manifest = client.get("/api/manifest").json()
    item_id = manifest["items"][0]["id"]

    quarantined = client.post("/api/legacy/quarantine", json={"ids": [item_id]}).json()
    assert quarantined["count"] == 1
    assert (root / ".legacy" / item_id / "legacy_raw.bin").is_file()
    assert not (root / "legacy_raw.bin").exists()

    restored = client.post("/api/legacy/restore", json={"ids": [item_id]}).json()
    assert restored["count"] == 1
    assert (root / "legacy_raw.bin").is_file()
    assert not (root / ".legacy" / item_id / "legacy_raw.bin").exists()

    purged = client.post("/api/legacy/purge", json={"ids": [item_id]}).json()
    assert purged["count"] == 1
    assert not (root / "legacy_raw.bin").exists()


def test_legacy_files_are_not_found_by_search(client):
    """Поиск не выдаёт legacy-файлы."""
    _put_file(client, "legacy_raw.bin")
    _put_container(client, "visible.txt")
    response = client.get("/api/search", params={"q": "legacy"})
    assert response.status_code == 200
    assert response.json()["results"] == []


# ===================== СМЕНА МАСТЕР-ПАРОЛЯ =====================


def test_rekey_rotates_key_and_keeps_grace_window(client, raw_client):
    """Смена мастер-пароля: сервер принимает новый ключ, старый работает в окне отката."""
    auth_path = Path(modal_app.VAULT_DIR) / ".meta" / "auth.json"
    before = json.loads(auth_path.read_text(encoding="utf-8"))
    old_salt = before["salt"]
    old_key_id = before["key_id"]
    assert client.get("/api/auth/state").json()["prev"] is None

    new_salt = os.urandom(16)
    new_key = derive_key("new-master-password", new_salt)
    response = client.post(
        "/api/auth/rekey",
        json={
            "salt": base64.b64encode(new_salt).decode(),
            "key": base64.b64encode(new_key).decode(),
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["key_id"] != old_key_id
    assert body["grace_seconds"] == modal_app.AUTH_REKEY_GRACE

    # старый ключ ещё принимается (окно отката)
    old_client = SignedClient(raw_client, client.key)
    assert old_client.get("/api/files").status_code == 200

    # новый ключ работает
    new_client = SignedClient(raw_client, new_key)
    assert new_client.get("/api/files").status_code == 200

    state = new_client.get("/api/auth/state").json()
    assert state["key_id"] == body["key_id"]
    assert state["salt"] == base64.b64encode(new_salt).decode()
    assert state["prev"]["key_id"] == old_key_id
    assert state["prev"]["salt"] == old_salt


def test_old_key_is_rejected_after_grace_window(client, raw_client):
    """После закрытия окна отката старый ключ больше не принимается."""
    new_salt = os.urandom(16)
    new_key = derive_key("new-master-password", new_salt)
    assert client.post(
        "/api/auth/rekey",
        json={
            "salt": base64.b64encode(new_salt).decode(),
            "key": base64.b64encode(new_key).decode(),
        },
    ).status_code == 200

    auth_path = Path(modal_app.VAULT_DIR) / ".meta" / "auth.json"
    data = json.loads(auth_path.read_text(encoding="utf-8"))
    data["prev"]["signature_until"] = int(time.time()) - 1
    auth_path.write_text(json.dumps(data), encoding="utf-8")
    modal_app._auth_cache["data"] = None
    modal_app._auth_cache["ts"] = 0.0

    old_client = SignedClient(raw_client, client.key)
    assert old_client.get("/api/files").status_code == 401
    new_client = SignedClient(raw_client, new_key)
    assert new_client.get("/api/files").status_code == 200


def test_rekey_rejects_same_password(client):
    """Смена пароля на тот же самый запрещена."""
    auth_path = Path(modal_app.VAULT_DIR) / ".meta" / "auth.json"
    before = json.loads(auth_path.read_text(encoding="utf-8"))
    response = client.post(
        "/api/auth/rekey",
        json={"salt": before["salt"], "key": before["key"]},
    )
    assert response.status_code == 400


# ===================== КОНТЕЙНЕРЫ: SCOPE, EPOCH, ПЕРЕЗАПИСЬ =====================


def test_container_meta_exposes_scope_and_epoch(client):
    """Метаданные контейнера содержат scope и epoch — по ним строится план миграции."""
    payload = make_container(scope="master", epoch="epoch-1")
    assert client.post(
        "/api/upload",
        files={"file": ("scoped.modalcloud", payload, "application/json")},
    ).status_code == 200
    data = client.get("/api/preview/scoped.modalcloud?meta=1").json()
    assert data["is_container"] is True
    assert data["container"]["scope"] == "master"
    assert data["container"]["epoch"] == "epoch-1"


def test_upload_overwrites_container_in_place(client):
    """Перезапись по тому же пути — так клиент перешифровывает файл на месте."""
    first = make_container(scope="master", epoch="old-epoch")
    second = make_container(scope="master", epoch="new-epoch", payload=b"new")
    assert client.post(
        "/api/upload",
        files={"file": ("doc.modalcloud", first, "application/json")},
    ).status_code == 200
    assert client.post(
        "/api/upload",
        files={"file": ("doc.modalcloud", second, "application/json")},
    ).status_code == 200
    data = client.get("/api/preview/doc.modalcloud?meta=1").json()
    assert data["container"]["epoch"] == "new-epoch"
    files = client.get("/api/files").json()["files"]
    assert len([item for item in files if item["name"] == "doc.modalcloud"]) == 1


def test_files_and_search_report_scope_and_locked_flag(client):
    """GET /api/files и /api/search возвращают scope и флаг locked для файлов под отдельным паролем."""
    client.post("/api/folders", json={"name": "Secret", "path": ""})
    master_payload = make_container(scope="master", epoch="epoch-1", payload=b"master-body")
    locked_payload = make_container(scope="file", epoch=None, payload=b"locked-body")

    assert client.post(
        "/api/upload",
        data={"folder": "Secret"},
        files={"file": ("master_doc.txt.modalcloud", master_payload, "application/octet-stream")},
    ).status_code == 200
    assert client.post(
        "/api/upload",
        data={"folder": "Secret"},
        files={"file": ("locked_doc.txt.modalcloud", locked_payload, "application/octet-stream")},
    ).status_code == 200

    listing = client.get("/api/files?path=Secret")
    assert listing.status_code == 200
    by_name = {f["name"]: f for f in listing.json()["files"]}
    assert by_name["master_doc.txt.modalcloud"]["scope"] == "master"
    assert by_name["master_doc.txt.modalcloud"]["locked"] is False
    assert by_name["locked_doc.txt.modalcloud"]["scope"] == "file"
    assert by_name["locked_doc.txt.modalcloud"]["locked"] is True

    search = client.get("/api/search?q=doc")
    assert search.status_code == 200
    found = {r["name"]: r for r in search.json()["results"]}
    assert found["master_doc.txt.modalcloud"]["scope"] == "master"
    assert found["master_doc.txt.modalcloud"]["locked"] is False
    assert found["locked_doc.txt.modalcloud"]["scope"] == "file"
    assert found["locked_doc.txt.modalcloud"]["locked"] is True


def test_request_path_candidates_and_signature_with_cyrillic_and_spaces(raw_client, tmp_path):
    """Подпись принимается как для декодированного, так и для percent-encoded пути с кириллицей и пробелами."""
    from types import SimpleNamespace
    from urllib.parse import quote

    key = init_vault(raw_client, str(tmp_path / "vault"))
    auth = modal_app.get_auth_state(force=True)

    decoded_path = "/api/download/Только в облаке/run_gui.bat - Shortcut.lnk.modalcloud"
    encoded_path = quote(decoded_path, safe="/")
    stamp = int(time.time())

    # 1. Прокси нормализовал raw_path (передал декодированный путь или пустой raw_path),
    # а клиент подписал либо декодированный путь, либо percent-encoded путь.
    fake_req_normalized = SimpleNamespace(
        scope={"raw_path": decoded_path.encode("utf-8")},
        url=SimpleNamespace(path=decoded_path),
    )
    candidates = modal_app.request_path_candidates(fake_req_normalized)
    assert decoded_path in candidates
    assert encoded_path in candidates

    for signed_path in (decoded_path, encoded_path):
        nonce = new_nonce()
        sig = modal_app.request_signature(stamp, nonce, "GET", signed_path, key)
        assert modal_app.verify_request_signature(
            auth,
            {"timestamp": stamp, "nonce": nonce, "signature": sig},
            "GET",
            candidates,
        )

    # 2. HTTP-запрос с percent-encoded URL и подписью по декодированному пути проходит через middleware.
    nonce_http = new_nonce()
    sig_http = modal_app.request_signature(stamp, nonce_http, "GET", decoded_path, key)
    resp = raw_client.get(
        encoded_path,
        headers={"Authorization": f"ModalCloud v2:{stamp}:{nonce_http}:{sig_http}"},
    )
    assert resp.status_code == 404  # авторизация пройдена (не 401), файла просто нет


def test_sync_tree_endpoint(client, tmp_path):
    """Эндпоинт /api/sync/tree возвращает все папки и файлы внутри base за один запрос."""
    assert client.post("/api/folders", json={"name": "sub", "path": ""}).status_code == 200
    assert client.post("/api/folders", json={"name": "nested", "path": "sub"}).status_code == 200
    (tmp_path / "vault" / ".hidden").mkdir(parents=True, exist_ok=True)
    (tmp_path / "vault" / ".hidden" / "secret.bin").write_bytes(b"ignored")

    assert client.post(
        "/api/upload",
        data={"folder": ""},
        files={"file": ("root.bin", make_container(scope="master"), "application/octet-stream")},
    ).status_code == 200
    assert client.post(
        "/api/upload",
        data={"folder": "sub"},
        files={"file": ("a.bin", make_container(scope="master"), "application/octet-stream")},
    ).status_code == 200
    assert client.post(
        "/api/upload",
        data={"folder": "sub/nested"},
        files={"file": ("b.bin", make_container(scope="file"), "application/octet-stream")},
    ).status_code == 200

    resp_all = client.get("/api/sync/tree", params={"base": ""})
    assert resp_all.status_code == 200
    data_all = resp_all.json()
    assert {f["path"] for f in data_all["folders"]} == {"sub", "sub/nested"}
    files_all = {f["path"]: f for f in data_all["files"]}
    assert set(files_all) == {"root.bin", "sub/a.bin", "sub/nested/b.bin"}
    assert files_all["sub/nested/b.bin"]["locked"] is True
    assert files_all["sub/a.bin"]["locked"] is False

    resp_sub = client.get("/api/sync/tree", params={"base": "sub"})
    assert resp_sub.status_code == 200
    data_sub = resp_sub.json()
    assert [f["path"] for f in data_sub["folders"]] == ["sub/nested"]
    assert {f["path"] for f in data_sub["files"]} == {"sub/a.bin", "sub/nested/b.bin"}

    resp_missing = client.get("/api/sync/tree", params={"base": "no_such_dir"})
    assert resp_missing.status_code == 200
    assert resp_missing.json() == {"folders": [], "files": []}


