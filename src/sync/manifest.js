/**
 * Манифест синхронизации — снимок того, что уже отправлено в облако.
 *
 * Сервер отдаёт по файлу размер и время самого контейнера, а не оригинала,
 * поэтому «изменился ли файл» знает только клиент. Манифест хранит
 * отпечатки локальных файлов (размер, время модификации, при желании SHA-256)
 * и облачные пути контейнеров.
 *
 * Основное хранилище — общая база IndexedDB `modalcloud-sync` (см. db.js),
 * с откатом на localStorage, если IndexedDB недоступен (приватный режим).
 */

import { SYNC_SCHEMA_VERSION } from './plan.js';
import { MANIFEST_STORE, dbDelete, dbGet, dbKeys, dbPut, hasIndexedDb } from './db.js';

const LS_PREFIX = 'modalcloud.sync.';

function readLocal(scope) {
  try {
    const raw = window.localStorage.getItem(LS_PREFIX + scope);
    return raw ? JSON.parse(raw) : null;
  } catch (_) {
    return null;
  }
}

function writeLocal(scope, data) {
  try {
    window.localStorage.setItem(LS_PREFIX + scope, JSON.stringify(data));
    return true;
  } catch (_) {
    return false;
  }
}

function removeLocal(scope) {
  try {
    window.localStorage.removeItem(LS_PREFIX + scope);
  } catch (_) {
    /* игнорируем */
  }
}

/** Читает манифест зеркала. null — если синхронизация ещё не выполнялась. */
export async function loadManifest(scope) {
  if (!scope) return null;

  if (hasIndexedDb()) {
    try {
      const data = await dbGet(MANIFEST_STORE, scope);
      // Запись может лежать в localStorage (IndexedDB был недоступен при записи) —
      // тогда откат обязателен, иначе манифест считался бы пустым.
      if (data) return data;
    } catch (_) {
      /* откат на localStorage */
    }
  }

  return readLocal(scope);
}

/** Сохраняет манифест зеркала. */
export async function saveManifest(scope, data) {
  if (!scope) throw new Error('Не указан ключ зеркала синхронизации.');

  const payload = {
    ...data,
    scope,
    version: SYNC_SCHEMA_VERSION,
    updatedAt: Date.now()
  };

  if (hasIndexedDb()) {
    try {
      await dbPut(MANIFEST_STORE, scope, payload);
      return payload;
    } catch (_) {
      /* откат на localStorage */
    }
  }

  if (!writeLocal(scope, payload)) {
    throw new Error('Не удалось сохранить манифест синхронизации: хранилище браузера недоступно.');
  }
  return payload;
}

/** Удаляет манифест зеркала (например, по запросу пользователя). */
export async function removeManifest(scope) {
  if (!scope) return;

  if (hasIndexedDb()) {
    try {
      await dbDelete(MANIFEST_STORE, scope);
    } catch (_) {
      /* откат на localStorage */
    }
  }

  removeLocal(scope);
}

/** Список известных зеркал (для справки и отладки). */
export async function listManifestScopes() {
  const scopes = new Set();

  if (hasIndexedDb()) {
    try {
      const keys = await dbKeys(MANIFEST_STORE);
      keys.forEach((key) => scopes.add(String(key)));
    } catch (_) {
      /* откат на localStorage */
    }
  }

  try {
    for (let index = 0; index < window.localStorage.length; index += 1) {
      const key = window.localStorage.key(index);
      if (key && key.startsWith(LS_PREFIX)) scopes.add(key.slice(LS_PREFIX.length));
    }
  } catch (_) {
    /* игнорируем */
  }

  return [...scopes];
}
