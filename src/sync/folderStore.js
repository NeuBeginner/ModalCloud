/**
 * Запоминание папки, выбранной в Проводнике (File System Access API).
 *
 * DirectoryHandle можно положить в IndexedDB — браузер сам восстановит его
 * после перезагрузки страницы. Остаётся только заново получить разрешение
 * на чтение: это делается по клику пользователя (см. requestFolderPermission).
 *
 * Папка запоминается отдельно для каждого каталога облака, чтобы одна и та же
 * локальная папка могла зеркалиться в разные облачные каталоги независимо.
 */

import { HANDLE_STORE, dbDelete, dbGet, dbPut, hasIndexedDb } from './db.js';

/** Ключ записи папки: свой для каждого каталога облака. */
export function folderKey(cloudBase = '') {
  return `folder:${cloudBase || ''}`;
}

/**
 * Сохраняет папку. Если IndexedDB недоступен, возвращает persisted:false —
 * синхронизация всё равно работает, но папку придётся выбирать заново.
 */
export async function saveFolder({ handle, cloudBase = '', name = '' } = {}) {
  if (!handle) throw new Error('Папка не выбрана.');

  const payload = {
    handle,
    name: name || handle.name || '',
    cloudBase: cloudBase || '',
    savedAt: Date.now()
  };

  if (!hasIndexedDb()) return { ...payload, persisted: false };

  try {
    await dbPut(HANDLE_STORE, folderKey(cloudBase), payload);
    return { ...payload, persisted: true };
  } catch (err) {
    return { ...payload, persisted: false, error: err && err.message ? err.message : String(err) };
  }
}

/** Возвращает запомненную папку или null. */
export async function loadFolder(cloudBase = '') {
  if (!hasIndexedDb()) return null;
  try {
    const data = await dbGet(HANDLE_STORE, folderKey(cloudBase));
    if (!data || !data.handle) return null;
    return data;
  } catch (_) {
    return null;
  }
}

/** Забывает запомненную папку. */
export async function clearFolder(cloudBase = '') {
  if (!hasIndexedDb()) return false;
  try {
    await dbDelete(HANDLE_STORE, folderKey(cloudBase));
    return true;
  } catch (_) {
    return false;
  }
}

/**
 * Текущее состояние разрешения на чтение папки:
 * 'granted' | 'prompt' | 'denied' | 'unsupported' | 'unknown'.
 */
export async function queryFolderPermission(handle, mode = 'read') {
  if (!handle || typeof handle.queryPermission !== 'function') return 'unsupported';
  try {
    const state = await handle.queryPermission({ mode });
    return state || 'unknown';
  } catch (_) {
    return 'unknown';
  }
}

/**
 * Просит браузер выдать доступ к папке. Вызывать только из обработчика
 * клика пользователя — иначе браузер отклонит запрос.
 */
export async function requestFolderPermission(handle, mode = 'read') {
  if (!handle || typeof handle.requestPermission !== 'function') return 'unsupported';
  try {
    const state = await handle.requestPermission({ mode });
    return state || 'denied';
  } catch (_) {
    return 'denied';
  }
}
