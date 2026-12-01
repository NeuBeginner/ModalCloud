/**
 * Общая база IndexedDB для синхронизации.
 *
 * Хранит два вида данных:
 *   manifests — снимок отправленного (манифесты зеркал);
 *   handles   — DirectoryHandle папки, выбранной в Проводнике.
 *
 * Версия 2: в версии 1 существовал только магазин manifests. Открытие базы
 * с меньшей версией, чем уже создана, браузер не допускает, поэтому обе
 * части кода обязаны открывать базу через этот модуль.
 *
 * Самовосстановление: если база уже существует с текущей версией, но без
 * нужных магазинов (например, её создал посторонний код, запросивший версию
 * без onupgradeneeded), браузер повторно событие обновления не присылает —
 * магазины так и не появятся, а любая транзакция завершится NotFoundError.
 * Поэтому openSyncDb() проверяет состав магазинов и при нехватке расширяет
 * версию базы, создавая недостающие магазины без удаления существующих.
 */

export const DB_NAME = 'modalcloud-sync';
export const DB_VERSION = 2;
export const MANIFEST_STORE = 'manifests';
export const HANDLE_STORE = 'handles';

/** Доступен ли IndexedDB (в приватном режиме может быть недоступен). */
export function hasIndexedDb() {
  try {
    return typeof indexedDB !== 'undefined' && indexedDB !== null;
  } catch (_) {
    return false;
  }
}

/** Создаёт недостающие магазины (существующие не трогает). */
function createMissingStores(db) {
  if (!db.objectStoreNames.contains(MANIFEST_STORE)) {
    db.createObjectStore(MANIFEST_STORE, { keyPath: 'scope' });
  }
  if (!db.objectStoreNames.contains(HANDLE_STORE)) {
    db.createObjectStore(HANDLE_STORE);
  }
}

/** Есть ли в базе оба нужных магазина. */
function hasAllStores(db) {
  return db.objectStoreNames.contains(MANIFEST_STORE) && db.objectStoreNames.contains(HANDLE_STORE);
}

/**
 * Низкоуровневое открытие базы.
 *
 * version === undefined — открыть как есть (текущая версия). Именно такой
 * вызов безопасен: браузер не присылает onupgradeneeded, если версия не
 * повышается, поэтому состояние базы всегда видно целиком.
 */
function openRaw(version) {
  return new Promise((resolve, reject) => {
    let request;
    try {
      request = version === undefined
        ? indexedDB.open(DB_NAME)
        : indexedDB.open(DB_NAME, version);
    } catch (err) {
      reject(err);
      return;
    }
    request.onupgradeneeded = () => {
      try {
        createMissingStores(request.result);
      } catch (_) {
        // Если магазины создать не удалось — сообщим об этом при проверке.
      }
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error || new Error('Не удалось открыть базу синхронизации.'));
    request.onblocked = () => reject(new Error('База синхронизации занята другой вкладкой.'));
  });
}

/**
 * Открывает базу и гарантирует наличие обоих магазинов.
 *
 * Путь восстановления:
 *   1) открыть как есть;
 *   2) если версия ниже требуемой — повысить её (сработает onupgradeneeded);
 *   3) если магазинов всё ещё не хватает — повысить версию ещё раз и создать
 *      недостающие магазины, не удаляя уже существующие (данные сохраняются).
 */
export async function openSyncDb() {
  let db = await openRaw();

  if (db.version < DB_VERSION) {
    db.close();
    db = await openRaw(DB_VERSION);
  }

  if (!hasAllStores(db)) {
    const nextVersion = db.version + 1;
    db.close();
    db = await openRaw(nextVersion);
  }

  if (!hasAllStores(db)) {
    db.close();
    throw new Error('База синхронизации повреждена: не удалось создать магазины.');
  }

  return db;
}

/** Читает одно значение из магазина. */
export function dbGet(storeName, key) {
  return openSyncDb().then((db) => new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, 'readonly');
    const request = tx.objectStore(storeName).get(key);
    request.onsuccess = () => resolve(request.result ?? null);
    request.onerror = () => reject(request.error);
  }).finally(() => db.close()));
}

/**
 * Записывает одно значение в магазин.
 *
 * Важно: магазин manifests создан с keyPath 'scope' (in-line keys). Браузер
 * запрещает передавать явный ключ в такой магазин — put() падает с DataError
 * («The object store uses in-line keys and the key parameter was provided»).
 * Поэтому для магазинов с keyPath ключ берётся из самого значения, а для
 * остальных (out-of-line) передаётся явно.
 */
export function dbPut(storeName, key, value) {
  return openSyncDb().then((db) => new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, 'readwrite');
    const store = tx.objectStore(storeName);

    if (store.keyPath) {
      const inlineKey = value && typeof value === 'object' ? value[store.keyPath] : undefined;
      if (inlineKey !== key) {
        tx.abort();
        reject(new Error(
          `Ключ значения «${inlineKey}» не совпадает с запрошенным «${key}»: ` +
          `магазин «${storeName}» хранит ключ в поле «${store.keyPath}».`
        ));
        return;
      }
      store.put(value);
    } else {
      store.put(value, key);
    }

    tx.oncomplete = () => resolve(true);
    tx.onerror = () => reject(tx.error);
    tx.onabort = () => reject(tx.error || new Error('Запись в базу синхронизации прервана.'));
  }).finally(() => db.close()));
}

/** Удаляет одно значение из магазина. */
export function dbDelete(storeName, key) {
  return openSyncDb().then((db) => new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, 'readwrite');
    tx.objectStore(storeName).delete(key);
    tx.oncomplete = () => resolve(true);
    tx.onerror = () => reject(tx.error);
    tx.onabort = () => reject(tx.error);
  }).finally(() => db.close()));
}

/** Все ключи магазина. */
export function dbKeys(storeName) {
  return openSyncDb().then((db) => new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, 'readonly');
    const request = tx.objectStore(storeName).getAllKeys();
    request.onsuccess = () => resolve(request.result || []);
    request.onerror = () => reject(request.error);
  }).finally(() => db.close()));
}
