/**
 * Тесты слоя хранения синхронизации (IndexedDB + манифест).
 *
 * Заглушка IndexedDB здесь НАМЕРЕННО строгая:
 *   - магазин с keyPath (in-line keys) отклоняет put() с явно переданным ключом
 *     — ровно как настоящий браузер (DataError);
 *   - операции асинхронные и завершают транзакцию (oncomplete/onerror/onabort).
 * Поверхностная заглушка этот запрет игнорировала, из-за чего реальный дефект
 * (манифест писался не в IndexedDB и не читался) проходил незамеченным.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';

/* ---------- Строгая заглушка IndexedDB ---------- */

function cloneValue(value) {
  if (value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map(cloneValue);
  const out = {};
  for (const [key, item] of Object.entries(value)) out[key] = cloneValue(item);
  return out;
}

function createFakeIndexedDb() {
  const databases = new Map();

  /** Реальные операции над данными магазина (без асинхронности). */
  function makeStore(name, keyPath) {
    const records = new Map();
    return {
      keyPath: keyPath || null,
      records,
      _put(value, key) {
        if (this.keyPath) {
          if (key !== undefined) {
            throw new DOMException(
              'The object store uses in-line keys and the key parameter was provided.',
              'DataError'
            );
          }
          const inlineKey = value ? value[this.keyPath] : undefined;
          if (inlineKey === undefined) {
            throw new DOMException(
              'The object store uses in-line keys and the key could not be extracted from the value.',
              'DataError'
            );
          }
          records.set(String(inlineKey), cloneValue(value));
          return inlineKey;
        }
        const finalKey = key === undefined ? String(records.size + 1) : key;
        records.set(String(finalKey), cloneValue(value));
        return finalKey;
      },
      _get(key) {
        return records.has(String(key)) ? cloneValue(records.get(String(key))) : undefined;
      },
      _delete(key) { records.delete(String(key)); },
      _getAllKeys() { return [...records.keys()]; },
      _getAll() { return [...records.values()].map(cloneValue); }
    };
  }

  /** Асинхронная операция: отдаёт request-объект и доводит транзакцию до конца. */
  function runOperation(tx, work) {
    const req = { onsuccess: null, onerror: null, result: undefined, error: null, readyState: 'pending' };
    tx.pending += 1;
    setTimeout(() => {
      tx.pending -= 1;
      try {
        req.result = work();
        req.readyState = 'done';
        if (req.onsuccess) req.onsuccess({ target: req });
        if (tx.pending === 0 && !tx.aborted) {
          tx.done = true;
          if (tx.oncomplete) tx.oncomplete({ target: tx });
        }
      } catch (err) {
        req.error = err;
        req.readyState = 'done';
        if (req.onerror) req.onerror({ target: req });
        tx.error = err;
        tx.aborted = true;
        tx.done = true;
        if (tx.onerror) tx.onerror({ target: tx });
        if (tx.onabort) tx.onabort({ target: tx });
      }
    }, 0);
    return req;
  }

  function createTransaction(db, storeNames, mode) {
    const names = Array.isArray(storeNames) ? storeNames : [storeNames];
    const tx = {
      mode: mode || 'readonly',
      oncomplete: null,
      onerror: null,
      onabort: null,
      error: null,
      pending: 0,
      done: false,
      aborted: false,
      objectStore(name) {
        const store = db.stores.get(name);
        if (!store) throw new DOMException(`No object store named ${name}.`, 'NotFoundError');
        return {
          keyPath: store.keyPath,
          put(value, key) { return runOperation(tx, () => store._put(value, key)); },
          get(key) { return runOperation(tx, () => store._get(key)); },
          delete(key) { return runOperation(tx, () => store._delete(key)); },
          getAllKeys() { return runOperation(tx, () => store._getAllKeys()); },
          getAll() { return runOperation(tx, () => store._getAll()); }
        };
      },
      abort() {
        if (this.done) return;
        this.aborted = true;
        this.done = true;
        this.error = this.error || new DOMException('Transaction aborted.', 'AbortError');
        if (this.onabort) this.onabort({ target: this });
      }
    };
    void names;
    return tx;
  }

  return {
    databases,
    open(name, version) {
      const req = {
        onsuccess: null, onerror: null, onupgradeneeded: null,
        result: undefined, error: null, readyState: 'pending'
      };
      setTimeout(() => {
        let db = databases.get(name);
        if (!db) {
          // Браузер: open(name) без версии создаёт базу версии 1,
          // open(name, N) — версии N с событием обновления (oldVersion 0).
          db = { name, version: version === undefined ? 1 : 0, stores: new Map() };
          db.objectStoreNames = { contains: (storeName) => db.stores.has(storeName) };
          db.createObjectStore = (storeName, options) => {
            const store = makeStore(storeName, options && options.keyPath);
            db.stores.set(storeName, store);
            return store;
          };
          db.deleteObjectStore = (storeName) => { db.stores.delete(storeName); };
          db.transaction = (storeNames, mode) => createTransaction(db, storeNames, mode);
          db.close = () => {};
          databases.set(name, db);
        }
        if (version !== undefined && version > db.version) {
          const oldVersion = db.version;
          db.version = version;
          req.result = db;
          req.readyState = 'done';
          if (req.onupgradeneeded) req.onupgradeneeded({ target: req, oldVersion, newVersion: version });
          if (req.onsuccess) req.onsuccess({ target: req });
          return;
        }
        req.result = db;
        req.readyState = 'done';
        if (req.onsuccess) req.onsuccess({ target: req });
      }, 0);
      return req;
    }
  };
}

/* ---------- Окружение для модулей ---------- */

function createLocalStorage() {
  const data = new Map();
  return {
    get length() { return data.size; },
    key(index) { return [...data.keys()][index] ?? null; },
    getItem(key) { return data.has(key) ? data.get(key) : null; },
    setItem(key, value) { data.set(key, String(value)); },
    removeItem(key) { data.delete(key); },
    clear() { data.clear(); }
  };
}

const fakeIndexedDb = createFakeIndexedDb();
globalThis.indexedDB = fakeIndexedDb;
if (!globalThis.DOMException) {
  globalThis.DOMException = class DOMException extends Error {
    constructor(message, name) { super(message); this.name = name || 'Error'; }
  };
}
globalThis.window = { localStorage: createLocalStorage() };

const { DB_NAME, DB_VERSION, HANDLE_STORE, MANIFEST_STORE, dbDelete, dbGet, dbKeys, dbPut, openSyncDb } =
  await import('../src/sync/db.js');
const { listManifestScopes, loadManifest, removeManifest, saveManifest } =
  await import('../src/sync/manifest.js');
const { loadFolder, saveFolder } = await import('../src/sync/folderStore.js');

function resetDb() {
  fakeIndexedDb.databases.clear();
  globalThis.window.localStorage.clear();
}

/* ---------- Тесты ---------- */

test('dbPut в магазин с keyPath сохраняет запись под ключом из значения', async () => {
  resetDb();
  const db = await openSyncDb();
  assert.equal(db.version, DB_VERSION);
  assert.equal(db.name, DB_NAME);
  db.close();

  const payload = { scope: 'зеркало-1', files: { 'a.txt': { size: 10 } } };
  await dbPut(MANIFEST_STORE, 'зеркало-1', payload);

  const loaded = await dbGet(MANIFEST_STORE, 'зеркало-1');
  assert.deepEqual(loaded, payload);
  assert.deepEqual(await dbKeys(MANIFEST_STORE), ['зеркало-1']);
});

test('dbPut отказывается, если ключ значения не совпадает с запрошенным', async () => {
  resetDb();
  await assert.rejects(
    () => dbPut(MANIFEST_STORE, 'зеркало-2', { scope: 'зеркало-другое' }),
    /не совпадает/
  );
  assert.deepEqual(await dbKeys(MANIFEST_STORE), []);
});

test('магазин без keyPath принимает явный ключ (папки)', async () => {
  resetDb();
  await dbPut(HANDLE_STORE, 'folder:корень', { name: 'Мои документы', handle: { name: 'Мои документы' } });
  assert.deepEqual(await dbGet(HANDLE_STORE, 'folder:корень'), {
    name: 'Мои документы',
    handle: { name: 'Мои документы' }
  });
  assert.deepEqual(await dbKeys(HANDLE_STORE), ['folder:корень']);
  await dbDelete(HANDLE_STORE, 'folder:корень');
  assert.deepEqual(await dbKeys(HANDLE_STORE), []);
});

test('манифест сохраняется и читается обратно (регрессия дельт)', async () => {
  resetDb();
  const scope = 'Зеркало';
  await saveManifest(scope, { files: { 'a.txt': { size: 1, mtime: 2 } } });

  const loaded = await loadManifest(scope);
  assert.ok(loaded, 'манифест должен читаться');
  assert.equal(loaded.scope, scope);
  assert.deepEqual(loaded.files['a.txt'], { size: 1, mtime: 2 });
  assert.ok(loaded.updatedAt > 0);
  assert.ok(await listManifestScopes().then((scopes) => scopes.includes(scope)));
});

test('манифест читается из localStorage, если в IndexedDB его нет (откат)', async () => {
  resetDb();
  globalThis.window.localStorage.setItem('modalcloud.sync.старое-зеркало', JSON.stringify({
    scope: 'старое-зеркало',
    files: { 'b.txt': { size: 5 } }
  }));

  const loaded = await loadManifest('старое-зеркало');
  assert.ok(loaded, 'манифест из localStorage должен читаться');
  assert.deepEqual(loaded.files['b.txt'], { size: 5 });
  assert.ok(await listManifestScopes().then((scopes) => scopes.includes('старое-зеркало')));
});

test('removeManifest убирает запись и из IndexedDB, и из localStorage', async () => {
  resetDb();
  const scope = 'удаляемое';
  await saveManifest(scope, { files: {} });
  await removeManifest(scope);
  assert.equal(await loadManifest(scope), null);
  assert.equal(globalThis.window.localStorage.getItem('modalcloud.sync.' + scope), null);
});

test('заглушка воспроизводит запрет браузера на явный ключ в магазине с keyPath', async () => {
  resetDb();
  const db = await openSyncDb();
  const store = db.transaction(MANIFEST_STORE, 'readwrite').objectStore(MANIFEST_STORE);
  assert.equal(store.keyPath, 'scope');

  // Ошибка приходит асинхронно, как в браузере: через request.onerror.
  const request = store.put({ scope: 'x' }, 'x');
  const error = await new Promise((resolve) => {
    request.onerror = (event) => resolve(event.target.error);
  });
  assert.equal(error.name, 'DataError');
  assert.match(error.message, /in-line keys/);
  db.close();
});

test('openSyncDb создаёт магазины, если база уже есть с текущей версией, но пустая', async () => {
  resetDb();

  // Посторонний код открыл базу с текущей версией, но не создал магазины:
  // браузер больше не пришлёт onupgradeneeded, и любая транзакция упала бы
  // с NotFoundError. openSyncDb обязан сам это вылечить.
  await new Promise((resolve) => {
    const request = fakeIndexedDb.open(DB_NAME, DB_VERSION);
    request.onsuccess = () => resolve();
  });

  const db = await openSyncDb();
  assert.ok(db.objectStoreNames.contains(MANIFEST_STORE), 'магазин манифестов должен появиться');
  assert.ok(db.objectStoreNames.contains(HANDLE_STORE), 'магазин папок должен появиться');
  db.close();

  await dbPut(HANDLE_STORE, 'folder:корень', { name: 'Рабочая папка', handle: { name: 'Рабочая папка' } });
  assert.equal((await dbGet(HANDLE_STORE, 'folder:корень')).name, 'Рабочая папка');
});

test('данные старой схемы переживают расширение базы', async () => {
  resetDb();

  // Версия 1: был только магазин манифестов.
  await new Promise((resolve) => {
    const request = fakeIndexedDb.open(DB_NAME, 1);
    request.onupgradeneeded = () => {
      request.result.createObjectStore(MANIFEST_STORE, { keyPath: 'scope' });
    };
    request.onsuccess = () => resolve(request.result);
  });
  await dbPut(MANIFEST_STORE, 'старое', { scope: 'старое', files: { 'a.txt': { size: 3 } } });

  const db = await openSyncDb();
  assert.ok(db.objectStoreNames.contains(HANDLE_STORE), 'магазин папок должен быть создан');
  db.close();

  const loaded = await dbGet(MANIFEST_STORE, 'старое');
  assert.ok(loaded, 'данные манифеста не должны пропасть');
  assert.deepEqual(loaded.files['a.txt'], { size: 3 });
});

test('папка запоминается и восстанавливается после «перезагрузки страницы»', async () => {
  resetDb();

  const saved = await saveFolder({
    handle: { name: 'Мои документы', kind: 'directory' },
    cloudBase: '',
    name: 'Мои документы'
  });
  assert.equal(saved.persisted, true, 'папка должна сохраниться в IndexedDB');

  const restored = await loadFolder('');
  assert.ok(restored, 'папка должна читаться обратно');
  assert.equal(restored.name, 'Мои документы');
  assert.equal(restored.handle.name, 'Мои документы');
});
