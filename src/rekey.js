/**
 * Смена мастер-пароля: перешифровка хранилища в браузере.
 *
 * Сервер в курсе только смены ключа подписи — он не может расшифровать
 * файлы. Всю перешифровку делает браузер: контейнер скачивается, расшифровывается
 * старым мастер-паролем и тут же зашифровывается новым. Открытый текст наружу
 * не отдаётся и на диск не попадает.
 *
 * Порядок операций:
 *   1. POST /api/auth/rekey — сервер принимает новый ключ (подписан старым).
 *      Старый ключ ещё принимается в течение короткого окна, поэтому операцию
 *      можно откатить.
 *   2. Планирование — обход файлов и проверка метки epoch в каждом контейнере.
 *   3. Перешифровка — файл за файлом, с перезаписью по тому же пути.
 *
 * Миграцию можно прервать: состояние хранится в sessionStorage вкладки,
 * а оставшиеся файлы отличаются меткой epoch от текущей эпохи ключа.
 */

import {
  authFetch,
  changeMasterPassword,
  clearMigration,
  fetchAuthState,
  getMasterPassword,
  readMigration
} from './auth.js';
import { reencryptContainer } from './crypto.js';
import { uploadToModalApi } from './upload.js';

/** Рекурсивно собирает все файлы хранилища (legacy-файлы сервер не отдаёт). */
export async function listAllFiles() {
  const files = [];

  async function walk(dir) {
    const query = dir ? `?path=${encodeURIComponent(dir)}` : '';
    const response = await authFetch(`/api/files${query}`);
    if (!response.ok) {
      throw new Error(`Не удалось получить список файлов (${response.status}).`);
    }
    const data = await response.json();
    for (const file of data.files || []) {
      files.push({ path: file.path, name: file.name, size: file.size || 0 });
    }
    for (const folder of data.folders || []) {
      // eslint-disable-next-line no-await-in-loop
      await walk(folder.path);
    }
  }

  await walk('');
  return files;
}

/**
 * План перешифровки: контейнеры, зашифрованные мастер-паролем и помеченные
 * эпохой, отличной от текущей.
 */
export async function planMigration(currentKeyId, onProgress) {
  const files = await listAllFiles();
  const items = [];
  let done = 0;

  for (const file of files) {
    done += 1;
    if (onProgress) {
      onProgress({ phase: 'scan', done, total: files.length, path: file.path });
    }

    let meta = null;
    try {
      const response = await authFetch(`/api/preview/${encodeURIComponent(file.path)}?meta=1`);
      if (!response.ok) continue;
      meta = await response.json();
    } catch (_) {
      // Файл мог исчезнуть или оказаться недоступен — пропускаем его.
      continue;
    }

    if (!meta || !meta.is_container) continue;

    const container = meta.container || {};
    // Контейнеры, созданные до появления метки scope, шифровались мастер-паролем.
    const scope = container.scope || 'master';
    const epoch = container.epoch || null;
    if (scope !== 'master') continue;
    if (epoch && epoch === currentKeyId) continue;

    const slash = file.path.lastIndexOf('/');
    items.push({
      path: file.path,
      name: file.name,
      folder: slash >= 0 ? file.path.slice(0, slash) : '',
      size: file.size,
      epoch
    });
  }

  return items;
}

/**
 * Перешифровка по плану. Каждый файл скачивается, перешифровывается и
 * заливается обратно по тому же пути (загрузка перезаписывает файл целиком).
 */
export async function runMigration({ plan, oldPassword, newPassword, keyId, onProgress, abortRef }) {
  if (!oldPassword || !newPassword) {
    throw new Error('Для перешифровки нужны старый и новый мастер-пароли.');
  }

  const failed = [];
  let done = 0;

  for (const item of plan) {
    done += 1;
    if (abortRef && abortRef.current && abortRef.current.aborted) {
      const err = new Error('Перешифровка остановлена.');
      err.name = 'AbortError';
      throw err;
    }
    if (onProgress) {
      onProgress({ phase: 'migrate', done, total: plan.length, path: item.path, percent: 0 });
    }

    try {
      // eslint-disable-next-line no-await-in-loop
      const response = await authFetch(`/api/download/${encodeURIComponent(item.path)}`);
      if (!response.ok) {
        throw new Error(`Скачивание контейнера не удалось (${response.status}).`);
      }
      // eslint-disable-next-line no-await-in-loop
      const blob = await response.blob();
      const containerFile = new File([blob], item.name, { type: 'application/json' });

      // eslint-disable-next-line no-await-in-loop
      const encrypted = await reencryptContainer(containerFile, oldPassword, newPassword, {
        scope: 'master',
        epoch: keyId
      });

      // eslint-disable-next-line no-await-in-loop
      await uploadToModalApi({
        blob: encrypted.blob,
        filename: item.name,
        folder: item.folder,
        onProgress: (progress) => {
          if (!onProgress) return;
          const ratio = plan.length ? (done - 1) / plan.length : 0;
          const inside = progress.percent ? progress.percent / 100 : 0;
          onProgress({
            phase: 'migrate',
            done,
            total: plan.length,
            path: item.path,
            percent: Math.round((ratio + inside / plan.length) * 100)
          });
        },
        abortRef
      });
    } catch (err) {
      if (err && err.name === 'AbortError') throw err;
      failed.push({ path: item.path, error: err instanceof Error ? err.message : String(err) });
    }
  }

  return { migrated: plan.length - failed.length, failed };
}

/**
 * Полная смена мастер-пароля: новый ключ на сервере + перешифровка файлов.
 */
export async function performMasterPasswordChange({ newPassword, onProgress, abortRef }) {
  if (!newPassword) {
    throw new Error('Введите новый мастер-пароль.');
  }

  const changed = await changeMasterPassword(newPassword);
  const keyId = changed.keyId;
  const plan = await planMigration(keyId, onProgress);

  if (!plan.length) {
    clearMigration();
    return { ok: true, migrated: 0, failed: [], keyId, plan: [] };
  }

  const result = await runMigration({
    plan,
    oldPassword: changed.oldPassword,
    newPassword: changed.newPassword,
    keyId,
    onProgress,
    abortRef
  });

  if (!result.failed.length) {
    clearMigration();
  }

  return { ok: true, ...result, keyId, plan };
}

/**
 * Продолжение прерванной миграции.
 *
 * Старый пароль нужен для расшифровки контейнеров, оставшихся в старой эпохе.
 * Если он сохранён в этой вкладке — берём оттуда, иначе просим у пользователя.
 */
export async function resumeMasterPasswordMigration({ oldPassword, onProgress, abortRef }) {
  const stored = readMigration();
  const effectiveOldPassword = oldPassword || (stored && stored.oldPassword);
  const newPassword = getMasterPassword();

  if (!effectiveOldPassword) {
    throw new Error('Укажите прежний мастер-пароль, чтобы продолжить перешифровку.');
  }
  if (!newPassword) {
    throw new Error('Хранилище не разблокировано.');
  }

  const state = await fetchAuthState();
  const keyId = state.key_id;
  if (!keyId) {
    throw new Error('Сервер не вернул идентификатор текущего ключа.');
  }

  const plan = await planMigration(keyId, onProgress);
  if (!plan.length) {
    clearMigration();
    return { ok: true, migrated: 0, failed: [], keyId, plan: [] };
  }

  const result = await runMigration({
    plan,
    oldPassword: effectiveOldPassword,
    newPassword,
    keyId,
    onProgress,
    abortRef
  });

  if (!result.failed.length) {
    clearMigration();
  }

  return { ok: true, ...result, keyId, plan };
}
