/**
 * Исполнитель односторонней синхронизации (вариант A).
 *
 * Последовательность:
 *   1. сканирование локальной папки → список файлов с отпечатками;
 *   2. сравнение с манифестом → план дельт;
 *   3. отправка новых и изменённых файлов (шифрование в браузере);
 *   4. удаление из облака файлов, которых больше нет локально.
 *
 * Файлы уходят в облако уже зашифрованными мастер-паролем (scope=master),
 * поэтому сервер не видит открытых данных, а контейнеры можно перешифровать
 * после смены мастер-пароля.
 */

import { authFetch } from '../auth.js';
import { encryptFile } from '../crypto.js';
import { uploadToModalApi } from '../upload.js';
import { loadManifest, saveManifest } from './manifest.js';
import {
  HASH_LIMIT_BYTES,
  computeSyncPlan,
  containerNameFor,
  fingerprintOf,
  joinCloudPath,
  normalizeRelPath,
  relPathInsideRoot,
  rootNameOf,
  syncScope
} from './plan.js';

/** SHA-256 файла в hex. */
export async function hashFile(file) {
  const buffer = await file.arrayBuffer();
  const digest = await crypto.subtle.digest('SHA-256', buffer);
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, '0')).join('');
}

/**
 * Собирает список локальных файлов зеркала.
 *
 * Пропускаются файлы и папки, чей путь начинается с точки: сервер не принимает
 * такие сегменты (служебные каталоги тома), и они не должны попадать в манифест.
 */
export async function scanLocalFiles(files = [], { withHash = false, onProgress = null } = {}) {
  const list = [];
  const skipped = [];

  for (const file of files) {
    const webkitPath = file.webkitRelativePath || file.name || '';
    const normalized = normalizeRelPath(webkitPath);
    const segments = normalized.split('/').filter(Boolean);

    if (!segments.length) {
      skipped.push({ path: webkitPath, reason: 'пустой путь' });
      continue;
    }
    if (segments.some((segment) => segment.startsWith('.'))) {
      skipped.push({ path: normalized, reason: 'служебный путь' });
      continue;
    }

    const relPath = relPathInsideRoot(normalized);
    if (!relPath) {
      skipped.push({ path: normalized, reason: 'корень зеркала' });
      continue;
    }

    const item = {
      relPath,
      name: segments[segments.length - 1],
      ...fingerprintOf({ size: file.size, mtimeMs: file.lastModified }),
      file
    };

    if (withHash && file.size <= HASH_LIMIT_BYTES) {
      item.hash = await hashFile(file);
    }

    list.push(item);
    if (onProgress) onProgress(list.length, files.length);
  }

  return { files: list, skipped };
}

/** Имя корневой папки выбранного набора файлов. */
export function detectRootName(files = []) {
  for (const file of files) {
    const root = rootNameOf(file.webkitRelativePath || file.name || '');
    if (root) return root;
  }
  return '';
}

/**
 * Готовит план синхронизации: сканирует папку, читает манифест и считает дельты.
 */
export async function buildPlan({ files = [], cloudBase = '', withHash = false, onProgress = null } = {}) {
  const rootName = detectRootName(files);
  const scope = syncScope(rootName, cloudBase);
  const scan = await scanLocalFiles(files, { withHash, onProgress });
  const manifest = await loadManifest(scope);
  const plan = computeSyncPlan({
    localFiles: scan.files,
    manifest,
    cloudBase,
    rootName
  });

  return { plan, manifest, rootName, scope, cloudBase, localFiles: scan.files, skipped: scan.skipped };
}

/**
 * Выполняет план: параллельно догружает новые/изменённые файлы (в несколько потоков)
 * и удаляет лишние.
 *
 * onProgress получает {
 *   phase: 'upload'|'delete'|'done',
 *   index, completed, total, activeCount, activeNames,
 *   name, percent, waitingForNetwork, customLabel, error
 * }.
 */
export async function executePlan({
  plan,
  manifest,
  scope,
  rootName,
  cloudBase = '',
  localFiles = [],
  masterPassword,
  keyId = null,
  deleteRemoved = true,
  concurrency = 4,
  abortRef = null,
  onProgress = null
} = {}) {
  if (!masterPassword) throw new Error('Хранилище не разблокировано: нет мастер-пароля.');

  const filesByPath = new Map(localFiles.map((item) => [item.relPath, item.file]));
  const folder = joinCloudPath(cloudBase, rootName);

  const state = {
    scope,
    version: manifest && manifest.version ? manifest.version : 1,
    rootName,
    cloudBase,
    files: { ...((manifest && manifest.files) || {}) }
  };

  const report = {
    uploaded: 0,
    updated: 0,
    skipped: plan.unchanged.length,
    deleted: 0,
    failed: [],
    cancelled: false,
    total: plan.upload.length + (deleteRemoved ? plan.remove.length : 0)
  };

  let isAborted = false;
  const activeAborts = new Set();

  if (abortRef) {
    abortRef.current = () => {
      isAborted = true;
      for (const fn of activeAborts) {
        try { fn(); } catch (_) {}
      }
    };
  }

  // Сериализуем запись манифеста, чтобы параллельные потоки не перетирали друг друга.
  let manifestQueue = Promise.resolve();
  const persistManifest = () => {
    const snapshot = { ...state, files: { ...state.files } };
    manifestQueue = manifestQueue
      .then(() => saveManifest(scope, snapshot))
      .catch(() => {});
    return manifestQueue;
  };

  const uploadList = plan.upload;
  const totalUploads = uploadList.length;
  const workerCount = Math.max(1, Math.min(Number(concurrency) || 4, totalUploads || 1));

  // Состояние очереди загрузки для плавного счётчика и прогресс-бара.
  let completedUploads = 0;
  let nextCursor = 0;
  const activeMap = new Map(); // relPath -> { percent, waitingForNetwork, customLabel }

  const emitUploadProgress = (lastError = null, lastName = '') => {
    if (!onProgress) return;
    let partial = 0;
    let waitingForNetwork = false;
    let waitingLabel = '';
    const activeNames = [];
    for (const [rel, info] of activeMap.entries()) {
      activeNames.push(rel);
      partial += Math.min(100, Math.max(0, info.percent || 0)) / 100;
      if (info.waitingForNetwork) {
        waitingForNetwork = true;
        if (!waitingLabel && info.customLabel) waitingLabel = info.customLabel;
      }
    }
    const overallPercent = totalUploads > 0
      ? Math.min(100, Math.round(((completedUploads + partial) / totalUploads) * 100))
      : 100;
    onProgress({
      phase: 'upload',
      index: Math.min(completedUploads, Math.max(0, totalUploads - 1)),
      completed: completedUploads,
      total: totalUploads,
      activeCount: activeMap.size,
      activeNames,
      name: activeNames[0] || lastName || '',
      percent: overallPercent,
      waitingForNetwork,
      customLabel: waitingLabel || '',
      ...(lastError ? { error: lastError } : {})
    });
  };

  if (totalUploads > 0) {
    emitUploadProgress();
  }

  const runUploadWorker = async () => {
    while (true) {
      if (isAborted) return;
      const idx = nextCursor;
      if (idx >= totalUploads) return;
      nextCursor += 1;

      const item = uploadList[idx];
      const source = filesByPath.get(item.relPath);
      if (!source) {
        report.failed.push({ path: item.relPath, error: 'файл не найден на диске' });
        completedUploads += 1;
        emitUploadProgress('файл не найден на диске', item.relPath);
        continue;
      }

      activeMap.set(item.relPath, { percent: 0, waitingForNetwork: false, customLabel: '' });
      emitUploadProgress(null, item.relPath);

      const itemAbortRef = { current: null };
      const cancelItem = () => {
        if (typeof itemAbortRef.current === 'function') {
          try { itemAbortRef.current(); } catch (_) {}
        }
      };
      activeAborts.add(cancelItem);

      try {
        const container = containerNameFor(item.name);
        const payload = await encryptFile(source, masterPassword, {
          originalName: item.name,
          scope: 'master',
          epoch: keyId,
          isFolder: false
        });

        if (isAborted) {
          const err = new Error('Синхронизация отменена пользователем.');
          err.name = 'AbortError';
          throw err;
        }

        const directory = item.relPath.includes('/')
          ? item.relPath.slice(0, item.relPath.lastIndexOf('/'))
          : '';

        const result = await uploadToModalApi({
          blob: payload,
          filename: container,
          folder,
          relPath: directory,
          abortRef: itemAbortRef,
          onProgress: (progress) => {
            activeMap.set(item.relPath, {
              percent: Math.min(100, Math.round(progress.percent || 0)),
              waitingForNetwork: Boolean(progress.waitingForNetwork),
              customLabel: progress.customLabel || ''
            });
            emitUploadProgress(null, item.relPath);
          }
        });

        state.files[item.relPath] = {
          ...fingerprintOf(item),
          name: item.name,
          containerName: container,
          cloudPath: (result && result.path) || item.cloudPath,
          syncedAt: Date.now()
        };

        if (item.reason === 'new') report.uploaded += 1;
        else report.updated += 1;

        await persistManifest();
      } catch (err) {
        if (isAborted || (err && err.name === 'AbortError')) {
          report.cancelled = true;
          return;
        }
        const errMsg = err && err.message ? err.message : String(err);
        report.failed.push({ path: item.relPath, error: errMsg });
        emitUploadProgress(errMsg, item.relPath);
      } finally {
        activeAborts.delete(cancelItem);
        activeMap.delete(item.relPath);
        if (!isAborted) {
          completedUploads += 1;
          emitUploadProgress(null, item.relPath);
        }
      }
    }
  };

  if (totalUploads > 0) {
    await Promise.all(Array.from({ length: workerCount }, () => runUploadWorker()));
  }

  await manifestQueue;

  if (isAborted) {
    report.cancelled = true;
    await saveManifest(scope, state);
    if (onProgress) {
      onProgress({
        phase: 'done',
        index: completedUploads,
        completed: completedUploads,
        total: report.total,
        activeCount: 0,
        activeNames: [],
        name: '',
        percent: totalUploads > 0 ? Math.round((completedUploads / totalUploads) * 100) : 100
      });
    }
    return report;
  }

  if (deleteRemoved) {
    const removeList = plan.remove.filter((item) => item.cloudPath);
    for (let index = 0; index < removeList.length; index += 1) {
      if (isAborted) {
        report.cancelled = true;
        break;
      }
      const item = removeList[index];
      if (onProgress) {
        onProgress({
          phase: 'delete',
          index,
          completed: index,
          total: removeList.length,
          activeCount: 1,
          activeNames: [item.relPath],
          name: item.relPath,
          percent: Math.round((index / Math.max(1, removeList.length)) * 100)
        });
      }
      try {
        const response = await authFetch(`/api/files/${encodeURIComponent(item.cloudPath)}`, { method: 'DELETE' });
        if (!response.ok && response.status !== 404) {
          let detail = `Ошибка сервера (${response.status})`;
          try {
            const data = await response.json();
            if (data && data.detail) detail = String(data.detail);
          } catch (_) {
            /* тело не JSON */
          }
          throw new Error(detail);
        }
        delete state.files[item.relPath];
        report.deleted += 1;
        await saveManifest(scope, state);
      } catch (err) {
        report.failed.push({ path: item.relPath, error: err && err.message ? err.message : String(err) });
      }
    }
  }

  await saveManifest(scope, state);

  if (onProgress) {
    onProgress({
      phase: 'done',
      index: report.total,
      completed: report.total,
      total: report.total,
      activeCount: 0,
      activeNames: [],
      name: '',
      percent: 100
    });
  }

  return report;
}
