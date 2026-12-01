/**
 * Загрузка зашифрованных контейнеров в Modal Volume с поддержкой
 * автоматической докачки после кратковременных и длительных разрывов связи.
 *
 * Каждый запрос подписывается по протоколу v2: в подпись входят HTTP-метод
 * и путь, поэтому один перехваченный заголовок нельзя применить к другому
 * маршруту. Файл уходит на сервер уже зашифрованным — открытых данных
 * в канале нет.
 */

import { authHeaderValue } from './auth.js';

export const CHUNK_SIZE = 8 * 1024 * 1024; // 8 МБ на чанк
const DEFAULT_RETRY_BASE_MS = 1500;
const DEFAULT_RETRY_MAX_MS = 15000;
const DEFAULT_STALL_TIMEOUT_MS = 45000;
const RETRYABLE_STATUSES = new Set([0, 408, 429, 500, 502, 503, 504]);

function makeAbortError() {
  const err = new Error('Загрузка отменена пользователем.');
  err.name = 'AbortError';
  return err;
}

function makeRetryableError(message, status = 0) {
  const err = new Error(message);
  err.retryable = true;
  err.status = status;
  return err;
}

function isRetryableError(err) {
  if (!err || err.name === 'AbortError') return false;
  if (err.retryable) return true;
  if (typeof err.status === 'number' && RETRYABLE_STATUSES.has(err.status)) return true;
  if (err.name === 'TypeError') return true; // fetch network failure
  return false;
}

function buildForm({ blob, filename, folder, relPath }) {
  const form = new FormData();
  if (folder) form.append('folder', folder);
  if (relPath) form.append('rel_path', relPath);
  form.append('file', blob, filename);
  return form;
}

/**
 * Ожидает восстановления сети с экспоненциальной задержкой.
 * Мгновенно пробуждается при событии browser `online` и немедленно прерывается при `signal.abort`.
 */
function waitForNetworkRecovery({
  attempt = 1,
  baseDelayMs = DEFAULT_RETRY_BASE_MS,
  maxDelayMs = DEFAULT_RETRY_MAX_MS,
  signal = null
} = {}) {
  const delay = Math.min(maxDelayMs, baseDelayMs * (2 ** Math.min(Math.max(0, attempt - 1), 4)));
  return new Promise((resolve, reject) => {
    if (signal && signal.aborted) {
      reject(makeAbortError());
      return;
    }

    let timer = null;
    let onlineTimer = null;

    const cleanup = () => {
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
      if (onlineTimer !== null) {
        clearTimeout(onlineTimer);
        onlineTimer = null;
      }
      if (typeof window !== 'undefined' && typeof window.removeEventListener === 'function') {
        window.removeEventListener('online', onOnline);
      }
      if (signal) {
        signal.removeEventListener('abort', onAbort);
      }
    };

    const onAbort = () => {
      cleanup();
      reject(makeAbortError());
    };

    const onOnline = () => {
      if (onlineTimer !== null) return;
      onlineTimer = setTimeout(() => {
        cleanup();
        resolve();
      }, 400);
    };

    if (signal) {
      signal.addEventListener('abort', onAbort, { once: true });
    }
    if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
      window.addEventListener('online', onOnline);
    }

    timer = setTimeout(() => {
      cleanup();
      resolve();
    }, delay);
  });
}

/** Запрашивает подтверждённый прогресс чанковой загрузки с сервера. */
export async function fetchUploadStatus({ fileId, filename, folder = '', relPath = '', signal = null }) {
  const auth = await authHeaderValue('GET', '/api/upload/status');
  const params = new URLSearchParams({
    file_id: fileId,
    filename
  });
  if (folder) params.set('folder', folder);
  if (relPath) params.set('rel_path', relPath);

  const res = await fetch(`/api/upload/status?${params.toString()}`, {
    method: 'GET',
    headers: { Authorization: auth },
    signal: signal || undefined
  });

  if (!res.ok) {
    let detail = `Ошибка проверки статуса (${res.status})`;
    try {
      const data = await res.json();
      if (data && data.detail) detail = String(data.detail);
    } catch (_) {}
    const err = new Error(detail);
    err.status = res.status;
    err.retryable = RETRYABLE_STATUSES.has(res.status);
    throw err;
  }
  return res.json();
}

function sendXhrWithStallGuard({
  method,
  url,
  auth,
  formData,
  onUploadProgress,
  stallTimeoutMs = DEFAULT_STALL_TIMEOUT_MS,
  onRegisterXhr
}) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    let settled = false;
    let stallTimer = null;
    let timedOutByStall = false;

    const clearGuard = () => {
      if (stallTimer !== null) {
        clearTimeout(stallTimer);
        stallTimer = null;
      }
    };

    const resetGuard = () => {
      clearGuard();
      if (stallTimeoutMs > 0) {
        stallTimer = setTimeout(() => {
          timedOutByStall = true;
          try { xhr.abort(); } catch (_) {}
        }, stallTimeoutMs);
      }
    };

    if (onRegisterXhr) onRegisterXhr(xhr);

    xhr.open(method, url);
    xhr.setRequestHeader('Authorization', auth);

    if (xhr.upload) {
      xhr.upload.onprogress = (evt) => {
        resetGuard();
        if (onUploadProgress) onUploadProgress(evt);
      };
    }

    xhr.onload = () => {
      if (settled) return;
      settled = true;
      clearGuard();
      if (onRegisterXhr) onRegisterXhr(null);

      let data = {};
      try {
        data = JSON.parse(xhr.responseText || '{}');
      } catch (_) {}

      if (xhr.status >= 200 && xhr.status < 300) {
        resolve({ status: xhr.status, data });
      } else if (xhr.status === 409) {
        resolve({ status: 409, data });
      } else if (RETRYABLE_STATUSES.has(xhr.status)) {
        reject(makeRetryableError(
          data.detail || `Временная ошибка сервера (${xhr.status})`,
          xhr.status
        ));
      } else {
        const detail = data.detail || (xhr.status === 413
          ? 'Файл превышает максимально допустимый размер (100 ГБ).'
          : `Ошибка сервера (${xhr.status}): ${xhr.statusText || 'Не удалось сохранить файл'}`);
        const err = new Error(detail);
        err.status = xhr.status;
        reject(err);
      }
    };

    xhr.onerror = () => {
      if (settled) return;
      settled = true;
      clearGuard();
      if (onRegisterXhr) onRegisterXhr(null);
      reject(makeRetryableError('Сетевой сбой при отправке файла в Modal. Проверьте интернет-соединение.', 0));
    };

    xhr.ontimeout = () => {
      if (settled) return;
      settled = true;
      clearGuard();
      if (onRegisterXhr) onRegisterXhr(null);
      reject(makeRetryableError('Время ожидания ответа от сервера Modal истекло.', 408));
    };

    xhr.onabort = () => {
      if (settled) return;
      settled = true;
      clearGuard();
      if (onRegisterXhr) onRegisterXhr(null);
      if (timedOutByStall) {
        reject(makeRetryableError('Передача зависла из-за разрыва связи.', 408));
      } else {
        reject(makeAbortError());
      }
    };

    resetGuard();
    xhr.send(formData);
  });
}

/** Прямая загрузка одним запросом (для файлов до CHUNK_SIZE) с автоповтором при обрыве связи. */
export async function uploadSingleDirect({
  blob,
  filename,
  folder = '',
  relPath = '',
  onProgress,
  abortRef,
  maxRetries = Infinity,
  retryBaseDelayMs = DEFAULT_RETRY_BASE_MS,
  retryMaxDelayMs = DEFAULT_RETRY_MAX_MS,
  stallTimeoutMs = DEFAULT_STALL_TIMEOUT_MS
}) {
  const controller = new AbortController();
  let activeXhr = null;
  let lastPercent = 0;
  let lastLoaded = 0;

  if (abortRef) {
    abortRef.current = () => {
      controller.abort();
      if (activeXhr) {
        try { activeXhr.abort(); } catch (_) {}
      }
    };
  }

  let attempt = 0;
  const query = folder ? `?folder=${encodeURIComponent(folder)}` : '';

  while (true) {
    if (controller.signal.aborted) throw makeAbortError();

    try {
      const auth = await authHeaderValue('POST', '/api/upload');
      const formData = buildForm({ blob, filename, folder, relPath });
      const { data } = await sendXhrWithStallGuard({
        method: 'POST',
        url: `/api/upload${query}`,
        auth,
        formData,
        stallTimeoutMs,
        onRegisterXhr: (xhr) => { activeXhr = xhr; },
        onUploadProgress: (evt) => {
          if (evt.lengthComputable && evt.total > 0) {
            lastLoaded = evt.loaded;
            lastPercent = Math.min(100, Math.round((evt.loaded / evt.total) * 100));
            if (onProgress) {
              onProgress({
                percent: lastPercent,
                loaded: evt.loaded,
                total: evt.total,
                waitingForNetwork: false
              });
            }
          }
        }
      });
      return data;
    } catch (err) {
      if (controller.signal.aborted || (err && err.name === 'AbortError')) {
        throw makeAbortError();
      }
      if (!isRetryableError(err)) throw err;

      attempt += 1;
      if (attempt > maxRetries) throw err;

      if (onProgress) {
        onProgress({
          percent: lastPercent,
          loaded: lastLoaded,
          total: blob.size,
          waitingForNetwork: true,
          retryAttempt: attempt,
          customLabel: `Нет связи. Ожидание восстановления сети… (попытка ${attempt})`
        });
      }

      await waitForNetworkRecovery({
        attempt,
        baseDelayMs: retryBaseDelayMs,
        maxDelayMs: retryMaxDelayMs,
        signal: controller.signal
      });
    }
  }
}

/**
 * Загрузка контейнера: одним запросом или последовательными возобновляемыми чанками.
 * При длительном разрыве связи ждёт восстановления сети, сверяет прогресс через
 * `/api/upload/status` и продолжает с последнего подтверждённого чанка.
 */
export async function uploadToModalApi({
  blob,
  filename,
  folder = '',
  relPath = '',
  onProgress,
  abortRef,
  chunkSize = CHUNK_SIZE,
  maxRetries = Infinity,
  retryBaseDelayMs = DEFAULT_RETRY_BASE_MS,
  retryMaxDelayMs = DEFAULT_RETRY_MAX_MS,
  stallTimeoutMs = DEFAULT_STALL_TIMEOUT_MS
}) {
  const totalSize = blob.size;

  if (totalSize <= chunkSize) {
    return uploadSingleDirect({
      blob,
      filename,
      folder,
      relPath,
      onProgress,
      abortRef,
      maxRetries,
      retryBaseDelayMs,
      retryMaxDelayMs,
      stallTimeoutMs
    });
  }

  const totalChunks = Math.ceil(totalSize / chunkSize);
  const fileId = `${Date.now()}_${Math.random().toString(36).substring(2, 10)}`;
  const controller = new AbortController();

  let activeXhr = null;

  if (abortRef) {
    abortRef.current = async () => {
      controller.abort();
      if (activeXhr) {
        try { activeXhr.abort(); } catch (_) {}
      }
      try {
        const auth = await authHeaderValue('DELETE', '/api/upload/abort');
        const params = new URLSearchParams({
          file_id: fileId,
          filename,
          folder
        });
        if (relPath) params.set('rel_path', relPath);
        await fetch(`/api/upload/abort?${params.toString()}`, {
          method: 'DELETE',
          headers: { Authorization: auth }
        });
      } catch (_) {
        /* отмена не критична */
      }
    };
  }

  let finalResult = null;
  let i = 0;
  let attempt = 0;

  while (i < totalChunks) {
    if (controller.signal.aborted) {
      throw makeAbortError();
    }

    const start = i * chunkSize;
    const end = Math.min(start + chunkSize, totalSize);
    const chunkBlob = blob.slice(start, end);

    try {
      const auth = await authHeaderValue('POST', '/api/upload/chunk');
      const formData = new FormData();
      formData.append('file_id', fileId);
      formData.append('chunk_index', i.toString());
      formData.append('total_chunks', totalChunks.toString());
      formData.append('total_size', totalSize.toString());
      formData.append('offset', start.toString());
      formData.append('chunk_size', chunkSize.toString());
      if (folder) formData.append('folder', folder);
      if (relPath) formData.append('rel_path', relPath);
      formData.append('file', chunkBlob, filename);

      const res = await sendXhrWithStallGuard({
        method: 'POST',
        url: '/api/upload/chunk',
        auth,
        formData,
        stallTimeoutMs,
        onRegisterXhr: (xhr) => { activeXhr = xhr; },
        onUploadProgress: (evt) => {
          if (evt.lengthComputable && onProgress) {
            const totalLoaded = Math.min(totalSize, start + evt.loaded);
            const percent = Math.min(99, Math.round((totalLoaded / totalSize) * 100));
            onProgress({
              percent,
              loaded: totalLoaded,
              total: totalSize,
              waitingForNetwork: false,
              customLabel: `Загрузка части ${i + 1} из ${totalChunks} (${percent}%)`
            });
          }
        }
      });

      if (res.status === 409) {
        // Рассинхрон смещения — запрашиваем фактический статус на сервере и продолжаем оттуда.
        const st = await fetchUploadStatus({
          fileId,
          filename,
          folder,
          relPath,
          signal: controller.signal
        });
        i = st && st.exists
          ? Math.max(0, Math.min(totalChunks - 1, Number(st.next_chunk_index) || 0))
          : 0;
        continue;
      }

      attempt = 0;
      if (res.data && res.data.ok) finalResult = res.data;
      i += 1;

      if (onProgress) {
        const loaded = Math.min(totalSize, i * chunkSize);
        const percent = i >= totalChunks ? 100 : Math.min(99, Math.round((loaded / totalSize) * 100));
        onProgress({
          percent,
          loaded,
          total: totalSize,
          waitingForNetwork: false,
          customLabel: i >= totalChunks
            ? 'Завершение загрузки…'
            : `Загрузка части ${i + 1} из ${totalChunks} (${percent}%)`
        });
      }
    } catch (err) {
      if (controller.signal.aborted || (err && err.name === 'AbortError')) {
        throw makeAbortError();
      }
      if (!isRetryableError(err)) throw err;

      attempt += 1;
      if (attempt > maxRetries) throw err;

      const confirmedLoaded = Math.min(totalSize, i * chunkSize);
      const confirmedPercent = Math.min(99, Math.round((confirmedLoaded / totalSize) * 100));
      if (onProgress) {
        onProgress({
          percent: confirmedPercent,
          loaded: confirmedLoaded,
          total: totalSize,
          waitingForNetwork: true,
          retryAttempt: attempt,
          customLabel: `Нет связи. Ожидание сети… (часть ${i + 1} из ${totalChunks}, ${confirmedPercent}%)`
        });
      }

      await waitForNetworkRecovery({
        attempt,
        baseDelayMs: retryBaseDelayMs,
        maxDelayMs: retryMaxDelayMs,
        signal: controller.signal
      });

      // После восстановления сети сверяемся с сервером, с какого чанка продолжать.
      try {
        const st = await fetchUploadStatus({
          fileId,
          filename,
          folder,
          relPath,
          signal: controller.signal
        });
        if (st && st.exists) {
          i = Math.max(0, Math.min(totalChunks - 1, Number(st.next_chunk_index) || 0));
        } else if (i > 0) {
          i = 0;
        }
      } catch (statusErr) {
        if (controller.signal.aborted || (statusErr && statusErr.name === 'AbortError')) {
          throw makeAbortError();
        }
        /* если сервер ещё недоступен — следующая итерация снова пойдёт в ожидание сети */
      }
    }
  }

  return finalResult || { ok: true };
}
