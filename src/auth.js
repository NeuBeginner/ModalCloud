/**
 * Авторизация ModalCloud.
 *
 * Мастер-пароль в браузере выводится в ключ PBKDF2-SHA-256, а каждый запрос
 * к API подписывается HMAC-SHA-256 от этого ключа. Ни пароль, ни ключи
 * шифрования файлов на сервер не попадают — сервер видит только подпись.
 *
 * Протокол подписи v2 (label "modalcloud-auth-v2"):
 *   подпись = HMAC-SHA-256(ключ, "метка:время:nonce:МЕТОД:путь")
 *   заголовок = "ModalCloud v2:<время>:<nonce>:<подпись>"
 *
 * - nonce одноразовый: сервер помнит использованные значения и отклоняет
 *   повтор перехваченной подписи (защита от replay);
 * - подпись привязана к HTTP-методу и пути, поэтому её нельзя применить
 *   к другому запросу;
 * - окно расхождения часов клиента и сервера — 60 секунд.
 *
 * Сессия бессессионная: токенов нет, состояние держится в памяти вкладки
 * (sessionStorage), поэтому перезапуск контейнера не рвёт авторизацию.
 */

import { bytesToBase64, base64ToBytes } from './crypto.js';

const encoder = new TextEncoder();

export const AUTH_ITERATIONS = 600000;
export const AUTH_LABEL = 'modalcloud-auth-v2';
export const AUTH_SCHEME = 'ModalCloud';
export const AUTH_VERSION = 'v2';
export const AUTH_NONCE_BYTES = 16;

const STORAGE_PASSWORD = 'modalcloud.masterPassword';
const STORAGE_MIGRATION = 'modalcloud.migration';

const session = {
  keyBits: null,     // Uint8Array — производный от мастер-пароля ключ
  password: null,    // мастер-пароль (нужен для шифрования файлов)
  serverOffset: 0,   // расхождение часов клиента и сервера, мс
  label: AUTH_LABEL,
  iterations: AUTH_ITERATIONS,
  keyId: null,       // текущая эпоха ключа (совпадает с epoch в контейнерах)
};

let unauthorizedHandler = null;

/** Вызывается, когда сервер отклонил подпись (401). */
export function setUnauthorizedHandler(handler) {
  unauthorizedHandler = handler;
}

export function isUnlocked() {
  return Boolean(session.keyBits);
}

export function getMasterPassword() {
  return session.password;
}

/** Идентификатор текущей эпохи ключа (нужен для поля epoch в контейнерах). */
export function getKeyId() {
  return session.keyId;
}

function storePassword(password) {
  try {
    window.sessionStorage.setItem(STORAGE_PASSWORD, password);
  } catch (_) {
    /* приватный режим браузера — работаем без сохранения */
  }
}

function readStoredPassword() {
  try {
    return window.sessionStorage.getItem(STORAGE_PASSWORD) || null;
  } catch (_) {
    return null;
  }
}

function clearStoredPassword() {
  try {
    window.sessionStorage.removeItem(STORAGE_PASSWORD);
  } catch (_) {
    /* игнорируем */
  }
}

/* ---------- Состояние незавершённой миграции при смене пароля ---------- */

/** Сохраняет параметры незавершённой миграции (переживает перезагрузку вкладки). */
export function saveMigration(oldPassword, newPassword) {
  try {
    window.sessionStorage.setItem(STORAGE_MIGRATION, JSON.stringify({
      oldPassword,
      newPassword,
      startedAt: Date.now()
    }));
  } catch (_) {
    /* без сохранения миграцию придётся повторить вручную */
  }
}

/** Читает параметры незавершённой миграции. */
export function readMigration() {
  try {
    const raw = window.sessionStorage.getItem(STORAGE_MIGRATION);
    if (!raw) return null;
    const data = JSON.parse(raw);
    return data && data.oldPassword ? data : null;
  } catch (_) {
    return null;
  }
}

/** Сбрасывает состояние миграции. */
export function clearMigration() {
  try {
    window.sessionStorage.removeItem(STORAGE_MIGRATION);
  } catch (_) {
    /* игнорируем */
  }
}

/** Есть ли незавершённая миграция в этой вкладке. */
export function hasPendingMigration() {
  return Boolean(readMigration());
}

/* ---------- Протокол подписи ---------- */

/** Базовый адрес для разбора путей (в тестах окно может отсутствовать). */
function baseOrigin() {
  try {
    if (typeof window !== 'undefined' && window.location && window.location.origin) {
      return window.location.origin;
    }
  } catch (_) {
    /* доступа к location нет */
  }
  return 'http://localhost';
}

/** Путь запроса без query-строки — именно он входит в подпись. */
export function requestPath(url) {
  const raw = String(url || '/');
  const withoutQuery = raw.split('?')[0].split('#')[0];
  try {
    return new URL(withoutQuery, baseOrigin()).pathname || '/';
  } catch (_) {
    return withoutQuery || '/';
  }
}

/** Одноразовый nonce: 16 случайных байт в hex. */
function randomNonce() {
  const bytes = crypto.getRandomValues(new Uint8Array(AUTH_NONCE_BYTES));
  return [...bytes].map((byte) => byte.toString(16).padStart(2, '0')).join('');
}

function toHex(bytes) {
  return [...new Uint8Array(bytes)].map((byte) => byte.toString(16).padStart(2, '0')).join('');
}

/** PBKDF2-SHA-256 → 32 байта сырого ключа. */
export async function deriveAuthBits(password, saltBytes) {
  const material = await crypto.subtle.importKey(
    'raw', encoder.encode(password), 'PBKDF2', false, ['deriveBits']
  );
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: saltBytes, iterations: session.iterations, hash: 'SHA-256' },
    material,
    256
  );
  return new Uint8Array(bits);
}

/** HMAC-SHA-256 от метки, времени, nonce, метода и пути запроса. */
export async function computeSignature(keyBits, timestamp, nonce, method, path) {
  const key = await crypto.subtle.importKey(
    'raw', keyBits, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']
  );
  const message = `${session.label}:${timestamp}:${nonce}:${String(method).toUpperCase()}:${path}`;
  const signature = await crypto.subtle.sign('HMAC', key, encoder.encode(message));
  return toHex(signature);
}

/** Текущая серверная метка времени с поправкой на расхождение часов. */
function serverTimestamp() {
  return Math.floor((Date.now() + session.serverOffset) / 1000);
}

/** Значение заголовка Authorization для конкретного запроса. */
export async function authHeaderValue(method = 'GET', path = '/') {
  if (!session.keyBits) {
    throw new Error('Хранилище не разблокировано.');
  }
  const timestamp = serverTimestamp();
  const nonce = randomNonce();
  const signature = await computeSignature(session.keyBits, timestamp, nonce, method, requestPath(path));
  return `${AUTH_SCHEME} ${AUTH_VERSION}:${timestamp}:${nonce}:${signature}`;
}

/** Заголовки для обычных запросов (fetch). */
export async function authHeaders(method = 'GET', path = '/') {
  return { Authorization: await authHeaderValue(method, path) };
}

/** fetch с подписью запроса. */
export async function authFetch(path, options = {}) {
  const method = (options.method || 'GET').toUpperCase();
  const headers = new Headers(options.headers || {});
  headers.set('Authorization', await authHeaderValue(method, path));
  const response = await fetch(path, { ...options, headers });
  if (response.status === 401) {
    let detail = 'Требуется вход в хранилище.';
    try {
      const data = await response.json();
      detail = data.detail || detail;
    } catch (_) {
      /* тело ответа может быть не JSON */
    }
    if (unauthorizedHandler) unauthorizedHandler(detail);
    const error = new Error(detail);
    error.status = 401;
    throw error;
  }
  return response;
}

async function parseJsonResponse(response, fallbackMessage) {
  const contentType = response.headers?.get?.('content-type') || '';
  const text = await response.text();
  try {
    return JSON.parse(text);
  } catch (_) {
    const looksLikeHtml = contentType.includes('text/html') || /^\s*</.test(text);
    if (looksLikeHtml) {
      throw new Error('Сервер API недоступен (получен HTML вместо JSON). Проверьте, что бэкенд запущен и прокси /api настроен.');
    }
    throw new Error(fallbackMessage);
  }
}

/** Состояние хранилища: настроено ли оно, какая соль и метка используются. */
export async function fetchVaultStatus() {
  const response = await fetch('/api/auth/status');
  if (!response.ok) {
    throw new Error('Не удалось получить состояние хранилища.');
  }
  const data = await parseJsonResponse(response, 'Некорректный ответ сервера хранилища.');
  if (typeof data.server_time === 'number') {
    session.serverOffset = data.server_time * 1000 - Date.now();
  }
  if (data.label) session.label = data.label;
  if (data.iterations) session.iterations = data.iterations;
  if (data.key_id) session.keyId = data.key_id;
  return data;
}

/** Состояние ключа (только для подписанных запросов): текущая эпоха и признак миграции. */
export async function fetchAuthState() {
  const response = await authFetch('/api/auth/state');
  if (!response.ok) {
    throw new Error('Не удалось получить состояние ключа хранилища.');
  }
  const data = await parseJsonResponse(response, 'Некорректный ответ сервера о состоянии ключа.');
  if (data.key_id) session.keyId = data.key_id;
  return data;
}

/** Первичная настройка: создаёт соль и ключ, отправляет их серверу. */
export async function initVault(password, setupCode) {
  if (!password) throw new Error('Введите мастер-пароль.');
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const keyBits = await deriveAuthBits(password, salt);

  const response = await fetch('/api/auth/init', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      salt: bytesToBase64(salt),
      key: bytesToBase64(keyBits),
      setup_code: setupCode || ''
    })
  });

  let data = null;
  try {
    data = await response.json();
  } catch (_) {
    /* не JSON */
  }
  if (!response.ok) {
    throw new Error((data && data.detail) || 'Не удалось настроить хранилище.');
  }

  session.keyBits = keyBits;
  session.password = password;
  if (data && data.key_id) session.keyId = data.key_id;
  storePassword(password);
  return data;
}

/** Вход по мастер-паролю: выводит ключ и проверяет подпись запросом. */
export async function unlockVault(password) {
  if (!password) throw new Error('Введите мастер-пароль.');

  const status = await fetchVaultStatus();
  if (!status.initialized) {
    throw new Error('Хранилище ещё не настроено.');
  }
  if (!status.salt) {
    throw new Error('В хранилище отсутствует соль ключа.');
  }

  const keyBits = await deriveAuthBits(password, base64ToBytes(status.salt));
  session.keyBits = keyBits;
  session.password = password;

  // Проверяем подпись: неверный пароль даст 401.
  const response = await authFetch('/api/files?path=');
  if (!response.ok) {
    session.keyBits = null;
    session.password = null;
    throw new Error('Неверный мастер-пароль.');
  }

  storePassword(password);
  return true;
}

/**
 * Смена мастер-пароля: сервер принимает новый ключ, файлы перешифровывает клиент.
 *
 * Возвращает старый пароль — он нужен, чтобы расшифровать уже лежащие
 * в хранилище контейнеры. Сама перешифровка выполняется отдельно
 * (см. src/rekey.js), чтобы её можно было прервать и продолжить.
 */
export async function changeMasterPassword(newPassword) {
  if (!newPassword) throw new Error('Введите новый мастер-пароль.');
  if (!session.keyBits) throw new Error('Хранилище не разблокировано.');
  if (newPassword === session.password) throw new Error('Новый пароль совпадает с текущим.');

  const oldPassword = session.password;
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const keyBits = await deriveAuthBits(newPassword, salt);

  const headers = new Headers({ 'Content-Type': 'application/json' });
  headers.set('Authorization', await authHeaderValue('POST', '/api/auth/rekey'));
  const response = await fetch('/api/auth/rekey', {
    method: 'POST',
    headers,
    body: JSON.stringify({
      salt: bytesToBase64(salt),
      key: bytesToBase64(keyBits)
    })
  });

  let data = null;
  try {
    data = await response.json();
  } catch (_) {
    /* не JSON */
  }
  if (!response.ok) {
    throw new Error((data && data.detail) || 'Не удалось сменить мастер-пароль.');
  }

  session.keyBits = keyBits;
  session.password = newPassword;
  if (data && data.key_id) session.keyId = data.key_id;
  saveMigration(oldPassword, newPassword);
  storePassword(newPassword);

  return {
    ok: true,
    keyId: session.keyId,
    oldPassword,
    newPassword,
    graceSeconds: (data && data.grace_seconds) || 0
  };
}

/** Восстанавливает сессию вкладки: мастер-пароль хранится в sessionStorage. */
export async function restoreSession() {
  const password = readStoredPassword();
  if (!password) return false;
  try {
    await unlockVault(password);
    return true;
  } catch (_) {
    session.keyBits = null;
    session.password = null;
    clearStoredPassword();
    return false;
  }
}

/** Выход: забывает ключ и мастер-пароль в этой вкладке. */
export function lockVault() {
  session.keyBits = null;
  session.password = null;
  clearStoredPassword();
}

/** Проверяет, сохранён ли мастер-пароль в этой вкладке. */
export function hasStoredPassword() {
  return Boolean(readStoredPassword());
}
