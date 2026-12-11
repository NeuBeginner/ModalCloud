/**
 * Клиентская работа с Google Identity Services и метаданными Google Drive API v3.
 *
 * Браузер получает только OAuth-токен и список имён файлов (JSON-метаданные).
 * Сами файлы через компьютер пользователя не проходят — они передаются
 * напрямую между серверами Google Drive и Modal.
 */

const GIS_SCRIPT_URL = 'https://accounts.google.com/gsi/client';
const DRIVE_FILES_URL = 'https://www.googleapis.com/drive/v3/files';
const DRIVE_SCOPE = 'https://www.googleapis.com/auth/drive';
const CLIENT_ID_STORAGE_KEY = 'modalcloud.gdrive.clientId';

let gisLoadPromise = null;

export function loadSavedClientId() {
  try {
    return window.localStorage.getItem(CLIENT_ID_STORAGE_KEY) || '';
  } catch {
    return '';
  }
}

export function saveClientId(clientId) {
  try {
    const trimmed = (clientId || '').trim();
    if (trimmed) {
      window.localStorage.setItem(CLIENT_ID_STORAGE_KEY, trimmed);
    } else {
      window.localStorage.removeItem(CLIENT_ID_STORAGE_KEY);
    }
  } catch {
    /* приватный режим */
  }
}

export function loadGoogleIdentityScript() {
  if (typeof window === 'undefined') {
    return Promise.reject(new Error('Google Identity недоступен вне браузера.'));
  }
  if (window.google?.accounts?.oauth2) {
    return Promise.resolve();
  }
  if (gisLoadPromise) return gisLoadPromise;

  gisLoadPromise = new Promise((resolve, reject) => {
    const existing = document.querySelector(`script[src="${GIS_SCRIPT_URL}"]`);
    if (existing) {
      existing.addEventListener('load', () => resolve(), { once: true });
      existing.addEventListener('error', () => {
        gisLoadPromise = null;
        reject(new Error('Не удалось загрузить скрипт Google Identity Services.'));
      }, { once: true });
      return;
    }

    const script = document.createElement('script');
    script.src = GIS_SCRIPT_URL;
    script.async = true;
    script.defer = true;
    script.onload = () => resolve();
    script.onerror = () => {
      gisLoadPromise = null;
      reject(new Error('Не удалось загрузить скрипт Google Identity Services. Проверьте сеть или блокировщик рекламы.'));
    };
    document.head.appendChild(script);
  });

  return gisLoadPromise;
}

export async function requestGDriveToken(clientId) {
  const cleanId = (clientId || '').trim();
  if (!cleanId) {
    throw new Error('Укажите Google OAuth Client ID.');
  }

  await loadGoogleIdentityScript();
  const oauth2 = window.google?.accounts?.oauth2;
  if (!oauth2?.initTokenClient) {
    throw new Error('Библиотека Google Identity Services не инициализировалась.');
  }

  return new Promise((resolve, reject) => {
    const tokenClient = oauth2.initTokenClient({
      client_id: cleanId,
      scope: DRIVE_SCOPE,
      callback: (response) => {
        if (!response) {
          reject(new Error('Пустой ответ от Google OAuth.'));
          return;
        }
        if (response.error) {
          reject(new Error(response.error_description || response.error || 'Отказ в доступе Google OAuth.'));
          return;
        }
        if (!response.access_token) {
          reject(new Error('Google не вернул access_token.'));
          return;
        }
        resolve({
          accessToken: response.access_token,
          expiresIn: Number(response.expires_in) || 3600,
        });
      },
      error_callback: (err) => {
        reject(new Error(err?.message || 'Окно авторизации Google было закрыто или заблокировано.'));
      },
    });

    tokenClient.requestAccessToken({ prompt: 'select_account' });
  });
}

export async function fetchDriveAccountInfo(accessToken) {
  if (!accessToken) {
    return { email: '', displayName: '' };
  }
  const response = await fetch('https://www.googleapis.com/drive/v3/about?fields=user(emailAddress,displayName)', {
    headers: { Authorization: `Bearer ${accessToken}` },
  });
  if (!response.ok) {
    return { email: '', displayName: '' };
  }
  const data = await response.json().catch(() => null);
  return {
    email: data?.user?.emailAddress || '',
    displayName: data?.user?.displayName || '',
  };
}

function escapeDriveQuery(value) {
  return String(value || '').replace(/\\/g, '\\\\').replace(/'/g, "\\'");
}

export async function listDriveFiles(accessToken, { folderId = 'root', query = '', pageToken = '' } = {}) {
  if (!accessToken) {
    throw new Error('Сначала войдите в Google Drive.');
  }

  const trimmedQuery = (query || '').trim();
  const qParts = ['trashed = false'];
  if (trimmedQuery) {
    qParts.push(`name contains '${escapeDriveQuery(trimmedQuery)}'`);
  } else {
    qParts.push(`'${escapeDriveQuery(folderId || 'root')}' in parents`);
  }

  const params = new URLSearchParams({
    q: qParts.join(' and '),
    fields: 'nextPageToken,files(id,name,mimeType,size,modifiedTime,shortcutDetails)',
    orderBy: 'folder,name',
    pageSize: '100',
    includeItemsFromAllDrives: 'true',
    supportsAllDrives: 'true',
  });
  if (pageToken) {
    params.set('pageToken', pageToken);
  }

  const response = await fetch(`${DRIVE_FILES_URL}?${params.toString()}`, {
    headers: { Authorization: `Bearer ${accessToken}` },
  });

  if (response.status === 401) {
    const err = new Error('Сессия Google Drive истекла. Войдите заново.');
    err.status = 401;
    throw err;
  }

  const data = await response.json().catch(() => null);
  if (!response.ok) {
    const msg = data?.error?.message || `Ошибка Google Drive API (${response.status})`;
    const err = new Error(msg);
    err.status = response.status;
    throw err;
  }

  return {
    files: Array.isArray(data?.files) ? data.files : [],
    nextPageToken: data?.nextPageToken || null,
  };
}
