import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  X, Cloud, Link2, Upload, Download, Folder as FolderIcon, File as FileIcon,
  Search, RefreshCw, Check, AlertCircle, LoaderCircle, ExternalLink,
  ChevronRight, KeyRound, HelpCircle, LogOut, Square
} from 'lucide-react';
import { authFetch } from '../auth.js';
import { deriveFileKey } from '../crypto.js';
import {
  fetchDriveAccountInfo,
  listDriveFiles,
  loadSavedClientId,
  requestGDriveToken,
  saveClientId,
} from './gdriveApi.js';
import './gdrive.css';

const FOLDER_MIME = 'application/vnd.google-apps.folder';
const SHORTCUT_MIME = 'application/vnd.google-apps.shortcut';

function isDriveShortcut(item) {
  return item?.mimeType === SHORTCUT_MIME;
}

function isDriveFolder(item) {
  if (!item) return false;
  if (item.mimeType === FOLDER_MIME) return true;
  if (item.mimeType === SHORTCUT_MIME) {
    const details = item.shortcutDetails;
    return Boolean(details?.targetId && details?.targetMimeType === FOLDER_MIME);
  }
  return false;
}

function getEffectiveDriveId(item) {
  if (isDriveShortcut(item) && item?.shortcutDetails?.targetId) {
    return item.shortcutDetails.targetId;
  }
  return item?.id || '';
}

function formatBytes(bytes) {
  if (bytes === undefined || bytes === null || Number.isNaN(Number(bytes))) return '';
  const n = Number(bytes);
  if (n < 1024) return `${n} Б`;
  if (n < 1024 ** 2) return `${(n / 1024).toFixed(1)} КБ`;
  if (n < 1024 ** 3) return `${(n / 1024 ** 2).toFixed(1)} МБ`;
  return `${(n / 1024 ** 3).toFixed(2)} ГБ`;
}

async function apiJson(path, options = {}) {
  const response = await authFetch(path, options);
  const data = await response.json().catch(() => null);
  if (!response.ok) {
    const detail = data && (data.detail || data.message);
    throw new Error(typeof detail === 'string' ? detail : `Ошибка сервера (${response.status})`);
  }
  return data;
}

export default function GDrivePanel({
  cloudPath = '',
  masterPassword = '',
  initialTab = 'drive',
  exportItem = null,
  onClose = null,
  onImported = null,
  pushToast = null,
}) {
  const [tab, setTab] = useState(initialTab);

  // Целевая папка на Modal для импорта
  const [targetFolder, setTargetFolder] = useState(() => (cloudPath || '').replace(/^\/+|\/+$/g, ''));
  const [modalFolders, setModalFolders] = useState([]);
  const [newFolderOpen, setNewFolderOpen] = useState(false);
  const [newFolderName, setNewFolderName] = useState('');
  const [newFolderBusy, setNewFolderBusy] = useState(false);
  const [moveFolderOpen, setMoveFolderOpen] = useState(false);
  const [moveFolderDest, setMoveFolderDest] = useState('');
  const [folderActionBusy, setFolderActionBusy] = useState(false);

  // OAuth Client ID (из /api/gdrive/config или localStorage)
  const [serverClientId, setServerClientId] = useState('');
  const [clientIdInput, setClientIdInput] = useState(() => loadSavedClientId());
  const [showGuide, setShowGuide] = useState(false);

  // OAuth токен и браузер папок Google Drive
  const [accessToken, setAccessToken] = useState('');
  const [accountEmail, setAccountEmail] = useState('');
  const [authBusy, setAuthBusy] = useState(false);
  const [driveCrumbs, setDriveCrumbs] = useState([{ id: 'root', name: 'Мой диск' }]);
  const [driveSearch, setDriveSearch] = useState('');
  const [driveItems, setDriveItems] = useState([]);
  const [driveNextPage, setDriveNextPage] = useState(null);
  const [driveLoading, setDriveLoading] = useState(false);
  const [driveError, setDriveError] = useState('');
  const [selectedIds, setSelectedIds] = useState(() => new Set());

  // Импорт по публичной ссылке
  const [publicUrlsText, setPublicUrlsText] = useState('');
  const [publicCustomName, setPublicCustomName] = useState('');
  const [publicBusy, setPublicBusy] = useState(false);

  // Экспорт из ModalCloud -> Google Drive
  const [exportHeader, setExportHeader] = useState(null);
  const [exportHeaderError, setExportHeaderError] = useState('');
  const [exportFilePassword, setExportFilePassword] = useState('');
  const [exportCustomName, setExportCustomName] = useState('');
  const [exportToCurrentDriveFolder, setExportToCurrentDriveFolder] = useState(true);
  const [exportBusy, setExportBusy] = useState(false);

  // Очередь задач сервер-серверного переноса
  const [jobs, setJobs] = useState([]);
  const completedImportIds = useRef(new Set());

  const effectiveClientId = useMemo(
    () => (clientIdInput || serverClientId || '').trim(),
    [clientIdInput, serverClientId]
  );

  const currentDriveFolder = driveCrumbs[driveCrumbs.length - 1] || { id: 'root', name: 'Мой диск' };

  useEffect(() => {
    setTab(initialTab);
  }, [initialTab]);

  useEffect(() => {
    setTargetFolder((cloudPath || '').replace(/^\/+|\/+$/g, ''));
  }, [cloudPath]);

  const loadModalFolders = useCallback(async () => {
    try {
      const data = await apiJson('/api/folders');
      if (Array.isArray(data?.folders)) {
        setModalFolders(data.folders);
      }
    } catch {
      /* игнорируем при недоступности списка папок */
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    apiJson('/api/gdrive/config')
      .then((cfg) => {
        if (cancelled) return;
        if (cfg?.client_id) {
          setServerClientId(cfg.client_id);
          if (!loadSavedClientId()) {
            setClientIdInput(cfg.client_id);
          }
        }
      })
      .catch(() => {});

    apiJson('/api/folders')
      .then((data) => {
        if (!cancelled && Array.isArray(data?.folders)) {
          setModalFolders(data.folders);
        }
      })
      .catch(() => {});

    apiJson('/api/gdrive/jobs')
      .then((data) => {
        if (cancelled || !Array.isArray(data?.jobs)) return;
        setJobs(data.jobs);
        data.jobs.forEach((j) => {
          if (j.direction === 'import' && j.status === 'done') {
            completedImportIds.current.add(j.id);
          }
        });
      })
      .catch(() => {});

    return () => {
      cancelled = true;
    };
  }, []);

  // Загружаем заголовок контейнера при выборе экспорта
  useEffect(() => {
    if (!exportItem?.path) {
      setExportHeader(null);
      setExportHeaderError('');
      setExportCustomName('');
      return;
    }
    let cancelled = false;
    setExportHeader(null);
    setExportHeaderError('');
    setExportFilePassword('');
    apiJson(`/api/gdrive/container-header?path=${encodeURIComponent(exportItem.path)}`)
      .then((header) => {
        if (cancelled) return;
        setExportHeader(header);
        setExportCustomName(header?.originalName || exportItem.name || '');
      })
      .catch((err) => {
        if (!cancelled) setExportHeaderError(err.message || 'Не удалось прочитать заголовок контейнера.');
      });
    return () => {
      cancelled = true;
    };
  }, [exportItem]);

  const fetchDriveFolder = useCallback(async (token, folderId, queryText = '', pageToken = '') => {
    if (!token) return;
    setDriveLoading(true);
    setDriveError('');
    try {
      const res = await listDriveFiles(token, { folderId, query: queryText, pageToken });
      setDriveItems((prev) => (pageToken ? [...prev, ...res.files] : res.files));
      setDriveNextPage(res.nextPageToken);
    } catch (err) {
      if (err.status === 401) {
        setAccessToken('');
      }
      setDriveError(err.message || 'Не удалось загрузить список файлов Google Drive.');
    } finally {
      setDriveLoading(false);
    }
  }, []);

  // Поллинг активных задач каждые 1000 мс
  const hasActiveJobs = useMemo(
    () => jobs.some((j) => j.status === 'queued' || j.status === 'running'),
    [jobs]
  );

  useEffect(() => {
    if (!hasActiveJobs) return undefined;
    let cancelled = false;
    const timer = setInterval(async () => {
      const active = jobs.filter((j) => j.status === 'queued' || j.status === 'running');
      if (!active.length) return;
      const updates = await Promise.all(
        active.map((j) => apiJson(`/api/gdrive/jobs/${encodeURIComponent(j.id)}`).catch(() => null))
      );
      if (cancelled) return;
      let anyImportFinished = false;
      setJobs((prev) => {
        const byId = new Map(updates.filter(Boolean).map((u) => [u.id, u]));
        return prev.map((item) => {
          const next = byId.get(item.id);
          if (!next) return item;
          if (
            next.direction === 'import'
            && next.status === 'done'
            && !completedImportIds.current.has(next.id)
          ) {
            completedImportIds.current.add(next.id);
            anyImportFinished = true;
          }
          return next;
        });
      });
      if (anyImportFinished && onImported) {
        onImported();
      }
    }, 1000);

    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [hasActiveJobs, jobs, onImported]);

  const handleSignIn = async () => {
    if (!effectiveClientId) {
      setDriveError('Укажите Google OAuth Client ID или откройте инструкцию ниже.');
      setShowGuide(true);
      return;
    }
    setAuthBusy(true);
    setDriveError('');
    try {
      saveClientId(effectiveClientId);
      const { accessToken: token } = await requestGDriveToken(effectiveClientId);
      setAccessToken(token);
      setDriveCrumbs([{ id: 'root', name: 'Мой диск' }]);
      setSelectedIds(new Set());
      fetchDriveAccountInfo(token).then((info) => {
        if (info?.email) setAccountEmail(info.email);
      }).catch(() => {});
      await fetchDriveFolder(token, 'root', '');
    } catch (err) {
      setDriveError(err.message || 'Не удалось выполнить вход в Google.');
    } finally {
      setAuthBusy(false);
    }
  };

  const handleSignOutDrive = () => {
    setAccessToken('');
    setAccountEmail('');
    setDriveItems([]);
    setSelectedIds(new Set());
    setDriveNextPage(null);
    setDriveError('');
  };

  const openDriveFolder = async (folderItem) => {
    const targetId = getEffectiveDriveId(folderItem);
    const nextCrumbs = [...driveCrumbs, { id: targetId, name: folderItem.name }];
    setDriveCrumbs(nextCrumbs);
    setDriveSearch('');
    setSelectedIds(new Set());
    await fetchDriveFolder(accessToken, targetId, '');
  };

  const jumpToCrumb = async (index) => {
    const nextCrumbs = driveCrumbs.slice(0, index + 1);
    const target = nextCrumbs[nextCrumbs.length - 1];
    setDriveCrumbs(nextCrumbs);
    setDriveSearch('');
    setSelectedIds(new Set());
    await fetchDriveFolder(accessToken, target.id, '');
  };

  const toggleSelectFile = (id) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const enqueueJob = (jobStub) => {
    setJobs((prev) => [jobStub, ...prev.filter((j) => j.id !== jobStub.id)]);
  };

  const cancelJob = useCallback(async (jobId) => {
    try {
      const data = await apiJson(`/api/gdrive/jobs/${encodeURIComponent(jobId)}/cancel`, {
        method: 'POST',
      });
      if (data?.job) {
        setJobs((prev) => prev.map((j) => (j.id === jobId ? data.job : j)));
      }
    } catch (err) {
      setError(err.message || 'Не удалось остановить задачу.');
    }
  }, []);

  const deleteJob = useCallback(async (jobId) => {
    try {
      await apiJson(`/api/gdrive/jobs/${encodeURIComponent(jobId)}`, {
        method: 'DELETE',
      });
      setJobs((prev) => prev.filter((j) => j.id !== jobId));
    } catch (err) {
      setError(err.message || 'Не удалось убрать задачу из истории.');
    }
  }, []);

  const clearFinishedJobs = useCallback(async () => {
    try {
      await apiJson('/api/gdrive/jobs/clear', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ statuses: ['done', 'error', 'cancelled'] }),
      });
      setJobs((prev) => prev.filter((j) => !['done', 'error', 'cancelled'].includes(j.status)));
    } catch (err) {
      setError(err.message || 'Не удалось очистить историю задач.');
    }
  }, []);

  const folderOptions = useMemo(() => {
    const set = new Set(modalFolders.filter(Boolean));
    if (targetFolder) set.add(targetFolder);
    return Array.from(set).sort((a, b) => a.localeCompare(b, undefined, { sensitivity: 'base' }));
  }, [modalFolders, targetFolder]);

  const handleCreateModalFolder = async () => {
    const raw = newFolderName.trim().replace(/\\/g, '/');
    if (!raw) return;
    const fromRoot = raw.startsWith('/');
    const cleanName = raw.replace(/^\/+|\/+$/g, '');
    if (!cleanName) return;

    setNewFolderBusy(true);
    setDriveError('');
    try {
      const res = await apiJson('/api/folders', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: cleanName,
          path: fromRoot ? '' : (targetFolder || ''),
        }),
      });
      const createdPath = (res?.path || (fromRoot || !targetFolder ? cleanName : `${targetFolder}/${cleanName}`)).replace(/^\/+|\/+$/g, '');
      await loadModalFolders();
      if (createdPath) {
        setTargetFolder(createdPath);
      }
      setNewFolderName('');
      setNewFolderOpen(false);
      if (pushToast) {
        pushToast('success', `Папка «${createdPath}» создана на Modal.`);
      }
      if (onImported) {
        onImported();
      }
    } catch (err) {
      setDriveError(err.message || 'Не удалось создать папку на Modal.');
    } finally {
      setNewFolderBusy(false);
    }
  };

  const handleMoveModalFolder = async () => {
    const src = (targetFolder || '').replace(/^\/+|\/+$/g, '');
    if (!src) return;
    const dst = (moveFolderDest || '').trim().replace(/\\/g, '/').replace(/^\/+|\/+$/g, '');
    if (dst && (dst === src || dst.startsWith(`${src}/`))) {
      setDriveError('Нельзя переместить папку внутрь самой себя.');
      return;
    }

    setFolderActionBusy(true);
    setDriveError('');
    try {
      const res = await apiJson('/api/move', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ source: src, destination: dst }),
      });
      const leaf = src.split('/').pop() || src;
      const movedPath = (res?.destination || (dst ? `${dst}/${leaf}` : leaf)).replace(/^\/+|\/+$/g, '');
      await loadModalFolders();
      setTargetFolder(movedPath);
      setMoveFolderOpen(false);
      if (pushToast) {
        pushToast('success', `Папка «${src}» перемещена в «${movedPath || '/'}».`);
      }
      if (onImported) {
        onImported();
      }
    } catch (err) {
      setDriveError(err.message || 'Не удалось переместить папку на Modal.');
    } finally {
      setFolderActionBusy(false);
    }
  };

  const handleDeleteModalFolder = async () => {
    const src = (targetFolder || '').replace(/^\/+|\/+$/g, '');
    if (!src) return;
    if (!window.confirm(`Переместить папку «${src}» со всем содержимым в корзину Modal?`)) {
      return;
    }

    setFolderActionBusy(true);
    setDriveError('');
    try {
      await apiJson('/api/trash', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ paths: [src] }),
      });
      await loadModalFolders();
      setTargetFolder('');
      setMoveFolderOpen(false);
      if (pushToast) {
        pushToast('success', `Папка «${src}» перемещена в корзину.`);
      }
      if (onImported) {
        onImported();
      }
    } catch (err) {
      setDriveError(err.message || 'Не удалось удалить папку на Modal.');
    } finally {
      setFolderActionBusy(false);
    }
  };

  const handleImportSelectedOAuth = async () => {
    if (!masterPassword) {
      setDriveError('Мастер-пароль отсутствует в сессии. Перезайдите в хранилище.');
      return;
    }
    const chosen = driveItems.filter((item) => selectedIds.has(item.id));
    if (!chosen.length) return;

    setDriveError('');
    for (const item of chosen) {
      try {
        const derived = await deriveFileKey(masterPassword);
        const res = await apiJson('/api/gdrive/import', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            mode: 'oauth',
            file_id: getEffectiveDriveId(item),
            access_token: accessToken,
            target_folder: targetFolder || '',
            custom_name: item.name,
            key_b64: derived.keyBase64,
            salt_b64: derived.saltBase64,
            iterations: derived.iterations,
          }),
        });
        enqueueJob({
          id: res.job_id,
          direction: 'import',
          mode: 'oauth',
          status: 'queued',
          name: item.name,
          transferred_bytes: 0,
          total_bytes: item.size ? Number(item.size) : null,
          error: null,
        });
      } catch (err) {
        setDriveError(err.message || `Ошибка запуска импорта «${item.name}».`);
      }
    }
    setSelectedIds(new Set());
    if (pushToast) {
      pushToast('info', `Запущен прямой перенос (${chosen.length}) без трафика через ваш ПК.`);
    }
  };

  const parsedPublicLinks = useMemo(
    () => publicUrlsText.split(/\r?\n/).map((line) => line.trim()).filter(Boolean),
    [publicUrlsText]
  );

  const handleImportPublic = async () => {
    if (!parsedPublicLinks.length) return;
    if (!masterPassword) {
      setDriveError('Мастер-пароль отсутствует в сессии. Перезайдите в хранилище.');
      return;
    }
    setPublicBusy(true);
    setDriveError('');
    let launched = 0;
    try {
      for (let i = 0; i < parsedPublicLinks.length; i += 1) {
        const link = parsedPublicLinks[i];
        const derived = await deriveFileKey(masterPassword);
        const res = await apiJson('/api/gdrive/import', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            mode: 'public',
            url: link,
            target_folder: targetFolder || '',
            custom_name: parsedPublicLinks.length === 1 && publicCustomName.trim()
              ? publicCustomName.trim()
              : undefined,
            key_b64: derived.keyBase64,
            salt_b64: derived.saltBase64,
            iterations: derived.iterations,
          }),
        });
        enqueueJob({
          id: res.job_id,
          direction: 'import',
          mode: 'public',
          status: 'queued',
          name: (parsedPublicLinks.length === 1 && publicCustomName.trim()) || link,
          transferred_bytes: 0,
          total_bytes: null,
          error: null,
        });
        launched += 1;
      }
      setPublicUrlsText('');
      setPublicCustomName('');
      if (pushToast && launched) {
        pushToast('info', `Запущен прямой импорт по ссылке (${launched}).`);
      }
    } catch (err) {
      setDriveError(err.message || 'Не удалось запустить импорт по ссылке.');
    } finally {
      setPublicBusy(false);
    }
  };

  const handleStartExport = async () => {
    if (!exportItem?.path || !exportHeader) return;
    if (!accessToken) {
      setDriveError('Для экспорта в Google Drive войдите в аккаунт Google.');
      return;
    }
    const pw = exportHeader.scope === 'file' ? exportFilePassword : masterPassword;
    if (!pw) {
      setDriveError(
        exportHeader.scope === 'file'
          ? 'Введите отдельный пароль этого файла для расшифровки перед отправкой.'
          : 'Мастер-пароль отсутствует в сессии.'
      );
      return;
    }

    setExportBusy(true);
    setDriveError('');
    try {
      const derived = await deriveFileKey(pw, exportHeader.salt, exportHeader.iterations);
      const destFolderId = exportToCurrentDriveFolder && currentDriveFolder?.id !== 'root'
        ? currentDriveFolder.id
        : undefined;
      const res = await apiJson('/api/gdrive/export', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          path: exportItem.path,
          access_token: accessToken,
          drive_folder_id: destFolderId,
          custom_name: exportCustomName.trim() || undefined,
          key_b64: derived.keyBase64,
        }),
      });
      enqueueJob({
        id: res.job_id,
        direction: 'export',
        mode: 'oauth',
        status: 'queued',
        name: exportCustomName.trim() || exportHeader.originalName || exportItem.name,
        transferred_bytes: 0,
        total_bytes: exportHeader.originalSize || null,
        error: null,
      });
      if (pushToast) {
        pushToast('info', 'Запущена прямая отправка файла с сервера Modal в Google Drive.');
      }
    } catch (err) {
      setDriveError(err.message || 'Не удалось запустить экспорт в Google Drive.');
    } finally {
      setExportBusy(false);
    }
  };

  const renderOAuthConnectBox = () => (
    <div className="mc-gd-card">
      <div className="mc-gd-row">
        <input
          className="mc-input"
          value={clientIdInput}
          onChange={(e) => setClientIdInput(e.target.value)}
          placeholder="Google OAuth 2.0 Client ID (xxxxx.apps.googleusercontent.com)"
        />
        <button
          type="button"
          className="mc-btn primary"
          onClick={handleSignIn}
          disabled={authBusy}
        >
          {authBusy ? <LoaderCircle size={14} className="mc-spin" /> : <Cloud size={14} />}
          Войти в Google
        </button>
        <button
          type="button"
          className="mc-btn small"
          onClick={() => setShowGuide((v) => !v)}
          title="Как получить Google OAuth Client ID"
        >
          <HelpCircle size={14} /> Инструкция
        </button>
      </div>
      {showGuide ? (
        <div className="mc-gd-guide">
          <strong>Настройка OAuth (один раз, подходит для всех ваших Google Дисков):</strong>
          <ol>
            <li>Откройте Google Cloud Console → <em>APIs &amp; Services → Library</em> и включите <strong>Google Drive API</strong>.</li>
            <li>Перейдите в <em>Credentials → Create Credentials → OAuth client ID</em> (тип <strong>Web application</strong>) и добавьте в <em>Authorized JavaScript origins</em>: <code>{window.location.origin}</code></li>
            <li>Если приложение в статусе <em>Testing</em>: в <em>OAuth consent screen → Test users</em> добавьте все нужные Gmail-адреса (например, <code>neubeginner360@gmail.com</code>).</li>
            <li>Скопируйте Client ID в поле выше (или задайте переменную <code>GOOGLE_CLIENT_ID</code> на сервере Modal).</li>
          </ol>
        </div>
      ) : null}
    </div>
  );

  const renderDriveBrowser = () => (
    <div className="mc-gd-card">
      <div className="mc-gd-browser-bar">
        <div className="mc-gd-crumbs">
          {driveCrumbs.map((crumb, idx) => (
            <React.Fragment key={`${crumb.id}-${idx}`}>
              {idx > 0 ? <ChevronRight size={12} /> : null}
              <button
                type="button"
                className={`mc-gd-crumb ${idx === driveCrumbs.length - 1 ? 'active' : ''}`}
                onClick={() => jumpToCrumb(idx)}
              >
                {crumb.name}
              </button>
            </React.Fragment>
          ))}
        </div>
        <div className="mc-gd-row">
          {accountEmail ? <span className="mc-sub">Аккаунт: <strong>{accountEmail}</strong></span> : null}
          <button
            type="button"
            className="mc-btn small"
            onClick={() => fetchDriveFolder(accessToken, currentDriveFolder.id, driveSearch)}
            disabled={driveLoading}
            title="Обновить список"
          >
            <RefreshCw size={13} className={driveLoading ? 'mc-spin' : ''} />
          </button>
          <button type="button" className="mc-btn small" onClick={handleSignOutDrive}>
            <LogOut size={13} /> Сменить аккаунт
          </button>
        </div>
      </div>

      <div className="mc-gd-row">
        <input
          className="mc-input"
          value={driveSearch}
          onChange={(e) => setDriveSearch(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter') fetchDriveFolder(accessToken, currentDriveFolder.id, driveSearch);
          }}
          placeholder="Поиск по Google Drive…"
        />
        <button
          type="button"
          className="mc-btn small"
          onClick={() => fetchDriveFolder(accessToken, currentDriveFolder.id, driveSearch)}
          disabled={driveLoading}
        >
          <Search size={13} /> Найти
        </button>
      </div>

      <div className="mc-gd-list">
        {driveLoading && !driveItems.length ? (
          <div className="mc-preview-loading">
            <LoaderCircle size={18} className="mc-spin" /> Загрузка файлов Google Drive…
          </div>
        ) : !driveItems.length ? (
          <div className="mc-sync-empty">В этой папке пока пусто.</div>
        ) : (
          driveItems.map((item) => {
            const isFolder = isDriveFolder(item);
            const isShortcut = isDriveShortcut(item);
            const checked = selectedIds.has(item.id);
            const metaText = isFolder
              ? (isShortcut ? 'Папка (ярлык)' : 'Папка')
              : (item.size !== undefined && item.size !== null && item.size !== ''
                ? formatBytes(item.size)
                : (isShortcut ? 'Ярлык' : ''));
            return (
              <div
                key={item.id}
                className={`mc-gd-item ${isFolder ? 'clickable' : ''}`}
                onDoubleClick={() => { if (isFolder) openDriveFolder(item); }}
              >
                <input
                  type="checkbox"
                  checked={checked}
                  onChange={() => toggleSelectFile(item.id)}
                  title={isFolder ? 'Выбрать папку целиком (со всеми подпапками и файлами)' : 'Выбрать файл'}
                />
                {isFolder ? <FolderIcon size={16} /> : <FileIcon size={16} />}
                <span
                  className="mc-gd-item-name"
                  title={item.name}
                  onClick={() => {
                    if (isFolder) openDriveFolder(item);
                    else toggleSelectFile(item.id);
                  }}
                  style={{ cursor: 'pointer' }}
                >
                  {item.name}
                </span>
                <span className="mc-gd-item-meta">
                  {metaText}
                </span>
              </div>
            );
          })
        )}
      </div>

      <div className="mc-gd-browser-bar">
        <div className="mc-gd-row">
          {driveNextPage ? (
            <button
              type="button"
              className="mc-btn small"
              onClick={() => fetchDriveFolder(accessToken, currentDriveFolder.id, driveSearch, driveNextPage)}
              disabled={driveLoading}
            >
              Загрузить ещё
            </button>
          ) : null}
        </div>
        <button
          type="button"
          className="mc-btn primary"
          onClick={handleImportSelectedOAuth}
          disabled={!selectedIds.size}
        >
          <Download size={14} /> Импортировать в «{targetFolder || 'корень'}» ({selectedIds.size})
        </button>
      </div>
    </div>
  );

  return (
    <div className="mc-modal-backdrop" onClick={() => onClose && onClose()}>
      <div className="mc-modal mc-modal-gdrive" onClick={(e) => e.stopPropagation()}>
        <div className="mc-modal-head">
          <div className="mc-sync-title">
            <Cloud size={16} />
            <strong>Google Drive ↔ ModalCloud</strong>
            <span className="mc-sub">целевая папка: «{targetFolder || 'корень'}»</span>
          </div>
          <button type="button" className="mc-icon-btn" onClick={() => onClose && onClose()} title="Закрыть">
            <X size={16} />
          </button>
        </div>

        <div className="mc-modal-body mc-sync-body">
          <div className="mc-gd-banner">
            <Cloud size={15} />
            <span>
              Прямой сервер-серверный перенос: файлы передаются напрямую между Google Drive и Modal без скачивания на ваш ПК.
            </span>
          </div>

          <div className="mc-gd-tabs">
            <button
              type="button"
              className={`mc-gd-tab ${tab === 'drive' ? 'active' : ''}`}
              onClick={() => { setDriveError(''); setTab('drive'); }}
            >
              <Cloud size={14} /> Мой Google Drive (OAuth)
            </button>
            <button
              type="button"
              className={`mc-gd-tab ${tab === 'public' ? 'active' : ''}`}
              onClick={() => { setDriveError(''); setTab('public'); }}
            >
              <Link2 size={14} /> По публичной ссылке
            </button>
            <button
              type="button"
              className={`mc-gd-tab ${tab === 'export' ? 'active' : ''}`}
              onClick={() => { setDriveError(''); setTab('export'); }}
            >
              <Upload size={14} /> Экспорт в Google Drive
            </button>
          </div>

          {(tab === 'drive' || tab === 'public') ? (
            <div className="mc-gd-card">
              <div className="mc-gd-row">
                <span className="mc-sub">Куда в Modal:</span>
                <select
                  className="mc-input"
                  value={targetFolder}
                  onChange={(e) => setTargetFolder(e.target.value)}
                >
                  <option value="">/ (корень хранилища)</option>
                  {folderOptions.map((folder) => (
                    <option key={folder} value={folder}>
                      {folder}
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  className="mc-btn small"
                  onClick={() => {
                    setMoveFolderOpen(false);
                    setNewFolderOpen((v) => !v);
                  }}
                >
                  <FolderIcon size={13} /> + Новая папка
                </button>
                <button
                  type="button"
                  className="mc-btn small"
                  disabled={!targetFolder || folderActionBusy}
                  onClick={() => {
                    setNewFolderOpen(false);
                    const parts = (targetFolder || '').split('/');
                    setMoveFolderDest(parts.length > 1 ? parts.slice(0, -1).join('/') : '');
                    setMoveFolderOpen((v) => !v);
                  }}
                >
                  Переместить
                </button>
                <button
                  type="button"
                  className="mc-btn small"
                  style={{ color: '#fca5a5' }}
                  disabled={!targetFolder || folderActionBusy}
                  onClick={handleDeleteModalFolder}
                >
                  Удалить
                </button>
              </div>
              {moveFolderOpen && targetFolder ? (
                <div className="mc-gd-row">
                  <span className="mc-sub">Куда переместить «{targetFolder}»:</span>
                  <select
                    className="mc-input"
                    value={moveFolderDest}
                    onChange={(e) => setMoveFolderDest(e.target.value)}
                    disabled={folderActionBusy}
                  >
                    <option value="">/ (корень хранилища)</option>
                    {folderOptions
                      .filter((f) => f !== targetFolder && !f.startsWith(`${targetFolder}/`))
                      .map((folder) => (
                        <option key={folder} value={folder}>
                          {folder}
                        </option>
                      ))}
                  </select>
                  <button
                    type="button"
                    className="mc-btn primary small"
                    onClick={handleMoveModalFolder}
                    disabled={folderActionBusy}
                  >
                    {folderActionBusy ? <LoaderCircle size={13} className="mc-spin" /> : null}
                    Переместить
                  </button>
                  <button
                    type="button"
                    className="mc-btn small"
                    onClick={() => setMoveFolderOpen(false)}
                    disabled={folderActionBusy}
                  >
                    Отмена
                  </button>
                </div>
              ) : null}
              {newFolderOpen ? (
                <div className="mc-gd-row">
                  <input
                    className="mc-input"
                    value={newFolderName}
                    onChange={(e) => setNewFolderName(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') handleCreateModalFolder();
                      if (e.key === 'Escape') setNewFolderOpen(false);
                    }}
                    placeholder={
                      targetFolder
                        ? `Имя подпапки в «${targetFolder}» (или /от_корня)`
                        : 'Имя папки (например: Backups или Models/LoRA)'
                    }
                    disabled={newFolderBusy}
                  />
                  <button
                    type="button"
                    className="mc-btn primary small"
                    onClick={handleCreateModalFolder}
                    disabled={newFolderBusy || !newFolderName.trim()}
                  >
                    {newFolderBusy ? <LoaderCircle size={13} className="mc-spin" /> : null}
                    Создать
                  </button>
                  <button
                    type="button"
                    className="mc-btn small"
                    onClick={() => setNewFolderOpen(false)}
                    disabled={newFolderBusy}
                  >
                    Отмена
                  </button>
                </div>
              ) : null}
            </div>
          ) : null}

          {driveError ? (
            <div className="mc-error"><AlertCircle size={14} /> {driveError}</div>
          ) : null}

          {tab === 'drive' ? (
            accessToken ? renderDriveBrowser() : renderOAuthConnectBox()
          ) : null}

          {tab === 'public' ? (
            <div className="mc-gd-card">
              <label className="mc-sub">
                Ссылки Google Drive или Google Docs (по одной в строке, доступ «Все, у кого есть ссылка»):
              </label>
              <textarea
                className="mc-gd-textarea"
                value={publicUrlsText}
                onChange={(e) => setPublicUrlsText(e.target.value)}
                placeholder={'https://drive.google.com/file/d/.../view\nhttps://docs.google.com/document/d/.../edit'}
              />
              {parsedPublicLinks.length <= 1 ? (
                <input
                  className="mc-input"
                  value={publicCustomName}
                  onChange={(e) => setPublicCustomName(e.target.value)}
                  placeholder="Своё имя файла (необязательно)"
                />
              ) : null}
              <div className="mc-gd-browser-bar">
                <span className="mc-sub">
                  Файл будет зашифрован на лету в формат MODALCLOUD v2 и сохранён в «{targetFolder || 'корень'}».
                </span>
                <button
                  type="button"
                  className="mc-btn primary"
                  onClick={handleImportPublic}
                  disabled={publicBusy || !parsedPublicLinks.length}
                >
                  {publicBusy ? <LoaderCircle size={14} className="mc-spin" /> : <Download size={14} />}
                  Загрузить напрямую в Modal
                </button>
              </div>
            </div>
          ) : null}

          {tab === 'export' ? (
            <div className="mc-gd-card">
              {!exportItem ? (
                <div className="mc-sync-empty">
                  Выберите файл в ModalCloud (правый клик → «Отправить в Google Drive»), чтобы экспортировать его напрямую в ваш Google Drive.
                </div>
              ) : (
                <>
                  <div>
                    <strong>Файл в ModalCloud:</strong>{' '}
                    <span className="mc-sub">{exportItem.path}</span>
                  </div>
                  {exportHeaderError ? (
                    <div className="mc-error">{exportHeaderError}</div>
                  ) : !exportHeader ? (
                    <div className="mc-preview-loading">
                      <LoaderCircle size={16} className="mc-spin" /> Читаем заголовок контейнера…
                    </div>
                  ) : (
                    <>
                      <input
                        className="mc-input"
                        value={exportCustomName}
                        onChange={(e) => setExportCustomName(e.target.value)}
                        placeholder="Имя файла в Google Drive"
                      />
                      {exportHeader.scope === 'file' ? (
                        <div className="mc-gd-row">
                          <KeyRound size={15} />
                          <input
                            className="mc-input"
                            type="password"
                            value={exportFilePassword}
                            onChange={(e) => setExportFilePassword(e.target.value)}
                            placeholder="Отдельный пароль этого файла"
                          />
                        </div>
                      ) : null}
                      {!accessToken ? (
                        renderOAuthConnectBox()
                      ) : (
                        <div className="mc-gd-browser-bar">
                          <label className="mc-sub" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                            <input
                              type="checkbox"
                              checked={exportToCurrentDriveFolder}
                              onChange={(e) => setExportToCurrentDriveFolder(e.target.checked)}
                            />
                            Папка назначения в Google Drive: <strong>{exportToCurrentDriveFolder ? currentDriveFolder.name : 'Корень (Мой диск)'}</strong>
                          </label>
                          <button
                            type="button"
                            className="mc-btn primary"
                            onClick={handleStartExport}
                            disabled={exportBusy}
                          >
                            {exportBusy ? <LoaderCircle size={14} className="mc-spin" /> : <Upload size={14} />}
                            Отправить в Google Drive
                          </button>
                        </div>
                      )}
                    </>
                  )}
                </>
              )}
            </div>
          ) : null}

          {jobs.length ? (
            <div className="mc-gd-jobs">
              <div className="mc-gd-jobs-head">
                <span>Задачи прямого переноса ({jobs.length})</span>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  {jobs.some((j) => ['done', 'error', 'cancelled'].includes(j.status)) ? (
                    <button
                      type="button"
                      className="mc-btn small"
                      onClick={clearFinishedJobs}
                    >
                      Очистить историю
                    </button>
                  ) : null}
                  {hasActiveJobs ? <LoaderCircle size={13} className="mc-spin" /> : null}
                </div>
              </div>
              {jobs.slice(0, 8).map((job) => {
                const total = Number(job.total_bytes || 0);
                const transferred = Number(job.transferred_bytes || 0);
                const skipped = Number(job.skipped_bytes || 0);
                const remaining = job.remaining_bytes != null
                  ? Number(job.remaining_bytes)
                  : (total > 0 ? Math.max(0, total - transferred) : 0);
                const pct = job.status === 'done'
                  ? 100
                  : total > 0
                    ? Math.min(99, Math.round((transferred / total) * 100))
                    : job.status === 'running'
                      ? 45
                      : 0;
                return (
                  <div className="mc-gd-job" key={job.id}>
                    <div className="mc-gd-job-top">
                      {job.direction === 'export' ? <Upload size={13} /> : <Download size={13} />}
                      <span className="mc-gd-job-name" title={job.name}>{job.name}</span>
                      <span className="mc-gd-job-status">
                        {job.status === 'queued' ? 'В очереди' : null}
                        {job.status === 'running'
                          ? `Скачано: ${formatBytes(transferred)}${skipped > 0 ? ` (ранее: ${formatBytes(skipped)})` : ''}${total ? ` · Осталось: ${formatBytes(remaining)} · Всего: ${formatBytes(total)}` : ''}`
                          : null}
                        {job.status === 'done'
                          ? `Готово (Скачано: ${formatBytes(transferred)}${skipped > 0 ? `, ранее: ${formatBytes(skipped)}` : ''})`
                          : null}
                        {job.status === 'error' ? 'Ошибка' : null}
                        {job.status === 'cancelled' ? 'Остановлено' : null}
                      </span>
                      {job.status === 'done' ? <Check size={14} style={{ color: '#34d399' }} /> : null}
                      {(job.status === 'queued' || job.status === 'running') ? (
                        <button
                          type="button"
                          className="mc-icon-btn"
                          title="Принудительно остановить перенос"
                          onClick={() => cancelJob(job.id)}
                        >
                          <Square size={12} style={{ color: '#f87171' }} />
                        </button>
                      ) : (
                        <button
                          type="button"
                          className="mc-icon-btn"
                          title="Убрать из истории"
                          onClick={() => deleteJob(job.id)}
                        >
                          <X size={13} />
                        </button>
                      )}
                    </div>
                    <div className={`mc-gd-progress ${job.status}`}>
                      <span style={{ width: `${pct}%` }} />
                    </div>
                    {job.error ? <div className="mc-error">{job.error}</div> : null}
                    {job.warning ? <div className="mc-warning" style={{ color: '#fbbf24', fontSize: 12, marginTop: 4 }}>{job.warning}</div> : null}
                    {Array.isArray(job.failed_files) && job.failed_files.length > 0 ? (
                      <details className="mc-gd-failed-files" style={{ marginTop: 4, fontSize: 12, color: '#fde68a' }}>
                        <summary style={{ cursor: 'pointer' }}>
                          Непередавшиеся файлы ({job.failed_files.length})
                        </summary>
                        <ul style={{ margin: '4px 0 0 16px', padding: 0, maxHeight: 160, overflowY: 'auto' }}>
                          {job.failed_files.map((item, idx) => (
                            <li key={`${job.id}-fail-${idx}`} style={{ wordBreak: 'break-word', marginBottom: 2 }}>
                              {item}
                            </li>
                          ))}
                        </ul>
                      </details>
                    ) : null}
                    {job.web_view_link ? (
                      <a className="mc-gd-link" href={job.web_view_link} target="_blank" rel="noreferrer">
                        <ExternalLink size={12} /> Открыть в Google Drive
                      </a>
                    ) : null}
                  </div>
                );
              })}
            </div>
          ) : null}
        </div>

        <div className="mc-modal-actions mc-sync-actions">
          <button type="button" className="mc-btn small" onClick={() => onClose && onClose()}>
            Закрыть
          </button>
        </div>
      </div>
    </div>
  );
}
