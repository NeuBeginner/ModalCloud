import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Star, Trash2, Folder as FolderIcon, FolderPlus, FileText, File as FileIcon,
  Image as ImageIcon, Film, Music, Archive, Upload, Download, Search, RefreshCw,
  ChevronRight, ChevronDown, Home, Clock, HardDrive, X, FolderInput, Link2,
  Info, LayoutList, LayoutGrid, MoreVertical, Pencil, Share2, Copy, AlertCircle,
  Loader, Cloud, Eye, Check, ArrowUp, ArrowDown, FolderOpen, LoaderCircle,
  FileLock2, LockKeyhole, KeyRound, Square
} from 'lucide-react';
import { authFetch, authHeaderValue, getKeyId } from '../auth.js';
import { encryptFile, decryptFile, reencryptContainer } from '../crypto.js';
import { uploadToModalApi } from '../upload.js';
import SyncPanel from '../sync/SyncPanel.jsx';
import GDrivePanel from '../gdrive/GDrivePanel.jsx';
import './cloud.css';

const CHUNK_SIZE = 32 * 1024 * 1024;
const MAX_PARALLEL = 3;

function formatBytes(bytes) {
  if (bytes === undefined || bytes === null || isNaN(bytes)) return '0 Б';
  if (bytes < 1024) return `${bytes} Б`;
  if (bytes < 1024 ** 2) return `${(bytes / 1024).toFixed(1)} КБ`;
  if (bytes < 1024 ** 3) return `${(bytes / 1024 ** 2).toFixed(1)} МБ`;
  if (bytes < 1024 ** 4) return `${(bytes / 1024 ** 3).toFixed(2)} ГБ`;
  return `${(bytes / 1024 ** 4).toFixed(2)} ТБ`;
}

function formatDate(timestamp) {
  if (!timestamp) return '';
  const d = new Date(timestamp * 1000);
  return d.toLocaleString('ru-RU', {
    day: '2-digit', month: '2-digit', year: 'numeric',
    hour: '2-digit', minute: '2-digit'
  });
}

function iconForFile(ext) {
  const e = (ext || '').toLowerCase();
  if (['.png', '.jpg', '.jpeg', '.gif', '.webp', '.bmp', '.svg'].includes(e)) return ImageIcon;
  if (['.mp4', '.webm', '.mov', '.mkv', '.avi'].includes(e)) return Film;
  if (['.mp3', '.wav', '.flac', '.ogg', '.m4a'].includes(e)) return Music;
  if (['.zip', '.rar', '.7z', '.tar', '.gz'].includes(e)) return Archive;
  if (['.txt', '.md', '.json', '.xml', '.csv', '.log', '.py', '.js', '.jsx', '.ts',
    '.tsx', '.html', '.css', '.yml', '.yaml', '.rtf'].includes(e)) return FileText;
  return FileIcon;
}

function isImageFile(file) {
  return ['.png', '.jpg', '.jpeg', '.gif', '.webp', '.bmp', '.svg'].includes((file.ext || '').toLowerCase());
}

/** Миниатюра с авторизацией: обычный <img src> не несёт заголовок подписи. */
function AuthThumb({ path, name }) {
  const [url, setUrl] = useState('');

  useEffect(() => {
    let cancelled = false;
    let objectUrl = null;
    authFetch(`/api/thumb/${encodeURIComponent(path)}`)
      .then(async (response) => {
        if (!response.ok) return;
        const blob = await response.blob();
        if (cancelled) return;
        objectUrl = URL.createObjectURL(blob);
        setUrl(objectUrl);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
      if (objectUrl) URL.revokeObjectURL(objectUrl);
    };
  }, [path]);

  if (!url) {
    return <div className="mc-thumb mc-thumb-icon"><FileIcon size={22}/></div>;
  }
  return (
    <div className="mc-thumb">
      <img src={url} alt={name || ''} loading="lazy" />
    </div>
  );
}

async function api(path, options = {}) {
  const response = await authFetch(path, options);
  let data = null;
  try {
    data = await response.json();
  } catch (_) {
    data = null;
  }
  if (!response.ok) {
    const detail = data && (data.detail || data.message);
    const error = new Error(
      typeof detail === 'string' ? detail : `Ошибка сервера (${response.status})`
    );
    error.status = response.status;
    error.data = data;
    throw error;
  }
  return data;
}

async function collectDroppedFiles(items) {
  const files = [];

  const readEntry = async (entry, prefix = '') => {
    if (entry.isFile) {
      const file = await new Promise((resolve, reject) => entry.file(resolve, reject));
      files.push({ file, relPath: prefix ? `${prefix}/${file.name}` : file.name });
      return;
    }
    if (!entry.isDirectory) return;
    const reader = entry.createReader();
    const currentPath = prefix ? `${prefix}/${entry.name}` : entry.name;
    // eslint-disable-next-line no-constant-condition
    while (true) {
      const batch = await new Promise((resolve, reject) => reader.readEntries(resolve, reject));
      if (!batch || batch.length === 0) break;
      for (const child of batch) {
        await readEntry(child, currentPath);
      }
    }
  };

  for (const item of items) {
    if (item.webkitGetAsEntry) {
      const entry = item.webkitGetAsEntry();
      if (entry) await readEntry(entry);
    } else if (item.getAsFile) {
      const file = item.getAsFile();
      if (file) files.push({ file, relPath: file.name });
    }
  }
  return files;
}

export default function CloudView({
  masterPassword = '',
  onLock = null,
  onChangeMasterPassword = null,
  onResumeMigration = null,
  migrationPending = false
}) {
  const [section, setSection] = useState('files');
  const [rekeyOpen, setRekeyOpen] = useState(false);
  const [rekeyMode, setRekeyMode] = useState('change'); // change | resume
  const [rekeyPassword, setRekeyPassword] = useState('');
  const [rekeyPassword2, setRekeyPassword2] = useState('');
  const [rekeyOldPassword, setRekeyOldPassword] = useState('');
  const [rekeyError, setRekeyError] = useState('');
  const [rekeyProgress, setRekeyProgress] = useState(null);
  const [rekeyBusy, setRekeyBusy] = useState(false);
  const [path, setPath] = useState('');
  const [folders, setFolders] = useState([]);
  const [files, setFiles] = useState([]);
  const [breadcrumbs, setBreadcrumbs] = useState([{ name: 'Корень', path: '' }]);
  const [tree, setTree] = useState([]);
  const [expanded, setExpanded] = useState(new Set());
  const [stats, setStats] = useState(null);
  const [activity, setActivity] = useState([]);
  const [starredPaths, setStarredPaths] = useState([]);
  const [trashItems, setTrashItems] = useState([]);
  const [searchQuery, setSearchQuery] = useState('');
  const [searchResults, setSearchResults] = useState([]);
  const [sort, setSort] = useState('modified');
  const [order, setOrder] = useState('desc');
  const [layout, setLayout] = useState('list');
  const [selection, setSelection] = useState([]);
  const [cursor, setCursor] = useState(-1);
  const [clipboard, setClipboard] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [toasts, setToasts] = useState([]);
  const [uploads, setUploads] = useState([]);
  const activeUploadBatchesRef = useRef(new Set());
  const [contextMenu, setContextMenu] = useState(null);
  const [preview, setPreview] = useState(null);
  const [renaming, setRenaming] = useState(null);
  const [moving, setMoving] = useState(null);
  const [infoItem, setInfoItem] = useState(null);
  const [sharing, setSharing] = useState(null);
  const [decryptTarget, setDecryptTarget] = useState(null);
  const [newFolderOpen, setNewFolderOpen] = useState(false);
  const [newFolderName, setNewFolderName] = useState('');
  const [allFolders, setAllFolders] = useState([]);
  const [draggingOver, setDraggingOver] = useState(false);
  const [dropTargetFolder, setDropTargetFolder] = useState(null);
  const [syncOpen, setSyncOpen] = useState(false);
  const [gdriveState, setGdriveState] = useState({ open: false, tab: 'drive', exportItem: null });
  const [lockedUploadOpen, setLockedUploadOpen] = useState(false);
  const [lockedUploadPw, setLockedUploadPw] = useState('');
  const [lockedUploadPw2, setLockedUploadPw2] = useState('');
  const [lockedUploadError, setLockedUploadError] = useState('');
  const [protectTarget, setProtectTarget] = useState(null);

  const fileInputRef = useRef(null);
  const lockedFileInputRef = useRef(null);
  const renameInputRef = useRef(null);
  const searchInputRef = useRef(null);
  const previewUrlRef = useRef(null);
  const toastTimers = useRef([]);

  // ---------- Уведомления ----------
  const pushToast = useCallback((kind, text) => {
    const id = `${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
    setToasts((prev) => [...prev, { id, kind, text }]);
    const timer = setTimeout(() => {
      setToasts((prev) => prev.filter((item) => item.id !== id));
    }, 4200);
    toastTimers.current.push(timer);
  }, []);

  useEffect(() => () => {
    toastTimers.current.forEach(clearTimeout);
    toastTimers.current = [];
  }, []);

  // ---------- Загрузка данных ----------
  const loadFiles = useCallback(async (targetPath = '') => {
    setLoading(true);
    setError('');
    try {
      const data = await api(`/api/files?path=${encodeURIComponent(targetPath)}&sort=${sort}&order=${order}`);
      setFolders(data.folders || []);
      setFiles(data.files || []);
      setBreadcrumbs(data.breadcrumbs || [{ name: 'Корень', path: '' }]);
      setPath(data.current_path || '');
      setSelection([]);
      setCursor(-1);
    } catch (err) {
      setError(err.message || 'Не удалось загрузить список файлов.');
    } finally {
      setLoading(false);
    }
  }, [sort, order]);

  const loadTree = useCallback(async () => {
    try {
      const data = await api('/api/folders/tree');
      setTree(data.tree || []);
    } catch (_) { /* дерево не критично */ }
  }, []);

  const loadStats = useCallback(async () => {
    try {
      const data = await api('/api/stats');
      setStats(data);
    } catch (_) { /* статистика не критична */ }
  }, []);

  const loadActivity = useCallback(async () => {
    try {
      const data = await api('/api/activity?limit=30');
      setActivity(data.items || []);
    } catch (_) { /* активность не критична */ }
  }, []);

  const loadStarred = useCallback(async () => {
    try {
      const data = await api('/api/starred');
      setStarredPaths(data.paths || []);
    } catch (_) { /* избранное не критично */ }
  }, []);

  const loadTrash = useCallback(async () => {
    try {
      const data = await api('/api/trash');
      setTrashItems(data.items || []);
    } catch (_) { /* корзина не критична */ }
  }, []);

  const loadAllFolders = useCallback(async () => {
    try {
      const data = await api('/api/folders');
      setAllFolders(data.folders || []);
    } catch (_) {
      setAllFolders([]);
    }
  }, []);

  useEffect(() => {
    loadFiles('');
    loadTree();
    loadStats();
    loadActivity();
    loadStarred();
  }, []);

  useEffect(() => {
    const timer = setInterval(loadStats, 30000);
    return () => clearInterval(timer);
  }, [loadStats]);

  useEffect(() => {
    if (section === 'files') loadFiles(path);
    if (section === 'trash') loadTrash();
    if (section === 'recent') loadActivity();
    if (section === 'starred') loadStarred();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [section]);

  useEffect(() => {
    if (renaming && renameInputRef.current) {
      renameInputRef.current.focus();
      renameInputRef.current.select();
    }
  }, [renaming]);

  // ---------- Поиск ----------
  useEffect(() => {
    const query = searchQuery.trim();
    if (!query) {
      setSearchResults([]);
      return undefined;
    }
    const timer = setTimeout(async () => {
      try {
        const data = await api(`/api/search?q=${encodeURIComponent(query)}&limit=100`);
        setSearchResults(data.results || []);
        setSection('search');
      } catch (err) {
        pushToast('error', err.message || 'Ошибка поиска.');
      }
    }, 300);
    return () => clearTimeout(timer);
  }, [searchQuery, pushToast]);

  // ---------- Навигация ----------
  const openFolder = useCallback(async (targetPath) => {
    setSection('files');
    setSearchQuery('');
    await loadFiles(targetPath);
    setPath(targetPath);
  }, [loadFiles]);

  const toggleTree = useCallback((nodePath) => {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(nodePath)) next.delete(nodePath);
      else next.add(nodePath);
      return next;
    });
  }, []);

  const renderTree = useCallback((nodes, depth = 0) => nodes.map((node) => {
    const isOpen = expanded.has(node.path);
    const hasChildren = (node.children || []).length > 0;
    return (
      <div key={node.path}>
        <div
          className={`mc-tree-row ${path === node.path ? 'active' : ''}`}
          style={{ paddingLeft: 10 + depth * 14 }}
          onClick={() => openFolder(node.path)}
        >
          <span
            className="mc-tree-toggle"
            onClick={(event) => {
              event.stopPropagation();
              if (hasChildren) toggleTree(node.path);
            }}
          >
            {hasChildren
              ? (isOpen ? <ChevronDown size={13} /> : <ChevronRight size={13} />)
              : <span className="mc-tree-dot" />}
          </span>
          <FolderIcon size={14} />
          <span className="mc-tree-name">{node.name}</span>
        </div>
        {isOpen && hasChildren && renderTree(node.children || [], depth + 1)}
      </div>
    );
  }), [expanded, path, openFolder, toggleTree]);

  // ---------- Действия с объектами ----------
  const refreshAll = useCallback(async () => {
    await Promise.all([loadFiles(path), loadTree(), loadStats(), loadActivity(), loadStarred()]);
  }, [loadFiles, path, loadTree, loadStats, loadActivity, loadStarred]);

  const toggleStar = useCallback(async (item) => {
    const isStarred = starredPaths.includes(item.path);
    try {
      await api('/api/star', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ path: item.path, starred: !isStarred })
      });
      pushToast('success', isStarred ? 'Убрано из избранного.' : 'Добавлено в избранное.');
      await loadStarred();
      await loadFiles(path);
    } catch (err) {
      pushToast('error', err.message || 'Не удалось изменить избранное.');
    }
  }, [starredPaths, pushToast, loadStarred, loadFiles, path]);

  const submitRename = useCallback(async () => {
    if (!renaming) return;
    const name = (renaming.value || '').trim();
    if (!name || name === renaming.item.name) {
      setRenaming(null);
      return;
    }
    try {
      await api('/api/rename', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ path: renaming.item.path, new_name: name })
      });
      pushToast('success', `Переименовано в «${name}».`);
      setRenaming(null);
      await refreshAll();
    } catch (err) {
      pushToast('error', err.message || 'Не удалось переименовать.');
    }
  }, [renaming, pushToast, refreshAll]);

  const submitMove = useCallback(async (destination) => {
    if (!moving) return;
    try {
      await api('/api/bulk', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'move', paths: moving.paths, destination })
      });
      pushToast('success', 'Объекты перемещены.');
      setMoving(null);
      await refreshAll();
    } catch (err) {
      pushToast('error', err.message || 'Не удалось переместить.');
    }
  }, [moving, pushToast, refreshAll]);

  const createFolder = useCallback(async () => {
    const name = newFolderName.trim();
    if (!name) return;
    try {
      await api('/api/folders', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name, path })
      });
      pushToast('success', `Папка «${name}» создана.`);
      setNewFolderName('');
      setNewFolderOpen(false);
      await refreshAll();
    } catch (err) {
      pushToast('error', err.message || 'Не удалось создать папку.');
    }
  }, [newFolderName, path, pushToast, refreshAll]);

  const trashItemsAction = useCallback(async (paths) => {
    if (!paths.length) return;
    try {
      const data = await api('/api/trash', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ paths })
      });
      const failed = (data.failed || []).length;
      pushToast(failed ? 'error' : 'success',
        failed ? `Перемещено в корзину, с ошибками: ${failed}.` : 'Перемещено в корзину.');
      await refreshAll();
      await loadTrash();
    } catch (err) {
      pushToast('error', err.message || 'Не удалось переместить в корзину.');
    }
  }, [pushToast, refreshAll, loadTrash]);

  const deleteItems = useCallback(async (paths) => {
    if (!paths.length) return;
    try {
      const data = await api('/api/bulk', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'delete', paths })
      });
      const failed = (data.failed || []).length;
      pushToast(failed ? 'error' : 'success',
        failed ? `Удалено, с ошибками: ${failed}.` : 'Объекты удалены.');
      await refreshAll();
    } catch (err) {
      pushToast('error', err.message || 'Не удалось удалить.');
    }
  }, [pushToast, refreshAll]);

  const saveBlob = useCallback((blob, filename) => {
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 4000);
  }, []);

  const fetchBlobWithProgress = useCallback(async (url, transferId, signal) => {
    const response = await authFetch(url, { signal });
    if (!response.ok) return { response, blob: null };
    const total = Number(response.headers.get('content-length') || 0);
    if (!response.body || typeof response.body.getReader !== 'function') {
      const blob = await response.blob();
      return { response, blob };
    }
    const reader = response.body.getReader();
    const chunks = [];
    let loaded = 0;
    try {
      while (true) {
        if (signal.aborted) {
          try { await reader.cancel(); } catch (_) { /* ignore */ }
          throw Object.assign(new Error('Скачивание остановлено.'), { name: 'AbortError' });
        }
        // eslint-disable-next-line no-await-in-loop
        const { done, value } = await reader.read();
        if (done) break;
        if (value) {
          chunks.push(value);
          loaded += value.byteLength;
          const pct = total > 0 ? Math.min(99, Math.round((loaded / total) * 100)) : 50;
          setUploads((prev) => prev.map((t) => (t.id === transferId ? { ...t, progress: pct } : t)));
        }
      }
    } catch (err) {
      try { await reader.cancel(); } catch (_) { /* ignore */ }
      throw err;
    }
    const contentType = response.headers.get('content-type') || 'application/octet-stream';
    return { response, blob: new Blob(chunks, { type: contentType }) };
  }, []);

  const startDownloadTransfer = useCallback((name) => {
    const id = `dl_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
    const controller = new AbortController();
    const abortFn = () => {
      try { controller.abort(); } catch (_) { /* ignore */ }
    };
    setUploads((prev) => [
      ...prev,
      { id, direction: 'download', name, progress: 0, status: 'loading', abortFn }
    ]);
    return { id, controller };
  }, []);

  const finishDownloadTransfer = useCallback((id, status) => {
    setUploads((prev) => prev.map((t) => (
      t.id === id ? { ...t, status, progress: status === 'done' ? 100 : t.progress } : t
    )));
    if (status === 'done') {
      setTimeout(() => setUploads((prev) => prev.filter((t) => t.id !== id)), 3500);
    }
  }, []);

  const downloadItem = useCallback(async (item) => {
    const { id, controller } = startDownloadTransfer(item.name);
    try {
      const { response, blob } = await fetchBlobWithProgress(
        `/api/download/${encodeURIComponent(item.path)}`,
        id,
        controller.signal
      );
      if (!response.ok || !blob) throw new Error('Не удалось получить файл из хранилища.');
      saveBlob(blob, item.name);
      finishDownloadTransfer(id, 'done');
    } catch (err) {
      if (err && err.name === 'AbortError') {
        setUploads((prev) => prev.filter((t) => t.id !== id));
        pushToast('info', `Скачивание «${item.name}» остановлено.`);
        return;
      }
      finishDownloadTransfer(id, 'error');
      pushToast('error', err.message || 'Не удалось скачать файл.');
    }
  }, [fetchBlobWithProgress, finishDownloadTransfer, pushToast, saveBlob, startDownloadTransfer]);

  const downloadBundle = useCallback(async (paths) => {
    if (!paths.length) return;
    const { id, controller } = startDownloadTransfer('modalcloud.zip');
    try {
      const { response, blob } = await fetchBlobWithProgress(
        `/api/bundle?paths=${encodeURIComponent(paths.join(','))}`,
        id,
        controller.signal
      );
      if (!response.ok || !blob) throw new Error('Не удалось собрать архив.');
      saveBlob(blob, 'modalcloud.zip');
      finishDownloadTransfer(id, 'done');
    } catch (err) {
      if (err && err.name === 'AbortError') {
        setUploads((prev) => prev.filter((t) => t.id !== id));
        pushToast('info', 'Скачивание архива остановлено.');
        return;
      }
      finishDownloadTransfer(id, 'error');
      pushToast('error', err.message || 'Не удалось скачать архив.');
    }
  }, [fetchBlobWithProgress, finishDownloadTransfer, pushToast, saveBlob, startDownloadTransfer]);

  // Расшифровка контейнера мастер-паролем и сохранение открытого файла.
  const decryptAndDownload = useCallback(async (item, password) => {
    const { id, controller } = startDownloadTransfer(item.name);
    try {
      const { response, blob } = await fetchBlobWithProgress(
        `/api/download/${encodeURIComponent(item.path)}`,
        id,
        controller.signal
      );
      if (!response.ok || !blob) throw new Error('Не удалось получить контейнер из хранилища.');
      if (controller.signal.aborted) {
        throw Object.assign(new Error('Скачивание остановлено.'), { name: 'AbortError' });
      }
      setUploads((prev) => prev.map((t) => (t.id === id ? { ...t, status: 'decrypting', progress: 99 } : t)));
      const container = new File([blob], item.name, { type: 'application/json' });
      const decrypted = await decryptFile(container, password);
      if (controller.signal.aborted) {
        throw Object.assign(new Error('Скачивание остановлено.'), { name: 'AbortError' });
      }
      saveBlob(decrypted.blob, decrypted.name);
      finishDownloadTransfer(id, 'done');
      setDecryptTarget(null);
      pushToast('success', `Файл «${decrypted.name}» расшифрован и сохранён.`);
    } catch (err) {
      if (err && err.name === 'AbortError') {
        setUploads((prev) => prev.filter((t) => t.id !== id));
        pushToast('info', `Скачивание «${item.name}» остановлено.`);
        return;
      }
      finishDownloadTransfer(id, 'error');
      pushToast('error', err instanceof Error ? err.message : 'Не удалось расшифровать файл.');
    }
  }, [fetchBlobWithProgress, finishDownloadTransfer, pushToast, saveBlob, startDownloadTransfer]);

  const restoreFromTrash = useCallback(async (id) => {
    try {
      await api('/api/trash/restore', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ id })
      });
      pushToast('success', 'Объект восстановлен.');
      await loadTrash();
      await refreshAll();
    } catch (err) {
      pushToast('error', err.message || 'Не удалось восстановить.');
    }
  }, [pushToast, loadTrash, refreshAll]);

  const purgeTrash = useCallback(async (id) => {
    try {
      await api(`/api/trash${id ? `?id=${encodeURIComponent(id)}` : ''}`, { method: 'DELETE' });
      pushToast('success', id ? 'Запись удалена навсегда.' : 'Корзина очищена.');
      await loadTrash();
      await refreshAll();
    } catch (err) {
      pushToast('error', err.message || 'Не удалось удалить из корзины.');
    }
  }, [pushToast, loadTrash, refreshAll]);

  const createShare = useCallback(async (item, password) => {
    try {
      const data = await api('/api/share', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ path: item.path, password: password || undefined })
      });
      const link = `${window.location.origin}${data.url}`;
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(link);
      }
      pushToast('success', `Ссылка скопирована: ${link}`);
      setSharing(null);
      await loadActivity();
    } catch (err) {
      pushToast('error', err.message || 'Не удалось создать ссылку.');
    }
  }, [pushToast, loadActivity]);

  // ---------- Смена мастер-пароля ----------
  const rekeyLabel = (progress) => {
    if (!progress) return 'Обработка…';
    if (progress.phase === 'scan') {
      return progress.total
        ? `Проверка файлов: ${progress.done} из ${progress.total}`
        : 'Поиск файлов…';
    }
    return `Перешифровка: ${progress.done} из ${progress.total} (${progress.percent || 0}%)`;
  };

  const submitRekey = useCallback(async () => {
    setRekeyError('');
    if (rekeyMode === 'change') {
      if (!rekeyPassword) {
        setRekeyError('Введите новый мастер-пароль.');
        return;
      }
      if (rekeyPassword !== rekeyPassword2) {
        setRekeyError('Пароли не совпадают.');
        return;
      }
    } else if (!rekeyOldPassword) {
      setRekeyError('Введите прежний мастер-пароль.');
      return;
    }

    setRekeyBusy(true);
    try {
      const result = rekeyMode === 'change'
        ? await onChangeMasterPassword(rekeyPassword, (progress) => {
          setRekeyProgress({ ...progress, label: rekeyLabel(progress) });
        })
        : await onResumeMigration(rekeyOldPassword, (progress) => {
          setRekeyProgress({ ...progress, label: rekeyLabel(progress) });
        });

      setRekeyOpen(false);
      setRekeyPassword('');
      setRekeyPassword2('');
      setRekeyOldPassword('');
      setRekeyProgress(null);
      const migrated = result && typeof result.migrated === 'number' ? result.migrated : 0;
      const failed = result && Array.isArray(result.failed) ? result.failed.length : 0;
      pushToast(
        failed ? 'error' : 'success',
        failed
          ? `Пароль изменён, перешифровано файлов: ${migrated}. Не удалось: ${failed}.`
          : `Пароль изменён, перешифровано файлов: ${migrated}.`
      );
    } catch (err) {
      setRekeyError(err instanceof Error ? err.message : 'Не удалось сменить мастер-пароль.');
    } finally {
      setRekeyBusy(false);
    }
  }, [
    rekeyMode, rekeyPassword, rekeyPassword2, rekeyOldPassword,
    onChangeMasterPassword, onResumeMigration, pushToast
  ]);

  // ---------- Защита файла отдельным паролем ----------
  const submitProtectAction = useCallback(async () => {
    if (!protectTarget || protectTarget.busy) return;
    const { item, mode, password, password2 } = protectTarget;
    if (!password) {
      setProtectTarget((prev) => prev && ({ ...prev, error: 'Введите пароль.' }));
      return;
    }
    if (mode === 'protect' && password !== password2) {
      setProtectTarget((prev) => prev && ({ ...prev, error: 'Пароли не совпадают.' }));
      return;
    }
    if (!masterPassword) {
      setProtectTarget((prev) => prev && ({ ...prev, error: 'Хранилище не разблокировано.' }));
      return;
    }

    setProtectTarget((prev) => prev && ({ ...prev, busy: true, error: '' }));
    try {
      const response = await authFetch(`/api/download/${encodeURIComponent(item.path)}`);
      if (!response.ok) throw new Error('Не удалось скачать контейнер из хранилища.');
      const blob = await response.blob();
      const containerFile = new File([blob], item.name, { type: 'application/octet-stream' });

      const encrypted = mode === 'protect'
        ? await reencryptContainer(containerFile, masterPassword, password, { scope: 'file', epoch: null })
        : await reencryptContainer(containerFile, password, masterPassword, { scope: 'master', epoch: getKeyId() });

      const slash = item.path.lastIndexOf('/');
      const targetFolder = slash >= 0 ? item.path.slice(0, slash) : '';
      await uploadToModalApi({
        blob: encrypted.blob,
        filename: item.name,
        folder: targetFolder
      });

      setProtectTarget(null);
      await refreshAll();
      pushToast(
        'success',
        mode === 'protect'
          ? `Файл «${item.name}» защищён отдельным паролем.`
          : `Отдельный пароль с «${item.name}» снят.`
      );
    } catch (err) {
      setProtectTarget((prev) => prev && ({
        ...prev,
        busy: false,
        error: err instanceof Error ? err.message : 'Не удалось перешифровать файл.'
      }));
    }
  }, [protectTarget, masterPassword, refreshAll, pushToast]);

  // ---------- Загрузка файлов ----------
  const uploadOne = useCallback((entry, folder, options = {}) => {
    const id = `${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
    const xhrRef = { current: null };
    const abortedRef = { current: false };
    const chunkedMetaRef = { current: null };

    const relPath = entry.relPath && entry.relPath.includes('/')
      ? entry.relPath.slice(0, entry.relPath.lastIndexOf('/'))
      : '';

    const abortFn = () => {
      abortedRef.current = true;
      if (xhrRef.current) {
        try { xhrRef.current.abort(); } catch (_) { /* ignore */ }
      }
      const meta = chunkedMetaRef.current;
      if (meta) {
        chunkedMetaRef.current = null;
        const params = new URLSearchParams({
          file_id: id,
          filename: meta.vaultName,
          folder: meta.folder || '',
        });
        if (meta.relPath) params.set('rel_path', meta.relPath);
        authFetch(`/api/upload/abort?${params.toString()}`, { method: 'DELETE' }).catch(() => {});
      }
    };

    const record = {
      id,
      direction: 'upload',
      name: entry.file.name,
      size: entry.file.size,
      progress: 0,
      status: 'loading',
      xhrRef,
      abortedRef,
      abortFn
    };

    setUploads((prev) => [...prev, record]);

    const finish = (status, message) => {
      setUploads((prev) => prev.map((item) => (item.id === id ? { ...item, status, progress: status === 'done' ? 100 : item.progress } : item)));
      if (status === 'done') {
        setTimeout(() => setUploads((prev) => prev.filter((item) => item.id !== id)), 4000);
        refreshAll();
      } else if (status === 'error') {
        pushToast('error', message || `Не удалось загрузить ${entry.file.name}.`);
      }
    };

    const sendChunk = (chunk, index, total, payload, vaultName) => new Promise((resolve, reject) => {
      if (abortedRef.current) {
        reject(Object.assign(new Error('Загрузка отменена.'), { name: 'AbortError' }));
        return;
      }
      const form = new FormData();
      form.append('file', chunk, vaultName);
      form.append('file_id', id);
      form.append('chunk_index', String(index));
      form.append('total_chunks', String(total));
      form.append('total_size', String(payload.size));
      if (folder) form.append('folder', folder);
      if (relPath) form.append('rel_path', relPath);

      const xhr = new XMLHttpRequest();
      xhrRef.current = xhr;
      xhr.open('POST', '/api/upload/chunk');
      authHeaderValue('POST', '/api/upload/chunk').then((auth) => {
        if (abortedRef.current) {
          reject(Object.assign(new Error('Загрузка отменена.'), { name: 'AbortError' }));
          return;
        }
        xhr.setRequestHeader('Authorization', auth);
        xhr.upload.onprogress = (event) => {
          if (!event.lengthComputable) return;
          const loaded = index * CHUNK_SIZE + event.loaded;
          const percent = Math.min(99, Math.round((loaded / payload.size) * 100));
          setUploads((prev) => prev.map((item) => (item.id === id ? { ...item, progress: percent } : item)));
        };
        xhr.onload = () => {
          if (xhr.status >= 200 && xhr.status < 300) resolve();
          else {
            let detail = null;
            try { detail = JSON.parse(xhr.responseText || '{}').detail; } catch (_) { detail = null; }
            reject(new Error(detail || `Ошибка загрузки части (${xhr.status})`));
          }
        };
        xhr.onerror = () => reject(new Error('Сетевой сбой при загрузке.'));
        xhr.onabort = () => reject(Object.assign(new Error('Загрузка отменена.'), { name: 'AbortError' }));
        xhr.send(form);
      }).catch((err) => reject(err));
    });

    const run = async () => {
      try {
        // Файл шифруется в браузере: в хранилище уходит только контейнер.
        setUploads((prev) => prev.map((item) => (item.id === id ? { ...item, status: 'encrypting' } : item)));
        const customPw = options && options.customPassword ? options.customPassword : '';
        const scope = customPw ? 'file' : 'master';
        const payload = await encryptFile(entry.file, customPw || masterPassword, {
          originalName: entry.file.name,
          scope,
          epoch: scope === 'master' ? getKeyId() : null,
          isFolder: false
        });
        if (abortedRef.current) {
          throw Object.assign(new Error('Загрузка отменена.'), { name: 'AbortError' });
        }
        const vaultName = `${entry.file.name}.modalcloud`;
        setUploads((prev) => prev.map((item) => (item.id === id ? { ...item, status: 'loading', size: payload.size } : item)));

        if (payload.size <= CHUNK_SIZE) {
          const form = new FormData();
          form.append('file', payload, vaultName);
          if (folder) form.append('folder', folder);
          if (relPath) form.append('rel_path', relPath);

          await new Promise((resolve, reject) => {
            if (abortedRef.current) {
              reject(Object.assign(new Error('Загрузка отменена.'), { name: 'AbortError' }));
              return;
            }
            const xhr = new XMLHttpRequest();
            xhrRef.current = xhr;
            xhr.open('POST', '/api/upload');
            authHeaderValue('POST', '/api/upload').then((auth) => {
              if (abortedRef.current) {
                reject(Object.assign(new Error('Загрузка отменена.'), { name: 'AbortError' }));
                return;
              }
              xhr.setRequestHeader('Authorization', auth);
              xhr.upload.onprogress = (event) => {
                if (!event.lengthComputable) return;
                const total = payload.size || event.total || 1;
                const percent = Math.min(99, Math.round((event.loaded / total) * 100));
                setUploads((prev) => prev.map((item) => (item.id === id ? { ...item, progress: percent } : item)));
              };
              xhr.onload = () => (xhr.status >= 200 && xhr.status < 300
                ? resolve()
                : reject(new Error(`Ошибка сервера (${xhr.status})`)));
              xhr.onerror = () => reject(new Error('Сетевой сбой при загрузке.'));
              xhr.onabort = () => reject(Object.assign(new Error('Загрузка отменена.'), { name: 'AbortError' }));
              xhr.send(form);
            }).catch((err) => reject(err));
          });
          finish('done');
          return;
        }

        chunkedMetaRef.current = { vaultName, folder, relPath };
        const totalChunks = Math.ceil(payload.size / CHUNK_SIZE);
        for (let index = 0; index < totalChunks; index += 1) {
          if (abortedRef.current) {
            throw Object.assign(new Error('Загрузка отменена.'), { name: 'AbortError' });
          }
          const start = index * CHUNK_SIZE;
          const chunk = payload.slice(start, Math.min(start + CHUNK_SIZE, payload.size));
          // eslint-disable-next-line no-await-in-loop
          await sendChunk(chunk, index, totalChunks, payload, vaultName);
        }
        chunkedMetaRef.current = null;
        finish('done');
      } catch (err) {
        if (err.name === 'AbortError') {
          setUploads((prev) => prev.filter((item) => item.id !== id));
          return;
        }
        finish('error', err.message);
      }
    };

    run();
    return id;
  }, [refreshAll, pushToast, masterPassword]);

  const startUploads = useCallback(async (entries, folder, options = {}) => {
    if (!entries.length) return;
    const queue = [...entries];
    const batchControl = { cancelled: false };
    activeUploadBatchesRef.current.add(batchControl);
    let startedCount = 0;
    const workers = [];
    const worker = async () => {
      while (queue.length && !batchControl.cancelled) {
        const entry = queue.shift();
        startedCount += 1;
        // eslint-disable-next-line no-await-in-loop
        await new Promise((resolve) => {
          uploadOne(entry, folder, options);
          setTimeout(resolve, 60);
        });
      }
    };
    try {
      for (let i = 0; i < Math.min(MAX_PARALLEL, entries.length); i += 1) workers.push(worker());
      await Promise.all(workers);
      if (batchControl.cancelled) {
        pushToast('info', 'Загрузка в облако принудительно остановлена.');
      } else if (startedCount > 0) {
        pushToast('success', `Загружено файлов: ${startedCount}.`);
      }
    } finally {
      activeUploadBatchesRef.current.delete(batchControl);
    }
  }, [uploadOne, pushToast]);

  const cancelUpload = useCallback((upload) => {
    if (typeof upload.abortFn === 'function') {
      try { upload.abortFn(); } catch (_) { /* ignore */ }
    } else if (upload.xhrRef && upload.xhrRef.current) {
      try { upload.xhrRef.current.abort(); } catch (_) { /* ignore */ }
    }
    setUploads((prev) => prev.filter((item) => item.id !== upload.id));
  }, []);

  const stopAllTransfers = useCallback((clearAll = false) => {
    activeUploadBatchesRef.current.forEach((batch) => {
      batch.cancelled = true;
    });
    setUploads((prev) => {
      prev.forEach((item) => {
        if (item.status === 'loading' || item.status === 'encrypting' || item.status === 'decrypting') {
          if (typeof item.abortFn === 'function') {
            try { item.abortFn(); } catch (_) { /* ignore */ }
          } else if (item.xhrRef && item.xhrRef.current) {
            try { item.xhrRef.current.abort(); } catch (_) { /* ignore */ }
          }
        }
      });
      return clearAll ? [] : prev.filter((item) => item.status === 'done' || item.status === 'error');
    });
  }, []);

  const handleFilesSelected = useCallback((fileList) => {
    const entries = Array.from(fileList || []).map((file) => ({ file, relPath: file.name }));
    startUploads(entries, path);
  }, [startUploads, path]);

  const handleLockedFilesSelected = useCallback((fileList) => {
    const entries = Array.from(fileList || []).map((file) => ({ file, relPath: file.name }));
    if (!entries.length || !lockedUploadPw) return;
    const pw = lockedUploadPw;
    setLockedUploadOpen(false);
    setLockedUploadPw('');
    setLockedUploadPw2('');
    setLockedUploadError('');
    startUploads(entries, path, { customPassword: pw, scope: 'file' });
  }, [startUploads, path, lockedUploadPw]);

  const handleDrop = useCallback(async (event) => {
    event.preventDefault();
    setDraggingOver(false);
    setDropTargetFolder(null);
    const items = event.dataTransfer && event.dataTransfer.items;
    let entries = [];
    if (items && items.length) {
      entries = await collectDroppedFiles(items);
    } else if (event.dataTransfer && event.dataTransfer.files) {
      entries = Array.from(event.dataTransfer.files).map((file) => ({ file, relPath: file.name }));
    }
    if (!entries.length) {
      pushToast('error', 'Не удалось прочитать перетащенные объекты.');
      return;
    }
    await startUploads(entries, path);
  }, [path, startUploads, pushToast]);

  // ---------- Выделение ----------
  const allItems = useMemo(() => [
    ...folders.map((item) => ({ ...item, isFolder: true })),
    ...files.map((item) => ({ ...item, isFolder: false }))
  ], [folders, files]);

  const toggleSelect = useCallback((itemPath, event) => {
    setSelection((prev) => {
      if (event && event.shiftKey && prev.length) {
        const anchorIndex = allItems.findIndex((entry) => entry.path === prev[prev.length - 1]);
        const targetIndex = allItems.findIndex((entry) => entry.path === itemPath);
        if (anchorIndex >= 0 && targetIndex >= 0) {
          const [from, to] = anchorIndex < targetIndex ? [anchorIndex, targetIndex] : [targetIndex, anchorIndex];
          const range = allItems.slice(from, to + 1).map((entry) => entry.path);
          return Array.from(new Set([...prev, ...range]));
        }
      }
      if (event && (event.ctrlKey || event.metaKey)) {
        return prev.includes(itemPath)
          ? prev.filter((entry) => entry !== itemPath)
          : [...prev, itemPath];
      }
      return prev.includes(itemPath) && prev.length === 1 ? [] : [itemPath];
    });
  }, [allItems]);

  // ---------- Горячие клавиши ----------
  useEffect(() => {
    const handler = (event) => {
      const tag = (event.target && event.target.tagName) || '';
      const typing = tag === 'INPUT' || tag === 'TEXTAREA' || (event.target && event.target.isContentEditable);

      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'f') {
        event.preventDefault();
        if (searchInputRef.current) searchInputRef.current.focus();
        return;
      }
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'a' && !typing) {
        event.preventDefault();
        setSelection(allItems.map((item) => item.path));
        return;
      }
      if (typing) {
        if (event.key === 'Escape') {
          if (renaming) setRenaming(null);
          else if (moving) setMoving(null);
          else if (preview) setPreview(null);
        }
        return;
      }
      if (event.key === 'Escape') {
        setContextMenu(null);
        setSelection([]);
        setPreview(null);
        setMoving(null);
        setInfoItem(null);
        setSharing(null);
        return;
      }
      if (event.key === 'Delete' && selection.length) {
        event.preventDefault();
        trashItemsAction(selection);
        return;
      }
      if (event.key === 'F2' && selection.length === 1) {
        event.preventDefault();
        const item = allItems.find((entry) => entry.path === selection[0]);
        if (item) setRenaming({ item, value: item.name });
        return;
      }
      if (event.key === 'Enter' && cursor >= 0 && allItems[cursor]) {
        event.preventDefault();
        const item = allItems[cursor];
        if (item.isFolder) openFolder(item.path);
        else setPreview({ item, kind: 'auto' });
        return;
      }
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'c' && selection.length) {
        setClipboard([...selection]);
        pushToast('info', `Скопировано объектов: ${selection.length}.`);
        return;
      }
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'v' && clipboard.length) {
        trashItemsAction(selection);
        return;
      }
      if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
        event.preventDefault();
        setCursor((prev) => {
          const next = event.key === 'ArrowDown'
            ? Math.min(allItems.length - 1, prev + 1)
            : Math.max(0, prev - 1);
          return next;
        });
      }
    };

    window.addEventListener('keydown', handler);
    return () => window.removeEventListener('keydown', handler);
  }, [allItems, selection, cursor, renaming, moving, preview, clipboard, trashItemsAction, pushToast, openFolder]);

  // ---------- Превью ----------
  const [previewUrl, setPreviewUrl] = useState('');

  useEffect(() => {
    if (!preview) {
      if (previewUrlRef.current) {
        URL.revokeObjectURL(previewUrlRef.current);
        previewUrlRef.current = null;
      }
      setPreviewUrl('');
      return undefined;
    }
    let cancelled = false;
    let objectUrl = null;
    setPreview((prev) => ({ ...prev, meta: null, loading: true }));
    Promise.all([
      api(`/api/preview/${encodeURIComponent(preview.item.path)}?meta=1`),
      authFetch(`/api/preview/${encodeURIComponent(preview.item.path)}`)
    ])
      .then(async ([meta, response]) => {
        if (cancelled) return;
        setPreview((prev) => ({ ...prev, meta, loading: false }));
        if (!response.ok) return;
        const blob = await response.blob();
        if (cancelled) return;
        objectUrl = URL.createObjectURL(blob);
        previewUrlRef.current = objectUrl;
        setPreviewUrl(objectUrl);
      })
      .catch(() => {
        if (!cancelled) setPreview((prev) => ({ ...prev, meta: null, loading: false }));
      });
    return () => {
      cancelled = true;
      if (objectUrl) URL.revokeObjectURL(objectUrl);
    };
  }, [preview && preview.item ? preview.item.path : null]);

  const previewBody = () => {
    if (!preview) return null;
    if (preview.loading) {
      return <div className="mc-preview-loading"><LoaderCircle size={22} className="mc-spin"/> Загрузка…</div>;
    }
    const meta = preview.meta;
    if (!meta) {
      return <div className="mc-preview-empty">Не удалось получить метаданные файла.</div>;
    }
    if (meta.is_container) {
      const info = meta.container || {};
      const isFileScope = info.scope === 'file' || Boolean(preview.item && preview.item.locked);
      return (
        <div className="mc-preview-empty">
          <FileLock2 size={34}/>
          <p>Зашифрованный контейнер: {info.originalName || meta.name}</p>
          <div className="mc-sub">
            {info.cipher || 'AES-256-GCM'} · {info.kdf || 'PBKDF2-SHA-256'} · исходный размер {formatBytes(info.originalSize ?? 0)}
          </div>
          <div className="mc-sub">
            Защита: {isFileScope ? 'отдельный пароль файла' : 'мастер-пароль хранилища'}
          </div>
          <button
            type="button"
            className="mc-btn primary"
            onClick={() => setDecryptTarget({ item: preview.item, password: isFileScope ? '' : masterPassword })}
          >
            <FileLock2 size={14}/> Расшифровать и сохранить
          </button>
        </div>
      );
    }
    if (meta.mime && meta.mime.startsWith('image/')) {
      return <img className="mc-preview-image" src={previewUrl} alt={meta.name} />;
    }
    if (meta.mime === 'application/pdf') {
      return <iframe className="mc-preview-frame" src={previewUrl} title={meta.name} />;
    }
    if (meta.mime && meta.mime.startsWith('video/')) {
      return <video className="mc-preview-video" src={previewUrl} controls />;
    }
    if (meta.mime && meta.mime.startsWith('audio/')) {
      return <audio className="mc-preview-audio" src={previewUrl} controls />;
    }
    if (meta.is_text) {
      return <pre className="mc-preview-text">{meta.text || '(пусто)'}</pre>;
    }
    return (
      <div className="mc-preview-empty">
        <FileIcon size={34} />
        <p>Предпросмотр для этого типа файла недоступен.</p>
      </div>
    );
  };

  // ---------- Отрисовка списка ----------
  const renderThumb = (item) => {
    if (!item.isFolder && isImageFile(item)) {
      return <AuthThumb path={item.path} name={item.name}/>;
    }
    const Icon = item.isFolder ? FolderIcon : iconForFile(item.ext);
    return (
      <div className={`mc-thumb mc-thumb-icon ${item.isFolder ? 'is-folder' : ''}`}>
        <Icon size={24} />
      </div>
    );
  };

  const listRow = (item) => {
    const isSelected = selection.includes(item.path);
    const isStarred = starredPaths.includes(item.path);
    const isRenaming = renaming && renaming.item.path === item.path;
    return (
      <div
        key={item.path}
        className={`mc-row ${isSelected ? 'selected' : ''} ${dropTargetFolder === item.path ? 'drop-target' : ''}`}
        onClick={(event) => toggleSelect(item.path, event)}
        onDoubleClick={() => (item.isFolder ? openFolder(item.path) : setPreview({ item, kind: 'auto' }))}
        onContextMenu={(event) => {
          event.preventDefault();
          if (!isSelected) setSelection([item.path]);
          setContextMenu({ x: event.clientX, y: event.clientY, item });
        }}
        onDragOver={(event) => {
          if (!item.isFolder) return;
          event.preventDefault();
          setDropTargetFolder(item.path);
        }}
        onDragLeave={() => setDropTargetFolder(null)}
        onDrop={async (event) => {
          if (!item.isFolder) return;
          event.preventDefault();
          event.stopPropagation();
          setDropTargetFolder(null);
          const entries = await collectDroppedFiles(event.dataTransfer.items);
          if (entries.length) await startUploads(entries, item.path);
        }}
      >
        <input
          type="checkbox"
          className="mc-checkbox"
          checked={isSelected}
          onClick={(event) => event.stopPropagation()}
          onChange={(event) => toggleSelect(item.path, event)}
        />
        <div className="mc-cell-name">
          {renderThumb(item)}
          {isRenaming ? (
            <input
              ref={renameInputRef}
              className="mc-rename-input"
              defaultValue={renaming.value}
              onClick={(event) => event.stopPropagation()}
              onBlur={submitRename}
              onKeyDown={(event) => {
                if (event.key === 'Enter') submitRename();
                if (event.key === 'Escape') setRenaming(null);
              }}
            />
          ) : (
            <>
              <span className="mc-name" title={item.path}>{item.name}</span>
              {!item.isFolder && item.locked ? (
                <span className="mc-lock-badge" title="Защищён отдельным паролем"><LockKeyhole size={11}/> Пароль</span>
              ) : null}
            </>
          )}
        </div>
        <div className="mc-cell-size">{item.isFolder ? `${item.count} об.` : formatBytes(item.size)}</div>
        <div className="mc-cell-date">{formatDate(item.modified)}</div>
        <button
          type="button"
          className={`mc-icon-btn ${isStarred ? 'active' : ''}`}
          title={isStarred ? 'Убрать из избранного' : 'В избранное'}
          onClick={(event) => { event.stopPropagation(); toggleStar(item); }}
        >
          <Star size={15} fill={isStarred ? 'currentColor' : 'none'} />
        </button>
        <button
          type="button"
          className="mc-icon-btn"
          title="Действия"
          onClick={(event) => {
            event.stopPropagation();
            setContextMenu({ x: event.clientX, y: event.clientY, item });
          }}
        >
          <MoreVertical size={15} />
        </button>
      </div>
    );
  };

  const gridCard = (item) => {
    const isSelected = selection.includes(item.path);
    const isStarred = starredPaths.includes(item.path);
    return (
      <div
        key={item.path}
        className={`mc-card ${isSelected ? 'selected' : ''} ${dropTargetFolder === item.path ? 'drop-target' : ''}`}
        onClick={(event) => toggleSelect(item.path, event)}
        onDoubleClick={() => (item.isFolder ? openFolder(item.path) : setPreview({ item, kind: 'auto' }))}
        onContextMenu={(event) => {
          event.preventDefault();
          if (!isSelected) setSelection([item.path]);
          setContextMenu({ x: event.clientX, y: event.clientY, item });
        }}
      >
        <div className="mc-card-preview">{renderThumb(item)}</div>
        <div className="mc-card-title" title={item.path}>{item.name}</div>
        <div className="mc-card-meta">
          <span>
            {item.isFolder ? `${item.count} об.` : formatBytes(item.size)}
            {!item.isFolder && item.locked ? (
              <span className="mc-lock-badge" title="Защищён отдельным паролем"><LockKeyhole size={10}/></span>
            ) : null}
          </span>
          <button
            type="button"
            className={`mc-icon-btn ${isStarred ? 'active' : ''}`}
            onClick={(event) => { event.stopPropagation(); toggleStar(item); }}
          >
            <Star size={13} fill={isStarred ? 'currentColor' : 'none'} />
          </button>
        </div>
      </div>
    );
  };

  const currentItems = section === 'files' ? allItems : [];

  // ---------- Контент по разделам ----------
  const renderFilesArea = () => {
    if (section === 'trash') {
      if (!trashItems.length) {
        return <div className="mc-empty"><Trash2 size={34} /><p>Корзина пуста.</p></div>;
      }
      return (
        <div className="mc-trash-list">
          <div className="mc-trash-actions">
            <button type="button" className="mc-btn danger" onClick={() => purgeTrash(null)}>
              <Trash2 size={14}/> Очистить корзину
            </button>
          </div>
          {trashItems.map((item) => (
            <div className="mc-row" key={item.id}>
              <div className="mc-cell-name">
                <div className="mc-thumb mc-thumb-icon"><Trash2 size={22} /></div>
                <div>
                  <div className="mc-name">{item.name}</div>
                  <div className="mc-sub">из «{item.original_path}»</div>
                </div>
              </div>
              <div className="mc-cell-size">{formatBytes(item.size)}</div>
              <div className="mc-cell-date">{formatDate(item.deleted_at)}</div>
              <div />
              <button type="button" className="mc-icon-btn" title="Восстановить" onClick={() => restoreFromTrash(item.id)}>
                <RefreshCw size={15}/>
              </button>
              <button type="button" className="mc-icon-btn danger" title="Удалить навсегда" onClick={() => purgeTrash(item.id)}>
                <Trash2 size={15}/>
              </button>
            </div>
          ))}
        </div>
      );
    }

    if (section === 'starred') {
      const items = starredPaths.map((itemPath) => {
        const name = itemPath.split('/').pop();
        const isFolder = allFolders.some((folder) => itemPath === folder || itemPath.startsWith(`${folder}/`));
        return { path: itemPath, name, isFolder, size: 0, modified: 0, ext: '' };
      });
      if (!items.length) {
        return <div className="mc-empty"><Star size={34} /><p>В избранном пока пусто. Отмечайте объекты звездой.</p></div>;
      }
      return (
        <div className="mc-list">
          {items.map((item) => (
            <div
              key={item.path}
              className="mc-row"
              onDoubleClick={() => (item.isFolder ? openFolder(item.path) : setPreview({ item, kind: 'auto' }))}
            >
              <div className="mc-cell-name">
                <div className="mc-thumb mc-thumb-icon"><FolderIcon size={22}/></div>
                <span className="mc-name">{item.name}</span>
              </div>
              <div className="mc-cell-size" />
              <div className="mc-cell-date" />
              <div />
              <div />
              <div />
            </div>
          ))}
        </div>
      );
    }

    if (section === 'recent') {
      if (!activity.length) {
        return <div className="mc-empty"><Clock size={34} /><p>Активность пока пуста.</p></div>;
      }
      return (
        <div className="mc-list">
          {activity.map((event, index) => (
            <div className="mc-row" key={`${event.ts}_${index}`}>
              <div className="mc-cell-name">
                <div className="mc-thumb mc-thumb-icon"><Clock size={20}/></div>
                <div>
                  <div className="mc-name">{event.text}</div>
                  {event.path ? <div className="mc-sub">{event.path}</div> : null}
                </div>
              </div>
              <div className="mc-cell-size" />
              <div className="mc-cell-date">{formatDate(event.ts)}</div>
              <div />
              <div />
              <div />
            </div>
          ))}
        </div>
      );
    }

    if (section === 'search') {
      if (!searchResults.length) {
        return <div className="mc-empty"><Search size={34} /><p>Ничего не найдено по запросу «{searchQuery}».</p></div>;
      }
      return (
        <div className="mc-list">
          {searchResults.map((item) => (
            <div
              key={item.path}
              className="mc-row"
              onDoubleClick={() => (item.is_folder ? openFolder(item.path) : setPreview({ item, kind: 'auto' }))}
            >
              <div className="mc-cell-name">
                <div className="mc-thumb mc-thumb-icon">{item.is_folder ? <FolderIcon size={22}/> : <FileIcon size={22}/>}</div>
                <div>
                  <div className="mc-name">{item.name}</div>
                  <div className="mc-sub">{item.path}</div>
                </div>
              </div>
              <div className="mc-cell-size">{item.is_folder ? 'папка' : formatBytes(item.size)}</div>
              <div className="mc-cell-date">{formatDate(item.modified)}</div>
              <div />
              <div />
              <div />
            </div>
          ))}
        </div>
      );
    }

    if (loading) {
      return <div className="mc-empty"><LoaderCircle size={30} className="mc-spin"/><p>Загрузка…</p></div>;
    }
    if (error) {
      return (
        <div className="mc-empty">
          <AlertCircle size={34}/>
          <p>{error}</p>
          <button type="button" className="mc-btn" onClick={() => loadFiles(path)}><RefreshCw size={14}/> Повторить</button>
        </div>
      );
    }
    if (!currentItems.length) {
      return (
        <div className="mc-empty">
          <FolderOpen size={34}/>
          <p>Папка пуста</p>
          <button type="button" className="mc-btn" onClick={() => fileInputRef.current && fileInputRef.current.click()}>
            <Upload size={14}/> Загрузить файл
          </button>
        </div>
      );
    }

    return (
      <div className={layout === 'grid' ? 'mc-grid' : 'mc-list'}>
        {layout === 'grid' ? currentItems.map(gridCard) : currentItems.map(listRow)}
      </div>
    );
  };

  const sectionTitle = {
    files: 'Мой диск',
    starred: 'Избранное',
    trash: 'Корзина',
    recent: 'Недавние',
    search: `Результаты поиска: ${searchResults.length}`
  }[section] || 'Мой диск';

  const quotaPercent = stats ? Math.min(100, stats.percent || 0) : 0;

  return (
    <div
      className={`mc-root ${draggingOver ? 'dragging' : ''}`}
      onDragOver={(event) => { event.preventDefault(); setDraggingOver(true); }}
      onDragLeave={(event) => {
        if (event.currentTarget === event.target) setDraggingOver(false);
      }}
      onDrop={handleDrop}
    >
      <aside className="mc-sidebar">
        <div className="mc-brand">
          <span className="mc-brand-mark"><Cloud size={18}/></span>
          <span>modal<strong>cloud</strong></span>
        </div>

        <nav className="mc-nav">
          <button type="button" className={`mc-nav-item ${section === 'files' ? 'active' : ''}`} onClick={() => { setSection('files'); setSearchQuery(''); openFolder(''); }}>
            <Home size={15}/> Мой диск
          </button>
          <button type="button" className={`mc-nav-item ${section === 'starred' ? 'active' : ''}`} onClick={() => { setSection('starred'); setSearchQuery(''); }}>
            <Star size={15}/> Избранное
          </button>
          <button type="button" className={`mc-nav-item ${section === 'trash' ? 'active' : ''}`} onClick={() => { setSection('trash'); setSearchQuery(''); }}>
            <Trash2 size={15}/> Корзина
          </button>
          <button type="button" className={`mc-nav-item ${section === 'recent' ? 'active' : ''}`} onClick={() => { setSection('recent'); setSearchQuery(''); }}>
            <Clock size={15}/> Недавние
          </button>
        </nav>

        <div className="mc-sidebar-label">Папки</div>
        <div className="mc-tree">
          {tree.length ? renderTree(tree) : <div className="mc-tree-empty">Пока нет папок</div>}
        </div>

        <div className="mc-quota">
          <div className="mc-quota-head">
            <HardDrive size={14}/>
            <span>Хранилище</span>
            <strong>{stats ? `${quotaPercent.toFixed(0)}%` : '—'}</strong>
          </div>
          <div className="mc-quota-bar"><span style={{ width: `${quotaPercent}%` }}/></div>
          <div className="mc-quota-note">
            {stats
              ? `${formatBytes(stats.used_bytes)} из ${formatBytes(stats.quota_bytes)}`
              : 'Считаем объём…'}
          </div>
        </div>
      </aside>

      <main className="mc-main">
        <header className="mc-topbar">
          <div className="mc-search">
            <Search size={16}/>
            <input
              ref={searchInputRef}
              value={searchQuery}
              placeholder="Поиск по имени файла или папки…"
              onChange={(event) => setSearchQuery(event.target.value)}
            />
            {searchQuery ? (
              <button type="button" className="mc-icon-btn" onClick={() => { setSearchQuery(''); setSection('files'); }}>
                <X size={14}/>
              </button>
            ) : null}
          </div>
          <button type="button" className="mc-btn primary" onClick={() => fileInputRef.current && fileInputRef.current.click()}>
            <Upload size={15}/> Загрузить
          </button>
          <button
            type="button"
            className="mc-btn small"
            onClick={() => { setLockedUploadError(''); setLockedUploadOpen(true); }}
            title="Загрузить файлы на Modal под отдельным паролем (дерево видно, доступ только по паролю)"
          >
            <LockKeyhole size={13}/> Под паролем
          </button>
          <button
            type="button"
            className="mc-btn small"
            onClick={() => setSyncOpen(true)}
            title="Отправить в облако только новые и изменённые файлы локальной папки (папка запоминается)"
          >
            <FolderInput size={13}/> Синхронизировать папку
          </button>
          <button
            type="button"
            className="mc-btn small"
            onClick={() => setGdriveState({ open: true, tab: 'drive', exportItem: null })}
            title="Прямой перенос Google Drive <-> Modal без трафика через ваш ПК"
          >
            <Cloud size={13}/> Google Drive
          </button>
          {onChangeMasterPassword ? (
            <button type="button" className="mc-btn small" onClick={() => { setRekeyMode('change'); setRekeyError(''); setRekeyOpen(true); }} title="Сменить мастер-пароль">
              <KeyRound size={13}/> Сменить пароль
            </button>
          ) : null}
          {onLock ? (
            <button type="button" className="mc-btn small" onClick={onLock} title="Выйти из хранилища">
              <LockKeyhole size={13}/> Выйти
            </button>
          ) : null}
          <input
            ref={fileInputRef}
            type="file"
            multiple
            hidden
            onChange={(event) => { handleFilesSelected(event.target.files); event.target.value = ''; }}
          />
          <input
            ref={lockedFileInputRef}
            type="file"
            multiple
            hidden
            onChange={(event) => { handleLockedFilesSelected(event.target.files); event.target.value = ''; }}
          />
        </header>

        {migrationPending && onResumeMigration ? (
          <div className="mc-notice">
            <AlertCircle size={15}/>
            <span>Перешифровка хранилища на новый мастер-пароль не завершена — часть файлов осталась в прежней эпохе ключа.</span>
            <button type="button" className="mc-btn small" onClick={() => { setRekeyMode('resume'); setRekeyError(''); setRekeyOpen(true); }}>
              Продолжить
            </button>
          </div>
        ) : null}

        <div className="mc-toolbar">
          <h1 className="mc-title">{sectionTitle}</h1>
          <div className="mc-crumbs">
            {breadcrumbs.map((crumb, index) => (
              <span key={crumb.path || 'root'}>
                {index > 0 ? <ChevronRight size={13}/> : null}
                <button type="button" onClick={() => openFolder(crumb.path)}>{crumb.name}</button>
              </span>
            ))}
          </div>
          <div className="mc-toolbar-right">
            {selection.length ? (
              <div className="mc-selection-bar">
                <span>Выбрано: {selection.length}</span>
                <button type="button" className="mc-btn small" onClick={() => downloadBundle(selection)}>
                  <Download size={13}/> Скачать ZIP
                </button>
                <button type="button" className="mc-btn small" onClick={async () => { await loadAllFolders(); setMoving({ paths: selection }); }}>
                  <FolderInput size={13}/> Переместить
                </button>
                <button type="button" className="mc-btn small" onClick={() => trashItemsAction(selection)}>
                  <Trash2 size={13}/> В корзину
                </button>
                <button type="button" className="mc-btn small danger" onClick={() => deleteItems(selection)}>
                  Удалить
                </button>
                <button type="button" className="mc-icon-btn" onClick={() => setSelection([])}><X size={14}/></button>
              </div>
            ) : (
              <>
                <select
                  className="mc-select"
                  value={sort}
                  onChange={(event) => setSort(event.target.value)}
                  title="Сортировка"
                >
                  <option value="name">По имени</option>
                  <option value="size">По размеру</option>
                  <option value="modified">По дате</option>
                </select>
                <button
                  type="button"
                  className="mc-icon-btn"
                  title={order === 'asc' ? 'По возрастанию' : 'По убыванию'}
                  onClick={() => setOrder(order === 'asc' ? 'desc' : 'asc')}
                >
                  {order === 'asc' ? <ArrowUp size={15}/> : <ArrowDown size={15}/>}
                </button>
                <button type="button" className="mc-btn small" onClick={() => setNewFolderOpen(true)}>
                  <FolderPlus size={13}/> Создать папку
                </button>
                <div className="mc-view-toggle">
                  <button type="button" className={layout === 'list' ? 'active' : ''} onClick={() => setLayout('list')} title="Список"><LayoutList size={15}/></button>
                  <button type="button" className={layout === 'grid' ? 'active' : ''} onClick={() => setLayout('grid')} title="Сетка"><LayoutGrid size={15}/></button>
                </div>
                <button type="button" className="mc-icon-btn" title="Обновить" onClick={refreshAll}><RefreshCw size={15}/></button>
              </>
            )}
          </div>
        </div>

        <section className="mc-content">{renderFilesArea()}</section>
      </main>

      {uploads.length ? (
        <div className="mc-upload-panel">
          <div className="mc-upload-head">
            <span>
              {uploads.some((u) => u.direction === 'download') && uploads.some((u) => u.direction !== 'download')
                ? 'Передача файлов'
                : uploads.some((u) => u.direction === 'download')
                  ? 'Скачивание из облака'
                  : 'Загрузка в облако'}
            </span>
            <div className="mc-upload-head-actions">
              {uploads.some((u) => u.status === 'loading' || u.status === 'encrypting' || u.status === 'decrypting') ? (
                <button
                  type="button"
                  className="mc-upload-stop-all"
                  title="Принудительно остановить все активные передачи"
                  onClick={() => stopAllTransfers(false)}
                >
                  <Square size={11}/> Остановить все
                </button>
              ) : null}
              <button
                type="button"
                className="mc-icon-btn"
                title="Остановить и закрыть"
                onClick={() => stopAllTransfers(true)}
              >
                <X size={14}/>
              </button>
            </div>
          </div>
          {uploads.map((upload) => (
            <div className="mc-upload-row" key={upload.id}>
              <div className="mc-upload-name" title={upload.name}>
                <span className="mc-upload-dir" title={upload.direction === 'download' ? 'Из облака' : 'В облако'}>
                  {upload.direction === 'download' ? <Download size={12}/> : <Upload size={12}/>}
                </span>
                <span>{upload.name}</span>
              </div>
              <div className="mc-upload-bar"><span style={{ width: `${upload.progress}%` }}/></div>
              <div className="mc-upload-status">
                {upload.status === 'done'
                  ? <Check size={14}/>
                  : upload.status === 'error'
                    ? <AlertCircle size={14}/>
                    : upload.status === 'encrypting'
                      ? 'шифр…'
                      : upload.status === 'decrypting'
                        ? 'расш…'
                        : `${upload.progress}%`}
              </div>
              <button
                type="button"
                className="mc-icon-btn"
                title="Принудительно остановить"
                onClick={() => cancelUpload(upload)}
              >
                <X size={13}/>
              </button>
            </div>
          ))}
        </div>
      ) : null}

      {contextMenu ? (
        <div
          className="mc-context-menu"
          style={{ left: Math.min(contextMenu.x, window.innerWidth - 230), top: Math.min(contextMenu.y, window.innerHeight - 300) }}
          onMouseLeave={() => setContextMenu(null)}
        >
          <button type="button" onClick={() => {
            const item = contextMenu.item;
            setContextMenu(null);
            if (item.isFolder) openFolder(item.path);
            else setPreview({ item, kind: 'auto' });
          }}><Eye size={14}/> Открыть</button>
          <button type="button" onClick={() => { downloadItem(contextMenu.item); setContextMenu(null); }}><Download size={14}/> Скачать контейнер</button>
          <button type="button" onClick={() => { setDecryptTarget({ item: contextMenu.item, password: contextMenu.item.locked ? '' : masterPassword }); setContextMenu(null); }}><FileLock2 size={14}/> Расшифровать и сохранить</button>
          {!contextMenu.item.isFolder ? (
            <button type="button" onClick={() => {
              setGdriveState({ open: true, tab: 'export', exportItem: contextMenu.item });
              setContextMenu(null);
            }}><Cloud size={14}/> Отправить в Google Drive</button>
          ) : null}
          {!contextMenu.item.isFolder ? (
            contextMenu.item.locked ? (
              <button type="button" onClick={() => {
                setProtectTarget({ item: contextMenu.item, mode: 'unprotect', password: '', password2: '', busy: false, error: '' });
                setContextMenu(null);
              }}><KeyRound size={14}/> Снять отдельный пароль</button>
            ) : (
              <button type="button" onClick={() => {
                setProtectTarget({ item: contextMenu.item, mode: 'protect', password: '', password2: '', busy: false, error: '' });
                setContextMenu(null);
              }}><LockKeyhole size={14}/> Защитить паролем</button>
            )
          ) : null}
          <button type="button" onClick={() => { setRenaming({ item: contextMenu.item, value: contextMenu.item.name }); setContextMenu(null); }}><Pencil size={14}/> Переименовать</button>
          <button type="button" onClick={async () => {
            const item = contextMenu.item;
            setContextMenu(null);
            await loadAllFolders();
            setMoving({ paths: [item.path] });
          }}><FolderInput size={14}/> Переместить</button>
          <button type="button" onClick={() => { toggleStar(contextMenu.item); setContextMenu(null); }}><Star size={14}/> В избранное</button>
          <button type="button" onClick={() => { setSharing({ item: contextMenu.item, password: '' }); setContextMenu(null); }}><Share2 size={14}/> Создать ссылку</button>
          <button type="button" onClick={() => { setInfoItem(contextMenu.item); setContextMenu(null); }}><Info size={14}/> Свойства</button>
          <div className="mc-context-sep"/>
          <button type="button" onClick={() => { trashItemsAction([contextMenu.item.path]); setContextMenu(null); }}><Trash2 size={14}/> В корзину</button>
          <button type="button" className="danger" onClick={() => { deleteItems([contextMenu.item.path]); setContextMenu(null); }}><Trash2 size={14}/> Удалить</button>
        </div>
      ) : null}

      {preview ? (
        <div className="mc-modal-backdrop" onClick={() => setPreview(null)}>
          <div className="mc-modal mc-modal-preview" onClick={(event) => event.stopPropagation()}>
            <div className="mc-modal-head">
              <div>
                <strong>{preview.item.name}</strong>
                {preview.meta ? <span className="mc-sub">{formatBytes(preview.meta.size)} · {preview.meta.mime}</span> : null}
              </div>
              <div className="mc-modal-actions">
                <button type="button" className="mc-btn small" onClick={() => downloadItem(preview.item)}><Download size={13}/> Скачать</button>
                <a className="mc-btn small" href={previewUrl} target="_blank" rel="noreferrer">Открыть в новой вкладке</a>
                <button type="button" className="mc-icon-btn" onClick={() => setPreview(null)}><X size={16}/></button>
              </div>
            </div>
            <div className="mc-preview-body">{previewBody()}</div>
          </div>
        </div>
      ) : null}

      {moving ? (
        <div className="mc-modal-backdrop" onClick={() => setMoving(null)}>
          <div className="mc-modal" onClick={(event) => event.stopPropagation()}>
            <div className="mc-modal-head">
              <strong>Переместить в папку</strong>
              <button type="button" className="mc-icon-btn" onClick={() => setMoving(null)}><X size={16}/></button>
            </div>
            <div className="mc-modal-body">
              <button type="button" className="mc-folder-option" onClick={() => submitMove('')}>
                <HardDrive size={15}/> Корень хранилища
              </button>
              {allFolders.map((folder) => (
                <button type="button" className="mc-folder-option" key={folder} onClick={() => submitMove(folder)}>
                  <FolderIcon size={15}/> {folder}
                </button>
              ))}
            </div>
          </div>
        </div>
      ) : null}

      {infoItem ? (
        <div className="mc-modal-backdrop" onClick={() => setInfoItem(null)}>
          <div className="mc-modal" onClick={(event) => event.stopPropagation()}>
            <div className="mc-modal-head">
              <strong>Свойства</strong>
              <button type="button" className="mc-icon-btn" onClick={() => setInfoItem(null)}><X size={16}/></button>
            </div>
            <div className="mc-modal-body">
              <dl className="mc-props">
                <dt>Имя</dt><dd>{infoItem.name}</dd>
                <dt>Путь</dt><dd>{infoItem.path}</dd>
                <dt>Размер</dt><dd>{infoItem.isFolder ? 'папка' : formatBytes(infoItem.size)}</dd>
                <dt>Изменён</dt><dd>{formatDate(infoItem.modified)}</dd>
                {infoItem.mime ? <><dt>Тип</dt><dd>{infoItem.mime}</dd></> : null}
              </dl>
              <button type="button" className="mc-btn" onClick={() => { setSharing({ item: infoItem, password: '' }); setInfoItem(null); }}>
                <Link2 size={14}/> Создать ссылку
              </button>
            </div>
          </div>
        </div>
      ) : null}

      {sharing ? (
        <div className="mc-modal-backdrop" onClick={() => setSharing(null)}>
          <div className="mc-modal" onClick={(event) => event.stopPropagation()}>
            <div className="mc-modal-head">
              <strong>Публичная ссылка</strong>
              <button type="button" className="mc-icon-btn" onClick={() => setSharing(null)}><X size={16}/></button>
            </div>
            <div className="mc-modal-body">
              <p className="mc-sub">Ссылка на «{sharing.item.name}». Пароль — необязательно.</p>
              <input
                className="mc-input"
                type="password"
                placeholder="Пароль (необязательно)"
                value={sharing.password}
                onChange={(event) => setSharing({ ...sharing, password: event.target.value })}
              />
              <button type="button" className="mc-btn primary" onClick={() => createShare(sharing.item, sharing.password)}>
                <Copy size={14}/> Создать и скопировать
              </button>
            </div>
          </div>
        </div>
      ) : null}

      {decryptTarget ? (
        <div className="mc-modal-backdrop" onClick={() => setDecryptTarget(null)}>
          <div className="mc-modal" onClick={(event) => event.stopPropagation()}>
            <div className="mc-modal-head">
              <strong>Расшифровать контейнер</strong>
              <button type="button" className="mc-icon-btn" onClick={() => setDecryptTarget(null)}><X size={16}/></button>
            </div>
            <div className="mc-modal-body">
              <p className="mc-sub">
                «{decryptTarget.item.name}» — расшифровка выполняется в браузере.
                {decryptTarget.item.locked ? ' Файл защищён отдельным паролем.' : ''}
              </p>
              <input
                className="mc-input"
                type="password"
                placeholder={decryptTarget.item.locked ? 'Отдельный пароль файла' : 'Пароль контейнера'}
                value={decryptTarget.password}
                onChange={(event) => setDecryptTarget({ ...decryptTarget, password: event.target.value })}
                onKeyDown={(event) => {
                  if (event.key === 'Enter') decryptAndDownload(decryptTarget.item, decryptTarget.password);
                }}
                autoFocus
              />
              <button type="button" className="mc-btn primary" onClick={() => decryptAndDownload(decryptTarget.item, decryptTarget.password)}>
                <FileLock2 size={14}/> Расшифровать и сохранить
              </button>
            </div>
          </div>
        </div>
      ) : null}

      {lockedUploadOpen ? (
        <div className="mc-modal-backdrop" onClick={() => setLockedUploadOpen(false)}>
          <div className="mc-modal" onClick={(event) => event.stopPropagation()}>
            <div className="mc-modal-head">
              <strong>Загрузка под отдельным паролем</strong>
              <button type="button" className="mc-icon-btn" onClick={() => setLockedUploadOpen(false)}><X size={16}/></button>
            </div>
            <div className="mc-modal-body">
              <p className="mc-sub">
                Файлы будут зашифрованы этим паролем в браузере и загружены на Modal. Имена останутся видны в дереве, но содержимое откроется только по этому паролю.
              </p>
              <input
                className="mc-input"
                type="password"
                placeholder="Пароль для файлов"
                value={lockedUploadPw}
                onChange={(event) => setLockedUploadPw(event.target.value)}
                autoFocus
              />
              <input
                className="mc-input"
                type="password"
                placeholder="Повторите пароль"
                value={lockedUploadPw2}
                onChange={(event) => setLockedUploadPw2(event.target.value)}
              />
              {lockedUploadError ? <p className="mc-error">{lockedUploadError}</p> : null}
              <button
                type="button"
                className="mc-btn primary"
                onClick={() => {
                  if (!lockedUploadPw) {
                    setLockedUploadError('Введите пароль для шифрования.');
                    return;
                  }
                  if (lockedUploadPw !== lockedUploadPw2) {
                    setLockedUploadError('Пароли не совпадают.');
                    return;
                  }
                  setLockedUploadError('');
                  if (lockedFileInputRef.current) lockedFileInputRef.current.click();
                }}
              >
                <LockKeyhole size={14}/> Выбрать файлы и загрузить
              </button>
            </div>
          </div>
        </div>
      ) : null}

      {protectTarget ? (
        <div className="mc-modal-backdrop" onClick={() => { if (!protectTarget.busy) setProtectTarget(null); }}>
          <div className="mc-modal" onClick={(event) => event.stopPropagation()}>
            <div className="mc-modal-head">
              <strong>{protectTarget.mode === 'protect' ? 'Защитить файл паролем' : 'Снять отдельный пароль'}</strong>
              <button type="button" className="mc-icon-btn" onClick={() => setProtectTarget(null)} disabled={protectTarget.busy}><X size={16}/></button>
            </div>
            <div className="mc-modal-body">
              <p className="mc-sub">
                {protectTarget.mode === 'protect'
                  ? `Файл «${protectTarget.item.name}» будет перешифрован отдельным паролем в браузере.`
                  : `Введите отдельный пароль для «${protectTarget.item.name}», чтобы перевести файл обратно под мастер-пароль.`}
              </p>
              <input
                className="mc-input"
                type="password"
                placeholder={protectTarget.mode === 'protect' ? 'Новый пароль для файла' : 'Текущий пароль файла'}
                value={protectTarget.password}
                onChange={(event) => setProtectTarget({ ...protectTarget, password: event.target.value })}
                autoFocus
              />
              {protectTarget.mode === 'protect' ? (
                <input
                  className="mc-input"
                  type="password"
                  placeholder="Повторите пароль"
                  value={protectTarget.password2}
                  onChange={(event) => setProtectTarget({ ...protectTarget, password2: event.target.value })}
                />
              ) : null}
              {protectTarget.error ? <p className="mc-error">{protectTarget.error}</p> : null}
              <button type="button" className="mc-btn primary" onClick={submitProtectAction} disabled={protectTarget.busy}>
                {protectTarget.busy ? <LoaderCircle size={14} className="mc-spin"/> : <LockKeyhole size={14}/>}
                {protectTarget.mode === 'protect' ? 'Защитить паролем' : 'Перевести под мастер-пароль'}
              </button>
            </div>
          </div>
        </div>
      ) : null}

      {rekeyOpen ? (
        <div className="mc-modal-backdrop" onClick={() => { if (!rekeyBusy) setRekeyOpen(false); }}>
          <div className="mc-modal" onClick={(event) => event.stopPropagation()}>
            <div className="mc-modal-head">
              <strong>{rekeyMode === 'change' ? 'Смена мастер-пароля' : 'Продолжение перешифровки'}</strong>
              <button type="button" className="mc-icon-btn" onClick={() => setRekeyOpen(false)} disabled={rekeyBusy}><X size={16}/></button>
            </div>
            <div className="mc-modal-body">
              {rekeyMode === 'change' ? (
                <>
                  <p className="mc-sub">Новый пароль меняет ключ на сервере и перешифровывает хранилище прямо в браузере. Сервер файлы не расшифровывает.</p>
                  <input
                    className="mc-input"
                    type="password"
                    placeholder="Новый мастер-пароль"
                    value={rekeyPassword}
                    onChange={(event) => setRekeyPassword(event.target.value)}
                    autoFocus
                  />
                  <input
                    className="mc-input"
                    type="password"
                    placeholder="Повторите новый пароль"
                    value={rekeyPassword2}
                    onChange={(event) => setRekeyPassword2(event.target.value)}
                  />
                </>
              ) : (
                <>
                  <p className="mc-sub">Укажите прежний мастер-пароль — он нужен, чтобы расшифровать оставшиеся файлы и перешифровать их заново.</p>
                  <input
                    className="mc-input"
                    type="password"
                    placeholder="Прежний мастер-пароль"
                    value={rekeyOldPassword}
                    onChange={(event) => setRekeyOldPassword(event.target.value)}
                    autoFocus
                  />
                </>
              )}
              {rekeyProgress ? (
                <div className="mc-progress-row">
                  <div className="mc-quota-bar"><span style={{ width: `${rekeyProgress.percent || 0}%` }}/></div>
                  <span className="mc-sub">{rekeyProgress.label || 'Обработка…'}</span>
                </div>
              ) : null}
              {rekeyError ? <p className="mc-error">{rekeyError}</p> : null}
              <button type="button" className="mc-btn primary" onClick={submitRekey} disabled={rekeyBusy}>
                {rekeyBusy ? <LoaderCircle size={14} className="mc-spin"/> : <KeyRound size={14}/>}
                {rekeyMode === 'change' ? 'Сменить и перешифровать' : 'Продолжить перешифровку'}
              </button>
            </div>
          </div>
        </div>
      ) : null}

      {newFolderOpen ? (
        <div className="mc-modal-backdrop" onClick={() => setNewFolderOpen(false)}>
          <div className="mc-modal" onClick={(event) => event.stopPropagation()}>
            <div className="mc-modal-head">
              <strong>Новая папка</strong>
              <button type="button" className="mc-icon-btn" onClick={() => setNewFolderOpen(false)}><X size={16}/></button>
            </div>
            <div className="mc-modal-body">
              <input
                className="mc-input"
                autoFocus
                placeholder="Имя папки"
                value={newFolderName}
                onChange={(event) => setNewFolderName(event.target.value)}
                onKeyDown={(event) => { if (event.key === 'Enter') createFolder(); }}
              />
              <button type="button" className="mc-btn primary" onClick={createFolder}><FolderPlus size={14}/> Создать</button>
            </div>
          </div>
        </div>
      ) : null}

      {syncOpen ? (
        <SyncPanel
          cloudPath={path}
          masterPassword={masterPassword}
          keyId={getKeyId()}
          onClose={() => setSyncOpen(false)}
          onFinished={refreshAll}
        />
      ) : null}

      {gdriveState.open ? (
        <GDrivePanel
          cloudPath={path}
          masterPassword={masterPassword}
          initialTab={gdriveState.tab}
          exportItem={gdriveState.exportItem}
          onClose={() => setGdriveState({ open: false, tab: 'drive', exportItem: null })}
          onImported={refreshAll}
          pushToast={pushToast}
        />
      ) : null}

      <div className="mc-toasts">
        {toasts.map((toast) => (
          <div className={`mc-toast ${toast.kind}`} key={toast.id}>
            {toast.kind === 'success' ? <Check size={14}/> : toast.kind === 'error' ? <AlertCircle size={14}/> : <Info size={14}/>}
            <span>{toast.text}</span>
          </div>
        ))}
      </div>

      {draggingOver ? (
        <div className="mc-drop-overlay">Отпустите, чтобы загрузить в «{path || 'корень'}»</div>
      ) : null}
    </div>
  );
}
