import React, { useRef, useState, useEffect } from 'react';
import { createRoot } from 'react-dom/client';
import {
  ShieldCheck,
  LockKeyhole,
  Upload,
  Download,
  FileLock2,
  FileKey2,
  Shield,
  CheckCircle2,
  AlertCircle,
  Eye,
  EyeOff,
  Fingerprint,
  RefreshCw,
  RotateCcw,
  Cloud,
  Trash2,
  CloudUpload,
  HardDrive,
  Folder,
  FolderArchive,
  FolderUp,
  FolderCheck,
  File,
  Files,
  ChevronDown,
  ChevronUp,
  Sliders,
  FolderPlus,
  FolderOpen,
  Move,
  ChevronRight,
  Home,
  ArrowLeft
} from 'lucide-react';
import JSZip from 'jszip';
import { encryptFile, decryptFile } from './crypto.js';
import {
  authFetch,
  fetchVaultStatus,
  initVault,
  unlockVault,
  restoreSession,
  lockVault,
  setUnauthorizedHandler,
  readMigration,
  getKeyId,
  getMasterPassword
} from './auth.js';
import { uploadToModalApi } from './upload.js';
import { performMasterPasswordChange, resumeMasterPasswordMigration } from './rekey.js';
import CloudView from './cloud/CloudView.jsx';
import './style.css';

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
    day: '2-digit',
    month: '2-digit',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit'
  });
}

// Рекурсивное чтение файлов и подпапок из Drag-and-Drop
async function traverseFileSystemEntries(items) {
  const files = [];

  async function readEntry(entry, path = '') {
    if (entry.isFile) {
      const f = await new Promise((resolve, reject) => entry.file(resolve, reject));
      const relPath = path ? `${path}/${f.name}` : f.name;
      files.push({
        file: f,
        relativePath: relPath,
        size: f.size,
        name: f.name
      });
    } else if (entry.isDirectory) {
      const dirReader = entry.createReader();
      const currentPath = path ? `${path}/${entry.name}` : entry.name;
      while (true) {
        const batch = await new Promise((resolve, reject) => {
          dirReader.readEntries(resolve, reject);
        });
        if (!batch || batch.length === 0) break;
        for (const child of batch) {
          await readEntry(child, currentPath);
        }
      }
    }
  }

  for (let i = 0; i < items.length; i++) {
    const item = items[i];
    if (item.webkitGetAsEntry) {
      const entry = item.webkitGetAsEntry();
      if (entry) {
        await readEntry(entry);
      }
    } else if (item.getAsFile) {
      const f = item.getAsFile();
      if (f) {
        files.push({
          file: f,
          relativePath: f.name,
          size: f.size,
          name: f.name
        });
      }
    }
  }
  return files;
}

const EXTENSION_PRESETS = ['.enc', '.modalcloud', '.vault', '.bin', '.zip', '.dat'];

function App() {
  const [mode, setMode] = useState('encrypt'); // 'encrypt' | 'decrypt' | 'cloud'
  
  // Encrypt selection
  const [file, setFile] = useState(null); // Single file
  const [folderData, setFolderData] = useState(null); // { name, files: [], totalSize }
  const [showFolderList, setShowFolderList] = useState(false);
  const [selectedExt, setSelectedExt] = useState('.enc');
  const [customFilename, setCustomFilename] = useState('');

  // Password (любой длины)
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  
  // State
  const [busy, setBusy] = useState(false);
  const [busyMessage, setBusyMessage] = useState('');
  const [uploadingToCloud, setUploadingToCloud] = useState(false);
  const [uploadProgress, setUploadProgress] = useState(null); // { percent: 0, loaded: 0, total: 0, customLabel?: string }
  const uploadAbortRef = useRef(null);
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');
  const [successMsg, setSuccessMsg] = useState('');
  const [dragging, setDragging] = useState(false);

  // Cloud files & folders (Modal Volume)
  const [cloudFiles, setCloudFiles] = useState([]);
  const [cloudFolders, setCloudFolders] = useState([]);
  const [currentCloudPath, setCurrentCloudPath] = useState('');
  const [breadcrumbs, setBreadcrumbs] = useState([{ name: 'Корень', path: '' }]);
  const [cloudStats, setCloudStats] = useState({ total_size: 0, count: 0 });
  const [loadingCloud, setLoadingCloud] = useState(false);
  const [cloudAvailable, setCloudAvailable] = useState(true);
  const [cloudPickerOpen, setCloudPickerOpen] = useState(false);

  // Folder Modals & Drag-and-Drop
  const [createFolderModalOpen, setCreateFolderModalOpen] = useState(false);
  const [newFolderName, setNewFolderName] = useState('');
  const [moveModalItem, setMoveModalItem] = useState(null);
  const [moveTargetFolder, setMoveTargetFolder] = useState('');
  const [moveCustomNewFolder, setMoveCustomNewFolder] = useState('');
  const [allCloudFoldersList, setAllCloudFoldersList] = useState([]);
  const [deleteConfirmTarget, setDeleteConfirmTarget] = useState(null);
  const [draggedCloudItem, setDraggedCloudItem] = useState(null);
  const [dragOverCloudTarget, setDragOverCloudTarget] = useState(null);

  // Refs
  const fileInputRef = useRef(null);
  const folderInputRef = useRef(null);
  const decryptInputRef = useRef(null);
  const cloudUploadFileRef = useRef(null);
  const cloudUploadFolderRef = useRef(null);
  const activeUrlRef = useRef(null);

  // Хранилище: мастер-пароль открывает и API, и шифрование файлов в облаке.
  const [vaultState, setVaultState] = useState('loading'); // loading | uninitialized | locked | unlocked
  const [vaultPassword, setVaultPassword] = useState('');
  const [masterPassword, setMasterPassword] = useState('');
  const [setupCode, setSetupCode] = useState('');
  const [vaultError, setVaultError] = useState('');
  const [vaultBusy, setVaultBusy] = useState(false);
  const [migrationPending, setMigrationPending] = useState(false);

  useEffect(() => {
    return () => {
      if (activeUrlRef.current) {
        URL.revokeObjectURL(activeUrlRef.current);
      }
    };
  }, []);

  useEffect(() => {
    setUnauthorizedHandler((detail) => {
      lockVault();
      setVaultState('locked');
      setVaultError(detail || 'Сессия истекла. Введите мастер-пароль заново.');
    });

    (async () => {
      try {
        const status = await fetchVaultStatus();
        if (!status.initialized) {
          setVaultState('uninitialized');
          return;
        }
        const restored = await restoreSession();
        setVaultState(restored ? 'unlocked' : 'locked');
      } catch (err) {
        setVaultState('locked');
        setVaultError(err instanceof Error ? err.message : 'Сервер хранилища недоступен.');
      }
    })();
  }, []);

  useEffect(() => {
    if (vaultState === 'unlocked') loadCloudFiles();
  }, [vaultState]);

  // Незавершённая перешифровка после смены мастер-пароля: её можно продолжить.
  useEffect(() => {
    if (vaultState !== 'unlocked') {
      setMigrationPending(false);
      return;
    }
    setMigrationPending(Boolean(readMigration()));
  }, [vaultState]);

  async function handleVaultInit(e) {
    e.preventDefault();
    setVaultBusy(true);
    setVaultError('');
    try {
      await initVault(vaultPassword, setupCode);
      setMasterPassword(vaultPassword);
      setVaultPassword('');
      setSetupCode('');
      setVaultState('unlocked');
    } catch (err) {
      setVaultError(err instanceof Error ? err.message : 'Не удалось настроить хранилище.');
    } finally {
      setVaultBusy(false);
    }
  }

  async function handleVaultUnlock(e) {
    e.preventDefault();
    setVaultBusy(true);
    setVaultError('');
    try {
      await unlockVault(vaultPassword);
      setMasterPassword(vaultPassword);
      setVaultPassword('');
      setVaultState('unlocked');
    } catch (err) {
      setVaultError(err instanceof Error ? err.message : 'Не удалось войти в хранилище.');
    } finally {
      setVaultBusy(false);
    }
  }

  function handleVaultLock() {
    lockVault();
    setMasterPassword('');
    setVaultPassword('');
    setVaultState('locked');
    setVaultError('');
    setMigrationPending(false);
  }

  // Смена мастер-пароля: сервер меняет ключ подписи, файлы перешифровывает браузер.
  async function handleChangeMasterPassword(newPassword, onProgress) {
    const result = await performMasterPasswordChange({ newPassword, onProgress });
    setMasterPassword(newPassword);
    setMigrationPending(false);
    await loadCloudFiles(currentCloudPath);
    return result;
  }

  // Продолжение перешифровки, прерванной закрытием вкладки.
  async function handleResumeMigration(oldPassword, onProgress) {
    const result = await resumeMasterPasswordMigration({ oldPassword, onProgress });
    setMasterPassword(getMasterPassword());
    setMigrationPending(false);
    await loadCloudFiles(currentCloudPath);
    return result;
  }

  async function loadCloudFiles(targetPath = currentCloudPath) {
    setLoadingCloud(true);
    try {
      const q = targetPath ? `?path=${encodeURIComponent(targetPath)}` : '';
      const res = await authFetch(`/api/files${q}`);
      if (res.ok) {
        const data = await res.json();
        setCloudFiles(data.files || []);
        setCloudFolders(data.folders || []);
        setBreadcrumbs(data.breadcrumbs || [{ name: 'Корень', path: '' }]);
        setCurrentCloudPath(data.current_path || '');
        setCloudStats({
          total_size: data.total_size || 0,
          count: data.count || ((data.files ? data.files.length : 0) + (data.folders ? data.folders.length : 0))
        });
        setCloudAvailable(true);
      } else {
        setCloudAvailable(false);
      }
    } catch {
      setCloudAvailable(false);
    } finally {
      setLoadingCloud(false);
    }
  }

  async function openMoveDialog(item, isFolder) {
    setMoveModalItem({ ...item, isFolder });
    setMoveTargetFolder('');
    setMoveCustomNewFolder('');
    try {
      const res = await authFetch('/api/folders');
      if (res.ok) {
        const data = await res.json();
        const allFolders = data.folders || [];
        const filtered = isFolder
          ? allFolders.filter(p => p !== item.path && !p.startsWith(`${item.path}/`))
          : allFolders;
        setAllCloudFoldersList(filtered);
      } else {
        setAllCloudFoldersList([]);
      }
    } catch {
      setAllCloudFoldersList([]);
    }
  }

  async function handleExecuteMoveDirect(sourcePath, destinationPath, itemName) {
    setBusy(true);
    setError('');
    setSuccessMsg('');
    try {
      const res = await authFetch('/api/move', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          source: sourcePath,
          destination: destinationPath
        })
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.detail || 'Не удалось переместить объект.');
      }
      const data = await res.json();
      setSuccessMsg(data.message || `Объект «${itemName || sourcePath}» успешно перемещён.`);
      await loadCloudFiles(currentCloudPath);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Ошибка при перемещении.');
    } finally {
      setBusy(false);
      setDraggedCloudItem(null);
      setDragOverCloudTarget(null);
    }
  }

  async function handleExecuteMove() {
    if (!moveModalItem) return;
    setBusy(true);
    setError('');
    setSuccessMsg('');
    try {
      let finalDest = moveTargetFolder;
      if (moveCustomNewFolder.trim()) {
        const cleanSub = moveCustomNewFolder.trim().replace(/\\/g, '/');
        finalDest = moveTargetFolder ? `${moveTargetFolder}/${cleanSub}` : cleanSub;
        const createRes = await authFetch('/api/folders', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ name: cleanSub, path: moveTargetFolder })
        });
        if (!createRes.ok && createRes.status !== 409) {
          const err = await createRes.json().catch(() => ({}));
          throw new Error(err.detail || 'Не удалось создать целевую папку.');
        }
      }

      const res = await authFetch('/api/move', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          source: moveModalItem.path,
          destination: finalDest
        })
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.detail || 'Не удалось переместить объект.');
      }
      const data = await res.json();
      setSuccessMsg(data.message || `Объект «${moveModalItem.name}» успешно перемещён.`);
      setMoveModalItem(null);
      await loadCloudFiles(currentCloudPath);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Ошибка при перемещении.');
    } finally {
      setBusy(false);
    }
  }

  async function handleCreateFolder() {
    const name = newFolderName.trim();
    if (!name) return;
    setBusy(true);
    setError('');
    setSuccessMsg('');
    try {
      const res = await authFetch('/api/folders', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name, path: currentCloudPath })
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.detail || 'Не удалось создать папку.');
      }
      const data = await res.json();
      setSuccessMsg(data.message || `Папка "${name}" успешно создана.`);
      setNewFolderName('');
      setCreateFolderModalOpen(false);
      await loadCloudFiles(currentCloudPath);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Ошибка при создании папки.');
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteFolder(folder, recursive = false) {
    setError('');
    setSuccessMsg('');
    try {
      const res = await authFetch(`/api/folders/${encodeURIComponent(folder.path)}?recursive=${recursive}`, {
        method: 'DELETE'
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.detail || 'Не удалось удалить папку.');
      }
      const data = await res.json();
      setSuccessMsg(data.message || `Папка «${folder.name}» успешно удалена.`);
      setDeleteConfirmTarget(null);

      if (currentCloudPath === folder.path || currentCloudPath.startsWith(folder.path + '/')) {
        const parent = folder.path.includes('/') ? folder.path.substring(0, folder.path.lastIndexOf('/')) : '';
        await loadCloudFiles(parent);
      } else {
        await loadCloudFiles(currentCloudPath);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Ошибка при удалении папки.');
      setDeleteConfirmTarget(null);
    }
  }

  async function handleDeleteFileConfirm(fileItem) {
    setError('');
    setSuccessMsg('');
    try {
      const res = await authFetch(`/api/files/${encodeURIComponent(fileItem.path || fileItem.name)}`, {
        method: 'DELETE'
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.detail || 'Не удалось удалить файл.');
      }
      setSuccessMsg(`Файл «${fileItem.name}» удалён из Modal Volume.`);
      setDeleteConfirmTarget(null);
      await loadCloudFiles(currentCloudPath);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Ошибка при удалении файла.');
      setDeleteConfirmTarget(null);
    }
  }

  function clearResultUrl() {
    if (activeUrlRef.current) {
      URL.revokeObjectURL(activeUrlRef.current);
      activeUrlRef.current = null;
    }
  }

  function chooseMode(next) {
    clearResultUrl();
    setMode(next);
    setError('');
    setSuccessMsg('');
    if (next === 'cloud') {
      loadCloudFiles();
    }
  }

  function resetForm() {
    clearResultUrl();
    setFile(null);
    setFolderData(null);
    setShowFolderList(false);
    setPassword('');
    setResult(null);
    setError('');
    setSuccessMsg('');
    setCustomFilename('');
    if (fileInputRef.current) fileInputRef.current.value = '';
    if (folderInputRef.current) folderInputRef.current.value = '';
    if (decryptInputRef.current) decryptInputRef.current.value = '';
  }

  // --- File & Folder Selection for Encrypt ---
  function acceptSingleFile(candidate) {
    if (!candidate) return;
    clearResultUrl();
    setFolderData(null);
    setFile(candidate);
    setResult(null);
    setError('');
    setSuccessMsg('');
    const base = candidate.name.replace(/\.[^.]+$/, '') || 'file';
    setCustomFilename(`${candidate.name}${selectedExt}`);
  }

  function handleFolderSelection(rawFiles) {
    if (!rawFiles || rawFiles.length === 0) return;
    clearResultUrl();
    setFile(null);
    setResult(null);
    setError('');
    setSuccessMsg('');

    const filesArray = Array.from(rawFiles);
    const rootName = filesArray[0].webkitRelativePath
      ? filesArray[0].webkitRelativePath.split('/')[0]
      : 'folder';

    const normalized = filesArray.map(f => ({
      file: f,
      relativePath: f.webkitRelativePath || f.name,
      size: f.size,
      name: f.name
    }));

    const total = normalized.reduce((acc, f) => acc + f.size, 0);

    setFolderData({
      name: rootName,
      files: normalized,
      totalSize: total
    });
    setCustomFilename(`${rootName}.zip${selectedExt}`);
  }

  async function handleDropOnEncrypt(e) {
    e.preventDefault();
    setDragging(false);
    clearResultUrl();

    if (e.dataTransfer.items && e.dataTransfer.items.length > 0) {
      setBusy(true);
      setBusyMessage('Анализ перетащенных файлов и структуры каталогов…');
      try {
        const traversed = await traverseFileSystemEntries(e.dataTransfer.items);
        if (traversed.length === 0) {
          setError('Не удалось прочесть выбранные файлы.');
          return;
        }

        const hasSubfolders = traversed.some(f => f.relativePath.includes('/'));
        if (traversed.length > 1 || hasSubfolders) {
          const rootName = traversed[0].relativePath.includes('/')
            ? traversed[0].relativePath.split('/')[0]
            : 'archive';
          const total = traversed.reduce((acc, f) => acc + f.size, 0);
          setFile(null);
          setFolderData({
            name: rootName,
            files: traversed,
            totalSize: total
          });
          setCustomFilename(`${rootName}.zip${selectedExt}`);
        } else {
          setFolderData(null);
          setFile(traversed[0].file);
          setCustomFilename(`${traversed[0].file.name}${selectedExt}`);
        }
      } catch (err) {
        setError('Ошибка при чтении каталога: ' + (err.message || err));
      } finally {
        setBusy(false);
        setBusyMessage('');
      }
    } else if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      if (e.dataTransfer.files.length === 1) {
        acceptSingleFile(e.dataTransfer.files[0]);
      } else {
        handleFolderSelection(e.dataTransfer.files);
      }
    }
  }

  function handleExtensionChange(ext) {
    setSelectedExt(ext);
    const target = folderData ? `${folderData.name}.zip` : (file ? file.name : 'file');
    if (ext === 'custom') {
      setCustomFilename(`${target}.enc`);
    } else {
      setCustomFilename(`${target}${ext}`);
    }
  }

  // --- Encryption Flow ---
  async function handleEncrypt(e) {
    e.preventDefault();
    if (!file && !folderData) {
      setError('Выберите файл или папку для шифрования.');
      return;
    }
    if (!password) {
      setError('Введите пароль любой длины.');
      return;
    }

    setBusy(true);
    setError('');
    setSuccessMsg('');
    setResult(null);
    clearResultUrl();

    try {
      let finalName = customFilename.trim();
      if (!finalName) {
        finalName = folderData ? `${folderData.name}.zip${selectedExt}` : `${file.name}${selectedExt}`;
      }

      if (folderData) {
        // Упаковка всей папки с сохранением вложенных файлов в ZIP
        setBusyMessage(`Упаковка папки "${folderData.name}" (${folderData.files.length} файлов)…`);
        const zip = new JSZip();
        for (const item of folderData.files) {
          zip.file(item.relativePath, item.file);
        }
        const zipBlob = await zip.generateAsync({
          type: 'blob',
          compression: 'DEFLATE',
          compressionOptions: { level: 6 }
        });

        setBusyMessage('Шифрование данных алгоритмом AES-256-GCM в браузере…');
        const encryptedBlob = await encryptFile(zipBlob, password, {
          originalName: `${folderData.name}.zip`,
          scope: 'file',
          isFolder: true,
          folderName: folderData.name,
          fileCount: folderData.files.length,
          filesList: folderData.files.map(f => ({ path: f.relativePath, size: f.size }))
        });

        setResult({
          blob: encryptedBlob,
          name: finalName,
          isFolder: true,
          folderName: folderData.name,
          fileCount: folderData.files.length,
          message: `Папка "${folderData.name}" (${folderData.files.length} файлов) успешно зашифрована в браузере!`
        });
      } else {
        // Одиночный файл любого расширения
        setBusyMessage(`Шифрование файла "${file.name}" (AES-256-GCM)…`);
        const encryptedBlob = await encryptFile(file, password, {
          originalName: file.name,
          scope: 'file',
          isFolder: false
        });

        setResult({
          blob: encryptedBlob,
          name: finalName,
          isFolder: false,
          message: `Файл "${file.name}" успешно зашифрован в браузере!`
        });
      }

      setPassword('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Не удалось зашифровать данные.');
    } finally {
      setBusy(false);
      setBusyMessage('');
    }
  }

  // --- Decryption Flow ---
  async function handleDecrypt(e) {
    e.preventDefault();
    if (!file) {
      setError('Выберите зашифрованный файл любого расширения для расшифровки.');
      return;
    }
    if (!password) {
      setError('Введите пароль расшифровки.');
      return;
    }

    setBusy(true);
    setBusyMessage('Проверка аутентификационного тега AES-256-GCM и расшифровка…');
    setError('');
    setSuccessMsg('');
    setResult(null);
    clearResultUrl();

    try {
      const decrypted = await decryptFile(file, password);
      
      // Проверяем, является ли расшифрованный файл папкой/архивом
      let unpackedEntries = null;
      let zipInstance = null;

      try {
        // Пробуем разобрать как ZIP архив для извлечения структуры папки
        const zip = await JSZip.loadAsync(decrypted.blob);
        const entries = [];
        zip.forEach((relPath, zipEntry) => {
          if (!zipEntry.dir) {
            entries.push({
              path: relPath,
              size: zipEntry._data?.uncompressedSize || 0,
              zipEntry
            });
          }
        });
        if (entries.length > 0) {
          unpackedEntries = entries;
          zipInstance = zip;
        }
      } catch {
        // Не zip или одиночный файл
      }

      const isFolderArchive = Boolean(decrypted.isFolder || (unpackedEntries && unpackedEntries.length > 1));

      setResult({
        blob: decrypted.blob,
        name: decrypted.name,
        isFolder: isFolderArchive,
        folderName: decrypted.folderName || decrypted.name.replace(/\.zip$/i, ''),
        fileCount: unpackedEntries ? unpackedEntries.length : (decrypted.fileCount || 1),
        filesList: unpackedEntries || decrypted.filesList || null,
        zipInstance,
        message: isFolderArchive
          ? `Папка успешно расшифрована! Восстановлено ${unpackedEntries ? unpackedEntries.length : (decrypted.fileCount || 1)} файлов и каталогов.`
          : `Файл "${decrypted.name}" успешно расшифрован и проверен на целостность!`
      });

      setPassword('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Не удалось расшифровать файл.');
    } finally {
      setBusy(false);
      setBusyMessage('');
    }
  }

  // --- Downloads and Cloud Saves ---
  function downloadResultFile() {
    if (!result) return;
    clearResultUrl();
    const url = URL.createObjectURL(result.blob);
    activeUrlRef.current = url;
    const link = document.createElement('a');
    link.href = url;
    link.download = result.name;
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.setTimeout(() => {
      URL.revokeObjectURL(url);
      if (activeUrlRef.current === url) activeUrlRef.current = null;
    }, 60000);
  }

  async function downloadExtractedFile(entry) {
    if (!entry || !entry.zipEntry) return;
    try {
      const fileBlob = await entry.zipEntry.async('blob');
      const url = URL.createObjectURL(fileBlob);
      const link = document.createElement('a');
      link.href = url;
      link.download = entry.path.split('/').pop() || 'file';
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 10000);
    } catch (err) {
      setError('Не удалось извлечь файл из архива: ' + err.message);
    }
  }

  async function uploadResultToCloud() {
    if (!result) return;
    setUploadingToCloud(true);
    setUploadProgress({ percent: 0, loaded: 0, total: result.blob.size });
    setError('');
    setSuccessMsg('');
    try {
      const resData = await uploadToModalApi({
        blob: result.blob,
        filename: result.name,
        folder: currentCloudPath,
        onProgress: (p) => setUploadProgress(p),
        abortRef: uploadAbortRef
      });

      setSuccessMsg(resData.message || `Файл ${result.name} успешно сохранён в защищённое хранилище Modal Volume.`);
      await loadCloudFiles(currentCloudPath);
    } catch (err) {
      if (err.name !== 'AbortError') {
        setError(err instanceof Error ? err.message : 'Не удалось загрузить файл в облако.');
      }
    } finally {
      setUploadingToCloud(false);
      setUploadProgress(null);
      if (uploadAbortRef.current) uploadAbortRef.current = null;
    }
  }

  // Загрузка одиночного файла с компьютера в Modal Volume
  async function handleCloudUploadSingle(e) {
    const selected = e.target.files?.[0];
    if (!selected) return;

    setUploadingToCloud(true);
    setUploadProgress({ percent: 0, loaded: 0, total: selected.size });
    setError('');
    setSuccessMsg('');
    try {
      setBusyMessage('Шифрование файла в браузере (AES-256-GCM)…');
      const encrypted = await encryptFile(selected, masterPassword, {
        originalName: selected.name,
        scope: 'master',
        epoch: getKeyId(),
        isFolder: false
      });
      const vaultName = `${selected.name}.modalcloud`;
      setBusyMessage('');

      const resData = await uploadToModalApi({
        blob: encrypted,
        filename: vaultName,
        folder: currentCloudPath,
        onProgress: (p) => setUploadProgress(p),
        abortRef: uploadAbortRef
      });

      setSuccessMsg(`Файл "${selected.name}" зашифрован и загружен в Modal Volume как "${vaultName}".`);
      await loadCloudFiles(currentCloudPath);
    } catch (err) {
      if (err.name !== 'AbortError') {
        setError(err instanceof Error ? err.message : 'Ошибка при загрузке в Modal Volume.');
      }
    } finally {
      setUploadingToCloud(false);
      setUploadProgress(null);
      if (uploadAbortRef.current) uploadAbortRef.current = null;
      if (cloudUploadFileRef.current) cloudUploadFileRef.current.value = '';
    }
  }

  // Загрузка целой папки с компьютера в Modal Volume (упаковывается в ZIP)
  async function handleCloudUploadFolder(e) {
    const rawFiles = e.target.files;
    if (!rawFiles || rawFiles.length === 0) return;

    setUploadingToCloud(true);
    setError('');
    setSuccessMsg('');
    try {
      const filesArray = Array.from(rawFiles);
      const rootName = filesArray[0].webkitRelativePath
        ? filesArray[0].webkitRelativePath.split('/')[0]
        : 'folder';

      setUploadProgress({ percent: 0, loaded: 0, total: 100, customLabel: `Упаковка архива "${rootName}.zip"…` });

      const zip = new JSZip();
      for (const f of filesArray) {
        const relPath = f.webkitRelativePath || f.name;
        zip.file(relPath, f);
      }
      const zipBlob = await zip.generateAsync(
        {
          type: 'blob',
          compression: 'DEFLATE',
          compressionOptions: { level: 6 }
        },
        (metadata) => {
          setUploadProgress({
            percent: Math.round(metadata.percent * 0.2),
            loaded: 0,
            total: 0,
            customLabel: `Сжатие папки: ${Math.round(metadata.percent)}%…`
          });
        }
      );

      const zipFilename = `${rootName}.zip`;
      setUploadProgress({ percent: 0, loaded: 0, total: zipBlob.size });

      setBusyMessage('Шифрование архива в браузере (AES-256-GCM)…');
      const encrypted = await encryptFile(zipBlob, masterPassword, {
        originalName: zipFilename,
        scope: 'master',
        epoch: getKeyId(),
        isFolder: true,
        folderName: rootName,
        fileCount: filesArray.length,
        filesList: filesArray.map((f) => ({ path: f.webkitRelativePath || f.name, size: f.size }))
      });
      const vaultName = `${zipFilename}.modalcloud`;
      setBusyMessage('');

      const resData = await uploadToModalApi({
        blob: encrypted,
        filename: vaultName,
        folder: currentCloudPath,
        onProgress: (p) => setUploadProgress(p),
        abortRef: uploadAbortRef
      });

      setSuccessMsg(`Папка "${rootName}" (${filesArray.length} файлов) упакована, зашифрована и загружена в Modal Volume как ${vaultName}.`);
      await loadCloudFiles(currentCloudPath);
    } catch (err) {
      if (err.name !== 'AbortError') {
        setError(err instanceof Error ? err.message : 'Ошибка при упаковке и загрузке папки.');
      }
    } finally {
      setUploadingToCloud(false);
      setUploadProgress(null);
      if (uploadAbortRef.current) uploadAbortRef.current = null;
      if (cloudUploadFolderRef.current) cloudUploadFolderRef.current.value = '';
    }
  }

  async function deleteCloudFile(filePath, fname) {
    if (!confirm(`Удалить файл "${fname}" из защищённого хранилища Modal Volume?`)) return;
    try {
      const res = await authFetch(`/api/files/${encodeURIComponent(filePath)}`, { method: 'DELETE' });
      if (res.ok) {
        setSuccessMsg(`Файл ${fname} удалён из Modal Volume.`);
        loadCloudFiles(currentCloudPath);
      } else {
        const err = await res.json().catch(() => ({}));
        setError(err.detail || 'Не удалось удалить файл.');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Сетевая ошибка при удалении.');
    }
  }

  // Расшифровка файла прямо из Modal Volume в браузере
  async function decryptCloudFileDirectly(filePath, fname) {
    setLoadingCloud(true);
    setError('');
    setSuccessMsg('');
    try {
      const res = await authFetch(`/api/download/${encodeURIComponent(filePath)}`);
      if (!res.ok) throw new Error('Не удалось скачать файл из хранилища Modal.');
      const blob = await res.blob();
      const downloadedFile = new File([blob], fname || filePath.split('/').pop(), { type: 'application/octet-stream' });

      clearResultUrl();
      setMode('decrypt');
      setFile(downloadedFile);
      setFolderData(null);
      setResult(null);
      setPassword('');
      setCloudPickerOpen(false);
      setSuccessMsg(`Файл "${fname || downloadedFile.name}" загружен из Modal Volume. Введите пароль для расшифровки.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Ошибка получения файла из Modal Volume.');
    } finally {
      setLoadingCloud(false);
    }
  }

  // Оценка длины пароля (любая длина валидна!)
  const passwordStrengthInfo = password.length === 0
    ? { label: 'Любая длина пароля поддерживается', class: '' }
    : password.length < 6
      ? { label: 'Короткий пароль', class: 'weak' }
      : password.length < 12
        ? { label: 'Средняя надёжность', class: 'medium' }
        : { label: 'Высокая надёжность', class: 'strong' };

  // Экран доступа: мастер-пароль открывает и API, и шифрование файлов в облаке.
  if (vaultState !== 'unlocked') {
    if (vaultState === 'loading') {
      return (
        <div className="app-shell mc-host">
          <main className="main-content">
            <div className="hero">
              <div className="eyebrow"><Fingerprint size={14}/> ZERO-KNOWLEDGE · MASTER-PASSWORD VAULT</div>
              <h1>Подключение к <span>хранилищу.</span></h1>
              <p className="hero-copy">Проверяем состояние Modal Volume…</p>
            </div>
          </main>
        </div>
      );
    }

    const initializing = vaultState === 'uninitialized';
    return (
      <div className="app-shell mc-host">
        <main className="main-content">
          <div className="hero">
            <div className="eyebrow"><Fingerprint size={14}/> ZERO-KNOWLEDGE · MASTER-PASSWORD VAULT</div>
            <h1>{initializing ? <>Создайте <span>хранилище.</span></> : <>С возвращением, <span>владелец.</span></>}</h1>
            <p className="hero-copy">
              {initializing
                ? 'Мастер-пароль шифрует файлы прямо в браузере и подписывает запросы к API. Сервер его не узнает.'
                : 'Введите мастер-пароль, чтобы открыть облачное хранилище.'}
            </p>
          </div>

          <section className="vault-card" aria-label="Доступ к хранилищу">
            <div className="card-topline">
              <div className="card-label"><LockKeyhole size={16}/> PRIVATE VAULT</div>
              <span className="local-badge"><span/> {initializing ? 'НАСТРОЙКА' : 'ВХОД'}</span>
            </div>

            {vaultError && (
              <div className="notice error-notice" role="alert" style={{ marginBottom: 18 }}>
                <AlertCircle size={17}/><span>{vaultError}</span>
              </div>
            )}

            <form onSubmit={initializing ? handleVaultInit : handleVaultUnlock}>
              <label className="field-label password-label">
                01 <span>МАСТЕР-ПАРОЛЬ ХРАНИЛИЩА</span>
              </label>
              <div className="password-wrap">
                <LockKeyhole size={17} className="password-icon"/>
                <input
                  type={showPassword ? 'text' : 'password'}
                  autoComplete={initializing ? 'new-password' : 'current-password'}
                  value={vaultPassword}
                  onChange={e => setVaultPassword(e.target.value)}
                  placeholder="Мастер-пароль"
                  aria-label="Мастер-пароль"
                  autoFocus
                />
                <button
                  type="button"
                  className="reveal"
                  onClick={() => setShowPassword(!showPassword)}
                  aria-label={showPassword ? 'Скрыть пароль' : 'Показать пароль'}
                >
                  {showPassword ? <EyeOff size={17}/> : <Eye size={17}/>}
                </button>
              </div>

              {initializing && (
                <>
                  <label className="field-label password-label" style={{ marginTop: 18 }}>
                    02 <span>КОД НАСТРОЙКИ ХРАНИЛИЩА</span>
                  </label>
                  <div className="password-wrap">
                    <Shield size={17} className="password-icon"/>
                    <input
                      type="text"
                      value={setupCode}
                      onChange={e => setSetupCode(e.target.value)}
                      placeholder="Код из логов приложения (modal app logs)"
                      aria-label="Код настройки"
                    />
                  </div>
                  <div className="notice" style={{ marginTop: 18 }}>
                    <AlertCircle size={17}/>
                    <span>
                      Мастер-пароль восстановить нельзя: он же шифрует файлы в облаке.
                      Сохраните его в менеджере паролей — потеря пароля означает потерю доступа к файлам.
                    </span>
                  </div>
                </>
              )}

              <div className="action-buttons-group">
                <button type="submit" className="primary-action" disabled={vaultBusy}>
                  <ShieldCheck size={18}/>
                  <span>{vaultBusy ? 'Проверка…' : (initializing ? 'Создать хранилище' : 'Войти')}</span>
                  <ChevronRight size={18}/>
                </button>
              </div>
            </form>
          </section>
        </main>
      </div>
    );
  }

  // Облачный режим — отдельный полноэкранный интерфейс облачного диска.
  if (mode === 'cloud') {
    return (
      <div className="app-shell mc-host">
        <CloudView
          masterPassword={masterPassword}
          onLock={handleVaultLock}
          onChangeMasterPassword={handleChangeMasterPassword}
          onResumeMigration={handleResumeMigration}
          migrationPending={migrationPending}
        />
        <nav className="mc-mode-switch" aria-label="Режим работы">
          <button type="button" onClick={() => chooseMode('encrypt')} title="Зашифровать файл">
            <FileLock2 size={15}/> Зашифровать
          </button>
          <button type="button" onClick={() => chooseMode('decrypt')} title="Расшифровать контейнер">
            <FileKey2 size={15}/> Расшифровать
          </button>
        </nav>
      </div>
    );
  }

  return (
    <div className="app-shell">
      <header className="topbar">
        <a className="brand" href="#top" aria-label="ModalCloud — главная">
          <span className="brand-mark"><ShieldCheck size={23}/></span>
          <span>modal<span className="brand-light">cloud</span><small>ZERO-KNOWLEDGE VAULT</small></span>
        </a>
        <div className="top-status">
          <span className="status-dot"/>
          <span>{cloudAvailable ? 'Modal Volume Подключен' : 'Локальный режим'}</span>
          <span className="status-divider"/>
          <span className="version">v2.0 · FOLDERS & CLOUD</span>
          <button type="button" className="top-lock" onClick={handleVaultLock} title="Выйти из хранилища">
            <LockKeyhole size={13}/> Выйти
          </button>
        </div>
      </header>

      <main id="top" className="main-content">
        <div className="hero">
          <div className="eyebrow"><Fingerprint size={14}/> FOLDERS · ANY EXTENSION · ZERO-KNOWLEDGE</div>
          <h1>Твои файлы и папки.<br/><span>Только твои.</span></h1>
          <p className="hero-copy">
            Шифруй файлы и вложенные папки с любым расширением. Храни на своём компьютере и в облаке Modal Volume.
          </p>
        </div>

        <section className="vault-card" aria-label="Инструмент шифрования файлов">
          <div className="card-topline">
            <div className="card-label"><LockKeyhole size={16}/> PRIVATE VAULT</div>
            <span className="local-badge"><span/> {mode === 'cloud' ? 'MODAL VOLUME' : 'КЛИЕНТСКИЙ WEB CRYPTO'}</span>
          </div>

          <div className="mode-switch" role="tablist" aria-label="Режим работы">
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'encrypt'}
              className={mode === 'encrypt' ? 'mode active' : 'mode'}
              onClick={() => chooseMode('encrypt')}
            >
              <FileLock2 size={17}/> Зашифровать
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'decrypt'}
              className={mode === 'decrypt' ? 'mode active' : 'mode'}
              onClick={() => chooseMode('decrypt')}
            >
              <FileKey2 size={17}/> Расшифровать
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'cloud'}
              className={mode === 'cloud' ? 'mode active' : 'mode'}
              onClick={() => chooseMode('cloud')}
            >
              <Cloud size={17}/> Хранилище Modal ({cloudFiles.length})
            </button>
          </div>

          {error && (
            <div className="notice error-notice" role="alert" style={{ marginBottom: 18 }}>
              <AlertCircle size={17}/>
              <span>{error}</span>
            </div>
          )}

          {successMsg && (
            <div className="notice success-notice" role="status" style={{ marginBottom: 18 }}>
              <CheckCircle2 size={18}/>
              <span>{successMsg}</span>
            </div>
          )}

          {/* ===================== MODE: CLOUD (Modal Volume) ===================== */}
          {mode === 'cloud' ? (
            <div className="cloud-section">
              <div className="cloud-header">
                <div className="cloud-title">
                  <HardDrive size={22} style={{ color: 'var(--lime)' }} />
                  <div>
                    <strong>Облачный сейф Modal Volume (Постоянное хранилище)</strong>
                    <p style={{ margin: 0, fontSize: 11, color: '#929b8e' }}>
                      Всего сохранено: {cloudStats.count} объектов · {formatBytes(cloudStats.total_size)}. Полноценная поддержка папок и вложенных каталогов.
                    </p>
                  </div>
                </div>
                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                  <button
                    type="button"
                    className="secondary-action"
                    style={{ width: 'auto', padding: '0 12px' }}
                    onClick={() => {
                      setNewFolderName('');
                      setCreateFolderModalOpen(true);
                    }}
                  >
                    <FolderPlus size={16} style={{ color: 'var(--lime)' }} /> Создать папку
                  </button>
                  <label className="secondary-action" style={{ width: 'auto', padding: '0 14px', cursor: 'pointer', borderColor: 'var(--lime)', color: '#d5f4b0' }}>
                    <FolderUp size={16} /> Загрузить папку
                    <input
                      ref={cloudUploadFolderRef}
                      type="file"
                      webkitdirectory=""
                      directory=""
                      multiple
                      onChange={handleCloudUploadFolder}
                      style={{ display: 'none' }}
                    />
                  </label>
                  <label className="primary-action" style={{ width: 'auto', padding: '0 16px', cursor: 'pointer' }}>
                    <CloudUpload size={16} /> Загрузить файл
                    <input
                      ref={cloudUploadFileRef}
                      type="file"
                      onChange={handleCloudUploadSingle}
                      style={{ display: 'none' }}
                    />
                  </label>
                  <button
                    type="button"
                    className="secondary-action"
                    style={{ width: 'auto', padding: '0 10px' }}
                    onClick={() => loadCloudFiles(currentCloudPath)}
                    disabled={loadingCloud}
                    title="Обновить список"
                  >
                    <RefreshCw size={15} className={loadingCloud ? 'spin' : ''} />
                  </button>
                </div>
              </div>

              {uploadingToCloud && uploadProgress && (
                <div className="upload-progress-card" style={{ marginBottom: 14 }}>
                  <div className="upload-progress-header">
                    <span className="upload-progress-title">
                      <RefreshCw size={14} className="spin" style={{ color: 'var(--lime)' }} />
                      <span>{uploadProgress.customLabel || <>Загрузка в Modal Volume: <strong>{uploadProgress.percent}%</strong></>}</span>
                    </span>
                    {uploadProgress.total > 0 && (
                      <span className="upload-progress-bytes">
                        {formatBytes(uploadProgress.loaded)} / {formatBytes(uploadProgress.total)}
                      </span>
                    )}
                  </div>
                  <div className="upload-progress-track">
                    <div
                      className="upload-progress-bar"
                      style={{ width: `${uploadProgress.percent}%` }}
                    />
                  </div>
                  <div className="upload-progress-actions">
                    <button
                      type="button"
                      className="upload-progress-cancel"
                      onClick={() => uploadAbortRef.current?.()}
                    >
                      Отменить загрузку
                    </button>
                  </div>
                </div>
              )}

              {/* Хлебные крошки и навигация */}
              <div className="cloud-breadcrumbs-bar">
                <div className="breadcrumbs-list">
                  {breadcrumbs.map((crumb, idx) => {
                    const isLast = idx === breadcrumbs.length - 1;
                    const isOver = dragOverCloudTarget === crumb.path;
                    return (
                      <React.Fragment key={crumb.path || 'root'}>
                        {idx > 0 && <ChevronRight size={14} className="breadcrumb-sep" />}
                        <button
                          type="button"
                          className={`breadcrumb-btn ${isLast ? 'active' : ''} ${isOver ? 'drag-over' : ''}`}
                          onClick={() => {
                            if (!isLast) {
                              loadCloudFiles(crumb.path);
                            }
                          }}
                          onDragOver={(e) => {
                            if (
                              draggedCloudItem &&
                              draggedCloudItem.path !== crumb.path &&
                              (!draggedCloudItem.isFolder || (crumb.path !== draggedCloudItem.path && !crumb.path.startsWith(`${draggedCloudItem.path}/`)))
                            ) {
                              e.preventDefault();
                              e.dataTransfer.dropEffect = 'move';
                              if (dragOverCloudTarget !== crumb.path) {
                                setDragOverCloudTarget(crumb.path);
                              }
                            }
                          }}
                          onDragLeave={(e) => {
                            if (!e.currentTarget.contains(e.relatedTarget)) {
                              if (dragOverCloudTarget === crumb.path) {
                                setDragOverCloudTarget(null);
                              }
                            }
                          }}
                          onDrop={async (e) => {
                            e.preventDefault();
                            setDragOverCloudTarget(null);
                            if (!draggedCloudItem) return;
                            if (draggedCloudItem.path === crumb.path) return;
                            await handleExecuteMoveDirect(draggedCloudItem.path, crumb.path, draggedCloudItem.name);
                          }}
                          title={idx === 0 ? 'Корень хранилища (перетащите сюда для перемещения в корень)' : `Папка /${crumb.path}`}
                        >
                          {idx === 0 ? <Home size={14} style={{ marginRight: 5 }} /> : <Folder size={14} style={{ marginRight: 5 }} />}
                          {crumb.name}
                        </button>
                      </React.Fragment>
                    );
                  })}
                </div>
                {currentCloudPath && (
                  <button
                    type="button"
                    className={`btn-back-parent ${dragOverCloudTarget === '__PARENT__' ? 'drag-over' : ''}`}
                    onClick={() => {
                      const parts = currentCloudPath.split('/');
                      parts.pop();
                      loadCloudFiles(parts.join('/'));
                    }}
                    onDragOver={(e) => {
                      if (draggedCloudItem) {
                        e.preventDefault();
                        e.dataTransfer.dropEffect = 'move';
                        if (dragOverCloudTarget !== '__PARENT__') {
                          setDragOverCloudTarget('__PARENT__');
                        }
                      }
                    }}
                    onDragLeave={(e) => {
                      if (!e.currentTarget.contains(e.relatedTarget)) {
                        if (dragOverCloudTarget === '__PARENT__') {
                          setDragOverCloudTarget(null);
                        }
                      }
                    }}
                    onDrop={async (e) => {
                      e.preventDefault();
                      setDragOverCloudTarget(null);
                      if (!draggedCloudItem) return;
                      const parts = currentCloudPath.split('/');
                      parts.pop();
                      const parentPath = parts.join('/');
                      await handleExecuteMoveDirect(draggedCloudItem.path, parentPath, draggedCloudItem.name);
                    }}
                    title="На уровень вверх (перетащите сюда для перемещения в родительскую папку)"
                  >
                    <ArrowLeft size={13} /> Наверх
                  </button>
                )}
              </div>

              {loadingCloud && cloudFiles.length === 0 && cloudFolders.length === 0 ? (
                <div style={{ textAlign: 'center', padding: '40px 0', color: '#929b8e' }}>
                  <RefreshCw size={24} className="spin" style={{ marginBottom: 8 }} />
                  <p>Загрузка содержимого Modal Volume...</p>
                </div>
              ) : cloudFiles.length === 0 && cloudFolders.length === 0 ? (
                <div className="empty-vault-card">
                  <Cloud size={36} style={{ color: '#4a5742', marginBottom: 10 }} />
                  <strong>
                    {currentCloudPath ? `Папка «${currentCloudPath}» пуста` : 'Ваше облачное хранилище Modal Volume пусто'}
                  </strong>
                  <p style={{ fontSize: 11, color: '#889381', maxWidth: 460, margin: '6px auto 16px' }}>
                    Создайте новую папку, загрузите файлы или перемещайте их между каталогами в любой момент.
                  </p>
                  <div style={{ display: 'flex', gap: 10, justifyContent: 'center', flexWrap: 'wrap' }}>
                    <button
                      type="button"
                      className="primary-action"
                      style={{ width: 'auto', padding: '0 16px' }}
                      onClick={() => {
                        setNewFolderName('');
                        setCreateFolderModalOpen(true);
                      }}
                    >
                      <FolderPlus size={16} /> Создать папку
                    </button>
                    <button
                      type="button"
                      className="secondary-action"
                      style={{ width: 'auto', padding: '0 16px' }}
                      onClick={() => chooseMode('encrypt')}
                    >
                      <FileLock2 size={16} /> Перейти к шифрованию
                    </button>
                  </div>
                </div>
              ) : (
                <div className="cloud-files-list">
                  {/* Список папок в текущем каталоге */}
                  {cloudFolders.map(folder => {
                    const isDraggingThis = draggedCloudItem && draggedCloudItem.path === folder.path;
                    const isOverThis = dragOverCloudTarget === folder.path;
                    return (
                      <div
                        key={folder.path}
                        className={`cloud-file-row cloud-folder-row ${isDraggingThis ? 'is-dragging' : ''} ${isOverThis ? 'drag-over' : ''}`}
                        draggable={true}
                        onDragStart={(e) => {
                          e.dataTransfer.setData('text/plain', folder.path);
                          e.dataTransfer.effectAllowed = 'move';
                          setDraggedCloudItem({ ...folder, isFolder: true });
                        }}
                        onDragEnd={() => {
                          setDraggedCloudItem(null);
                          setDragOverCloudTarget(null);
                        }}
                        onDragOver={(e) => {
                          if (
                            draggedCloudItem &&
                            draggedCloudItem.path !== folder.path &&
                            (!draggedCloudItem.isFolder || (!folder.path.startsWith(`${draggedCloudItem.path}/`) && folder.path !== draggedCloudItem.path))
                          ) {
                            e.preventDefault();
                            e.dataTransfer.dropEffect = 'move';
                            if (dragOverCloudTarget !== folder.path) {
                              setDragOverCloudTarget(folder.path);
                            }
                          }
                        }}
                        onDragLeave={(e) => {
                          if (!e.currentTarget.contains(e.relatedTarget)) {
                            if (dragOverCloudTarget === folder.path) {
                              setDragOverCloudTarget(null);
                            }
                          }
                        }}
                        onDrop={async (e) => {
                          e.preventDefault();
                          setDragOverCloudTarget(null);
                          if (!draggedCloudItem) return;
                          if (draggedCloudItem.path === folder.path) return;
                          await handleExecuteMoveDirect(draggedCloudItem.path, folder.path, draggedCloudItem.name);
                        }}
                      >
                        <div
                          className="cloud-file-left"
                          style={{ cursor: 'pointer' }}
                          onClick={() => loadCloudFiles(folder.path)}
                          title="Нажмите, чтобы открыть папку (или перетащите сюда файл)"
                        >
                          <Folder size={22} className="folder-badge-icon" />
                          <div className="cloud-file-meta">
                            <span className="cloud-file-name folder-title" title={folder.name}>
                              {folder.name}
                            </span>
                            <span className="cloud-file-sub">
                              {folder.count} {folder.count === 1 ? 'элемент' : (folder.count >= 2 && folder.count <= 4) ? 'элемента' : 'элементов'} · {formatDate(folder.modified)}
                            </span>
                          </div>
                        </div>
                        <div className="cloud-file-actions">
                          <button
                            type="button"
                            className="btn-icon-action"
                            title="Открыть папку"
                            onClick={() => loadCloudFiles(folder.path)}
                          >
                            <FolderOpen size={15} /> <span>Открыть</span>
                          </button>
                          <button
                            type="button"
                            className="btn-icon-action"
                            title="Переместить папку"
                            onClick={() => openMoveDialog(folder, true)}
                          >
                            <Move size={15} /> <span>Переместить</span>
                          </button>
                          <button
                            type="button"
                            className="btn-icon-action btn-delete"
                            title="Удалить папку"
                            onClick={() => setDeleteConfirmTarget({ ...folder, isFolder: true })}
                          >
                            <Trash2 size={15} />
                          </button>
                        </div>
                      </div>
                    );
                  })}

                  {/* Список файлов в текущем каталоге */}
                  {cloudFiles.map(f => {
                    const isZip = f.name.endsWith('.zip');
                    const filePath = f.path || f.name;
                    const isDraggingThis = draggedCloudItem && draggedCloudItem.path === filePath;
                    return (
                      <div
                        key={filePath}
                        className={`cloud-file-row ${isDraggingThis ? 'is-dragging' : ''}`}
                        draggable={true}
                        onDragStart={(e) => {
                          e.dataTransfer.setData('text/plain', filePath);
                          e.dataTransfer.effectAllowed = 'move';
                          setDraggedCloudItem({ ...f, path: filePath, isFolder: false });
                        }}
                        onDragEnd={() => {
                          setDraggedCloudItem(null);
                          setDragOverCloudTarget(null);
                        }}
                      >
                        <div className="cloud-file-left">
                          {isZip ? <FolderArchive size={20} className="file-badge-icon" /> : <FileLock2 size={20} className="file-badge-icon" />}
                          <div className="cloud-file-meta">
                            <span className="cloud-file-name" title={f.name}>{f.name}</span>
                            <span className="cloud-file-sub">{formatBytes(f.size)} · {formatDate(f.modified)}</span>
                          </div>
                        </div>
                        <div className="cloud-file-actions">
                          <button
                            type="button"
                            className="btn-icon-action"
                            title="Расшифровать в браузере"
                            onClick={() => decryptCloudFileDirectly(filePath, f.name)}
                          >
                            <FileKey2 size={15}/> <span>Расшифровать</span>
                          </button>
                          <a
                            href={`/api/download/${encodeURIComponent(filePath)}`}
                            download={f.name}
                            className="btn-icon-action"
                            title="Скачать на свой компьютер"
                          >
                            <Download size={15}/> <span>Скачать на ПК</span>
                          </a>
                          <button
                            type="button"
                            className="btn-icon-action"
                            title="Переместить файл"
                            onClick={() => openMoveDialog({ ...f, path: filePath }, false)}
                          >
                            <Move size={15} /> <span>Переместить</span>
                          </button>
                          <button
                            type="button"
                            className="btn-icon-action btn-delete"
                            title="Удалить из Modal Volume"
                            onClick={() => setDeleteConfirmTarget({ path: filePath, name: f.name, isFolder: false })}
                          >
                            <Trash2 size={15}/>
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          ) : mode === 'encrypt' ? (
            /* ===================== MODE: ENCRYPT ===================== */
            <form onSubmit={handleEncrypt}>
              <label className="field-label">
                01 <span>ВЫБЕРИТЕ ФАЙЛ ИЛИ ЦЕЛУЮ ПАПКУ (С ВЛОЖЕННЫМИ КАТАЛОГАМИ)</span>
              </label>

              {/* Скрытые инпуты для файлов и папок */}
              <input
                ref={fileInputRef}
                className="file-input"
                type="file"
                multiple
                onChange={e => {
                  if (e.target.files && e.target.files.length === 1) {
                    acceptSingleFile(e.target.files[0]);
                  } else if (e.target.files && e.target.files.length > 1) {
                    handleFolderSelection(e.target.files);
                  }
                }}
              />
              <input
                ref={folderInputRef}
                className="file-input"
                type="file"
                webkitdirectory=""
                directory=""
                multiple
                onChange={e => handleFolderSelection(e.target.files)}
              />

              {/* Кнопки быстрого выбора файла или папки */}
              <div className="pick-actions-row">
                <button
                  type="button"
                  className="pick-btn"
                  onClick={() => {
                    if (fileInputRef.current) {
                      fileInputRef.current.value = '';
                      fileInputRef.current.click();
                    }
                  }}
                >
                  <File size={16} /> Выбрать файл
                </button>
                <button
                  type="button"
                  className="pick-btn"
                  style={{ borderColor: '#48573d', color: '#dcf5b2' }}
                  onClick={() => {
                    if (folderInputRef.current) {
                      folderInputRef.current.value = '';
                      folderInputRef.current.click();
                    }
                  }}
                >
                  <FolderUp size={16} /> Выбрать папку целиком
                </button>
              </div>

              {/* Dropzone */}
              <div
                className={`dropzone ${dragging ? 'dragging' : ''} ${(file || folderData) ? 'has-file' : ''}`}
                onDragOver={e => { e.preventDefault(); setDragging(true); }}
                onDragLeave={() => setDragging(false)}
                onDrop={handleDropOnEncrypt}
              >
                {folderData ? (
                  <div style={{ display: 'flex', flexDirection: 'column', width: '100%', gap: 8 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                      <span className="file-icon"><FolderArchive size={23}/></span>
                      <div className="file-info">
                        <strong>Папка: {folderData.name}</strong>
                        <small>{folderData.files.length} вложенных файлов · {formatBytes(folderData.totalSize)}</small>
                      </div>
                      <span className="file-check"><CheckCircle2 size={19}/></span>
                    </div>

                    <button
                      type="button"
                      className="folder-toggle-btn"
                      onClick={() => setShowFolderList(!showFolderList)}
                    >
                      {showFolderList ? <ChevronUp size={14}/> : <ChevronDown size={14}/>}
                      {showFolderList ? 'Скрыть список файлов' : `Показать файлы (${folderData.files.length})`}
                    </button>

                    {showFolderList && (
                      <div className="folder-preview-box">
                        {folderData.files.slice(0, 50).map((f, i) => (
                          <div key={i} className="folder-file-item">
                            <span className="folder-file-path" title={f.relativePath}>{f.relativePath}</span>
                            <span className="folder-file-size">{formatBytes(f.size)}</span>
                          </div>
                        ))}
                        {folderData.files.length > 50 && (
                          <div style={{ font: '10px var(--mono)', color: '#889381', textAlign: 'center', paddingTop: 4 }}>
                            … и ещё {folderData.files.length - 50} файлов
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                ) : file ? (
                  <>
                    <span className="file-icon"><FileLock2 size={23}/></span>
                    <span className="file-info">
                      <strong>{file.name}</strong>
                      <small>{formatBytes(file.size)} · Готов к шифрованию</small>
                    </span>
                    <span className="file-check"><CheckCircle2 size={19}/></span>
                  </>
                ) : (
                  <>
                    <span className="upload-icon"><Upload size={22}/></span>
                    <strong>Перетащите файл или целую папку сюда</strong>
                    <span className="drop-sub">поддерживаются любые типы файлов и вложенные каталоги</span>
                    <span className="file-types">Шифрование происходит локально в оперативной памяти браузера</span>
                  </>
                )}
              </div>

              {/* Выбор любого расширения для результата */}
              <div style={{ marginTop: 18 }}>
                <label className="field-label" style={{ marginBottom: 6 }}>
                  <Sliders size={13} style={{ color: 'var(--lime)', marginRight: 4 }} />
                  <span>РАСШИРЕНИЕ ЗАШИФРОВАННОГО ФАЙЛА (ЛЮБОЕ)</span>
                </label>
                <div className="extension-selector">
                  {EXTENSION_PRESETS.map(ext => (
                    <button
                      type="button"
                      key={ext}
                      className={`ext-chip ${selectedExt === ext ? 'active' : ''}`}
                      onClick={() => handleExtensionChange(ext)}
                    >
                      {ext}
                    </button>
                  ))}
                  <button
                    type="button"
                    className={`ext-chip ${selectedExt === 'custom' ? 'active' : ''}`}
                    onClick={() => handleExtensionChange('custom')}
                  >
                    Своё имя / расширение
                  </button>
                </div>
                <div className="filename-input-wrap">
                  <span style={{ font: '11px var(--mono)', color: '#889381' }}>Имя на выходе:</span>
                  <input
                    type="text"
                    value={customFilename}
                    onChange={e => setCustomFilename(e.target.value)}
                    placeholder="example.enc"
                  />
                </div>
              </div>

              {/* Пароль любой длины */}
              <label className="field-label password-label">
                02 <span>ПРИДУМАЙТЕ ПАРОЛЬ (ЛЮБАЯ ДЛИНА)</span>
              </label>
              <div className="password-wrap">
                <LockKeyhole size={17} className="password-icon"/>
                <input
                  type={showPassword ? 'text' : 'password'}
                  autoComplete="new-password"
                  value={password}
                  onChange={e => setPassword(e.target.value)}
                  placeholder="Пароль любой длины (1 символ, фраза, любой сложности)"
                  aria-label="Пароль"
                />
                <button
                  type="button"
                  className="reveal"
                  onClick={() => setShowPassword(!showPassword)}
                  aria-label={showPassword ? 'Скрыть пароль' : 'Показать пароль'}
                >
                  {showPassword ? <EyeOff size={17}/> : <Eye size={17}/>}
                </button>
              </div>

              <div className="password-hint">
                {passwordStrengthInfo.class && (
                  <span className={`strength ${passwordStrengthInfo.class}`}><i/><i/><i/></span>
                )}
                <span>{passwordStrengthInfo.label}</span>
                <span className="hint-right">Сохраните пароль — без него расшифровка невозможна</span>
              </div>

              {result && (
                <div className="notice success-notice" role="status" style={{ marginTop: 18 }}>
                  <CheckCircle2 size={18}/>
                  <span>
                    <strong>{result.message}</strong>
                    <small>{result.name} · {formatBytes(result.blob.size)}</small>
                  </span>
                </div>
              )}

              <div className="action-buttons-group">
                {result ? (
                  <>
                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
                      <button type="button" className="primary-action" onClick={downloadResultFile}>
                        <Download size={18}/> Скачать на компьютер
                      </button>
                      <button
                        type="button"
                        className="secondary-action"
                        style={{ borderColor: 'var(--lime)', color: '#d5f4b0' }}
                        onClick={uploadResultToCloud}
                        disabled={uploadingToCloud}
                      >
                        <CloudUpload size={18}/>
                        {uploadingToCloud
                          ? (uploadProgress ? `Загрузка в Modal (${uploadProgress.percent}%)…` : 'Сохранение в Modal...')
                          : 'Сохранить на Modal'}
                      </button>
                    </div>

                    {uploadingToCloud && uploadProgress && (
                      <div className="upload-progress-card">
                        <div className="upload-progress-header">
                          <span className="upload-progress-title">
                            <RefreshCw size={14} className="spin" style={{ color: 'var(--lime)' }} />
                            <span>{uploadProgress.customLabel || <>Отправка в Modal Volume: <strong>{uploadProgress.percent}%</strong></>}</span>
                          </span>
                          {uploadProgress.total > 0 && (
                            <span className="upload-progress-bytes">
                              {formatBytes(uploadProgress.loaded)} / {formatBytes(uploadProgress.total)}
                            </span>
                          )}
                        </div>
                        <div className="upload-progress-track">
                          <div
                            className="upload-progress-bar"
                            style={{ width: `${uploadProgress.percent}%` }}
                          />
                        </div>
                        <div className="upload-progress-actions">
                          <button
                            type="button"
                            className="upload-progress-cancel"
                            onClick={() => uploadAbortRef.current?.()}
                          >
                            Отменить сохранение
                          </button>
                        </div>
                      </div>
                    )}

                    {result && error && (
                      <div className="notice error-notice" role="alert" style={{ marginTop: 12 }}>
                        <AlertCircle size={17}/>
                        <span>{error}</span>
                      </div>
                    )}

                    {result && successMsg && (
                      <div className="notice success-notice" role="status" style={{ marginTop: 12 }}>
                        <CheckCircle2 size={18}/>
                        <span>{successMsg}</span>
                      </div>
                    )}

                    <button type="button" className="secondary-action" onClick={resetForm}>
                      <RotateCcw size={16}/> Зашифровать ещё файл или папку
                    </button>
                  </>
                ) : (
                  <button
                    className="primary-action"
                    type="submit"
                    disabled={busy || (!file && !folderData) || !password}
                  >
                    {busy ? (
                      <><RefreshCw size={18} className="spin"/> {busyMessage || 'Выполняется в браузере…'}</>
                    ) : (
                      <>
                        <ShieldCheck size={18}/>
                        {folderData ? 'Зашифровать папку' : 'Зашифровать файл'}
                        <span className="action-arrow">↗</span>
                      </>
                    )}
                  </button>
                )}
              </div>
            </form>
          ) : (
            /* ===================== MODE: DECRYPT ===================== */
            <form onSubmit={handleDecrypt}>
              <label className="field-label">
                01 <span>ВЫБЕРИТЕ ЗАШИФРОВАННЫЙ ФАЙЛ (ЛЮБОЕ РАСШИРЕНИЕ)</span>
              </label>

              <input
                ref={decryptInputRef}
                className="file-input"
                type="file"
                onChange={e => {
                  if (e.target.files?.[0]) {
                    setFile(e.target.files[0]);
                    setResult(null);
                    setError('');
                    setSuccessMsg('');
                  }
                }}
              />

              <div className="pick-actions-row">
                <button
                  type="button"
                  className="pick-btn"
                  onClick={() => {
                    if (decryptInputRef.current) {
                      decryptInputRef.current.value = '';
                      decryptInputRef.current.click();
                    }
                  }}
                >
                  <File size={16} /> Выбрать с компьютера (любое расширение)
                </button>
                <button
                  type="button"
                  className="pick-btn"
                  style={{ borderColor: 'var(--lime)', color: '#d5f4b0' }}
                  onClick={() => setCloudPickerOpen(!cloudPickerOpen)}
                >
                  <Cloud size={16} /> Выбрать из Modal Volume ({cloudFiles.length})
                </button>
              </div>

              {/* Мини-селектор файлов из Modal Volume */}
              {cloudPickerOpen && (
                <div className="cloud-picker-drawer">
                  <div className="cloud-picker-header">
                    <span>Файлы в вашем защищённом Modal Volume:</span>
                    <button type="button" className="close-btn" onClick={() => setCloudPickerOpen(false)}>✕</button>
                  </div>
                  {cloudFiles.length === 0 ? (
                    <div style={{ padding: '14px', fontSize: 11, color: '#889381' }}>
                      В Modal Volume пока нет сохранённых файлов.
                    </div>
                  ) : (
                    <div className="cloud-picker-list">
                      {cloudFiles.map(cf => (
                        <div
                          key={cf.path || cf.name}
                          className="cloud-picker-item"
                          onClick={() => decryptCloudFileDirectly(cf.path || cf.name, cf.name)}
                        >
                          <span style={{ fontWeight: 600 }}>{cf.name}</span>
                          <span style={{ color: '#889381' }}>{formatBytes(cf.size)}</span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {/* Dropzone для дешифровки */}
              <div
                className={`dropzone ${dragging ? 'dragging' : ''} ${file ? 'has-file' : ''}`}
                onClick={() => {
                  if (decryptInputRef.current) {
                    decryptInputRef.current.value = '';
                    decryptInputRef.current.click();
                  }
                }}
                onDragOver={e => { e.preventDefault(); setDragging(true); }}
                onDragLeave={() => setDragging(false)}
                onDrop={e => {
                  e.preventDefault();
                  setDragging(false);
                  if (e.dataTransfer.files?.[0]) {
                    setFile(e.dataTransfer.files[0]);
                    setResult(null);
                    setError('');
                    setSuccessMsg('');
                  }
                }}
              >
                {file ? (
                  <>
                    <span className="file-icon"><FileKey2 size={23}/></span>
                    <span className="file-info">
                      <strong>{file.name}</strong>
                      <small>{formatBytes(file.size)} · Готов к расшифровке (нажмите для замены)</small>
                    </span>
                    <span className="file-check"><CheckCircle2 size={19}/></span>
                  </>
                ) : (
                  <>
                    <span className="upload-icon"><Upload size={22}/></span>
                    <strong>Перетащите зашифрованный файл сюда</strong>
                    <span className="drop-sub">или <u>выберите на устройстве</u> (любое расширение: .enc, .modalcloud, .vault, .bin, .zip)</span>
                    <span className="file-types">Расшифровка происходит строго в оперативной памяти браузера</span>
                  </>
                )}
              </div>

              {/* Пароль любой длины */}
              <label className="field-label password-label">
                02 <span>ВВЕДИТЕ ПАРОЛЬ РАСШИФРОВКИ</span>
              </label>
              <div className="password-wrap">
                <LockKeyhole size={17} className="password-icon"/>
                <input
                  type={showPassword ? 'text' : 'password'}
                  autoComplete="current-password"
                  value={password}
                  onChange={e => setPassword(e.target.value)}
                  placeholder="Пароль, заданный при шифровании"
                  aria-label="Пароль"
                />
                <button
                  type="button"
                  className="reveal"
                  onClick={() => setShowPassword(!showPassword)}
                  aria-label={showPassword ? 'Скрыть пароль' : 'Показать пароль'}
                >
                  {showPassword ? <EyeOff size={17}/> : <Eye size={17}/>}
                </button>
              </div>

              {result && (
                <div className="notice success-notice" role="status" style={{ marginTop: 18 }}>
                  <CheckCircle2 size={18}/>
                  <span>
                    <strong>{result.message}</strong>
                    <small>{result.name} · {formatBytes(result.blob.size)}</small>
                  </span>
                </div>
              )}

              {/* Если расшифрована папка - отображаем список файлов с возможностью скачать каждый отдельно */}
              {result && result.isFolder && result.filesList && (
                <div style={{ marginTop: 14 }}>
                  <div className="folder-preview-box" style={{ maxHeight: 220 }}>
                    <div style={{ fontSize: 11, fontWeight: 700, color: 'var(--lime)', marginBottom: 8 }}>
                      📁 Распакованные файлы папки ({result.filesList.length}):
                    </div>
                    {result.filesList.map((entry, idx) => (
                      <div key={idx} className="folder-file-item">
                        <span className="folder-file-path" title={entry.path}>{entry.path}</span>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                          <span className="folder-file-size">{formatBytes(entry.size)}</span>
                          {entry.zipEntry && (
                            <button
                              type="button"
                              className="btn-mini-download"
                              title="Скачать этот файл"
                              onClick={() => downloadExtractedFile(entry)}
                            >
                              <Download size={11} />
                            </button>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              <div className="action-buttons-group">
                {result ? (
                  <>
                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
                      <button type="button" className="primary-action" onClick={downloadResultFile}>
                        <Download size={18}/> {result.isFolder ? 'Скачать папку (ZIP)' : 'Скачать на компьютер'}
                      </button>
                      <button
                        type="button"
                        className="secondary-action"
                        style={{ borderColor: 'var(--lime)', color: '#d5f4b0' }}
                        onClick={uploadResultToCloud}
                        disabled={uploadingToCloud}
                      >
                        <CloudUpload size={18}/>
                        {uploadingToCloud
                          ? (uploadProgress ? `Загрузка в Modal (${uploadProgress.percent}%)…` : 'Сохранение в Modal...')
                          : 'Сохранить на Modal'}
                      </button>
                    </div>

                    {uploadingToCloud && uploadProgress && (
                      <div className="upload-progress-card">
                        <div className="upload-progress-header">
                          <span className="upload-progress-title">
                            <RefreshCw size={14} className="spin" style={{ color: 'var(--lime)' }} />
                            <span>{uploadProgress.customLabel || <>Отправка в Modal Volume: <strong>{uploadProgress.percent}%</strong></>}</span>
                          </span>
                          {uploadProgress.total > 0 && (
                            <span className="upload-progress-bytes">
                              {formatBytes(uploadProgress.loaded)} / {formatBytes(uploadProgress.total)}
                            </span>
                          )}
                        </div>
                        <div className="upload-progress-track">
                          <div
                            className="upload-progress-bar"
                            style={{ width: `${uploadProgress.percent}%` }}
                          />
                        </div>
                        <div className="upload-progress-actions">
                          <button
                            type="button"
                            className="upload-progress-cancel"
                            onClick={() => uploadAbortRef.current?.()}
                          >
                            Отменить сохранение
                          </button>
                        </div>
                      </div>
                    )}

                    {result && error && (
                      <div className="notice error-notice" role="alert" style={{ marginTop: 12 }}>
                        <AlertCircle size={17}/>
                        <span>{error}</span>
                      </div>
                    )}

                    {result && successMsg && (
                      <div className="notice success-notice" role="status" style={{ marginTop: 12 }}>
                        <CheckCircle2 size={18}/>
                        <span>{successMsg}</span>
                      </div>
                    )}

                    <button type="button" className="secondary-action" onClick={resetForm}>
                      <RotateCcw size={16}/> Расшифровать другой файл
                    </button>
                  </>
                ) : (
                  <button
                    className="primary-action"
                    type="submit"
                    disabled={busy || !file || !password}
                  >
                    {busy ? (
                      <><RefreshCw size={18} className="spin"/> {busyMessage || 'Выполняется в браузере…'}</>
                    ) : (
                      <>
                        <ShieldCheck size={18}/>
                        Расшифровать
                        <span className="action-arrow">↗</span>
                      </>
                    )}
                  </button>
                )}
              </div>
            </form>
          )}

          <div className="card-footer">
            <Shield size={15}/>
            <span>Zero-Knowledge Vault: файлы шифруются в браузере. Хранение доступно как на вашем ПК, так и на Modal Volume.</span>
          </div>
        </section>

        <section className="principles">
          <div className="section-kicker">BUILT FOR PRIVACY & PERSISTENCE</div>
          <div className="principle-grid">
            <article>
              <span className="principle-icon"><FolderArchive size={19}/></span>
              <h3>Файлы и папки</h3>
              <p>Шифруйте отдельные файлы или целые папки с вложенными подкаталогами. Структура папок сохраняется 100% точно.</p>
            </article>
            <article>
              <span className="principle-icon"><LockKeyhole size={19}/></span>
              <h3>Пароль любой длины</h3>
              <p>Используйте пароль любой длины без искусственных ограничений. Ключ генерируется через PBKDF2-SHA-256 (600 000 итераций).</p>
            </article>
            <article>
              <span className="principle-icon"><HardDrive size={19}/></span>
              <h3>Хранение на ПК и Modal</h3>
              <p>Сохраняйте зашифрованные файлы на свой компьютер или в защищённый Modal Volume с доступом 24/7 с любого устройства.</p>
            </article>
          </div>
        </section>

        <div className="warning-note">
          <AlertCircle size={15}/>
          <p>
            <strong>Любые расширения:</strong> Вы можете выбирать любые расширения файлов (<code>.enc</code>, <code>.modalcloud</code>, <code>.vault</code>, <code>.bin</code>, <code>.zip</code> и другие). Пароль не хранится на сервере — расшифровка без него невозможна.
          </p>
        </div>
      </main>

      {/* Модальное окно: Создание папки */}
      {createFolderModalOpen && (
        <div className="modal-overlay" onClick={() => setCreateFolderModalOpen(false)}>
          <div className="modal-dialog" onClick={e => e.stopPropagation()}>
            <div className="modal-header">
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <FolderPlus size={18} style={{ color: 'var(--lime)' }} />
                <strong>Создать новую папку</strong>
              </div>
              <button type="button" className="close-btn" onClick={() => setCreateFolderModalOpen(false)}>✕</button>
            </div>
            <div className="modal-body">
              <p style={{ fontSize: 12, color: '#889381', margin: '0 0 12px' }}>
                Папка будет создана в: <strong style={{ color: '#d5e2cf' }}>{currentCloudPath ? `/${currentCloudPath}` : '/ (Корневой каталог)'}</strong>
              </p>
              <input
                type="text"
                className="text-input"
                placeholder="Название папки (например: Документы)"
                value={newFolderName}
                onChange={e => setNewFolderName(e.target.value)}
                onKeyDown={e => { if (e.key === 'Enter') handleCreateFolder(); }}
                autoFocus
              />
            </div>
            <div className="modal-footer">
              <button type="button" className="secondary-action" onClick={() => setCreateFolderModalOpen(false)}>
                Отмена
              </button>
              <button
                type="button"
                className="primary-action"
                style={{ width: 'auto', padding: '0 16px' }}
                onClick={handleCreateFolder}
                disabled={!newFolderName.trim() || busy}
              >
                {busy ? 'Создание…' : 'Создать'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Модальное окно: Перемещение файла/папки */}
      {moveModalItem && (
        <div className="modal-overlay" onClick={() => setMoveModalItem(null)}>
          <div className="modal-dialog" onClick={e => e.stopPropagation()}>
            <div className="modal-header">
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <Move size={18} style={{ color: 'var(--lime)' }} />
                <strong>Переместить «{moveModalItem.name}»</strong>
              </div>
              <button type="button" className="close-btn" onClick={() => setMoveModalItem(null)}>✕</button>
            </div>
            <div className="modal-body">
              <p style={{ fontSize: 12, color: '#889381', margin: '0 0 10px' }}>
                Выберите целевую папку в Modal Volume:
              </p>
              <select
                className="text-input"
                value={moveTargetFolder}
                onChange={e => setMoveTargetFolder(e.target.value)}
              >
                <option value="">📁 / (Корневой каталог хранилища)</option>
                {allCloudFoldersList.map(folderPath => (
                  <option key={folderPath} value={folderPath}>
                    📁 /{folderPath}
                  </option>
                ))}
              </select>

              <div style={{ marginTop: 14 }}>
                <span style={{ fontSize: 11, color: '#929b8e', display: 'block', marginBottom: 6 }}>
                  Или создайте новую подпапку и переместите в неё:
                </span>
                <input
                  type="text"
                  className="text-input"
                  placeholder="Имя новой подпапки (необязательно)"
                  value={moveCustomNewFolder}
                  onChange={e => setMoveCustomNewFolder(e.target.value)}
                />
              </div>
            </div>
            <div className="modal-footer">
              <button type="button" className="secondary-action" onClick={() => setMoveModalItem(null)}>
                Отмена
              </button>
              <button
                type="button"
                className="primary-action"
                style={{ width: 'auto', padding: '0 16px' }}
                onClick={handleExecuteMove}
                disabled={busy}
              >
                {busy ? 'Перемещение…' : 'Переместить сюда'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Модальное окно: Подтверждение удаления папки или файла */}
      {deleteConfirmTarget && (
        <div className="modal-overlay" onClick={() => setDeleteConfirmTarget(null)}>
          <div className="modal-dialog" onClick={e => e.stopPropagation()}>
            <div className="modal-header">
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <AlertCircle size={18} style={{ color: '#ef4444' }} />
                <strong>
                  {deleteConfirmTarget.isFolder
                    ? `Удаление папки «${deleteConfirmTarget.name}»`
                    : `Удаление файла «${deleteConfirmTarget.name}»`}
                </strong>
              </div>
              <button type="button" className="close-btn" onClick={() => setDeleteConfirmTarget(null)}>✕</button>
            </div>
            <div className="modal-body">
              {deleteConfirmTarget.isFolder ? (
                deleteConfirmTarget.count > 0 ? (
                  <div>
                    <p style={{ fontSize: 13, color: '#fca5a5', margin: '0 0 10px', fontWeight: 600 }}>
                      Внимание! Папка не пуста и содержит {deleteConfirmTarget.count} {deleteConfirmTarget.count === 1 ? 'объект' : (deleteConfirmTarget.count >= 2 && deleteConfirmTarget.count <= 4) ? 'объекта' : 'объектов'}.
                    </p>
                    <p style={{ fontSize: 12, color: '#889381', margin: 0 }}>
                      При подтверждении папка и всё её вложенное содержимое будут безвозвратно удалены из Modal Volume.
                    </p>
                  </div>
                ) : (
                  <p style={{ fontSize: 13, color: '#d5dcd2', margin: 0 }}>
                    Вы действительно хотите удалить эту пустую папку из Modal Volume?
                  </p>
                )
              ) : (
                <p style={{ fontSize: 13, color: '#d5dcd2', margin: 0 }}>
                  Вы действительно хотите удалить файл «{deleteConfirmTarget.name}» из Modal Volume?
                </p>
              )}
            </div>
            <div className="modal-footer">
              <button type="button" className="secondary-action" onClick={() => setDeleteConfirmTarget(null)}>
                Отмена
              </button>
              <button
                type="button"
                className="btn-danger-confirm"
                onClick={() => {
                  if (deleteConfirmTarget.isFolder) {
                    handleDeleteFolder(deleteConfirmTarget, deleteConfirmTarget.count > 0);
                  } else {
                    handleDeleteFileConfirm(deleteConfirmTarget);
                  }
                }}
              >
                {deleteConfirmTarget.isFolder && deleteConfirmTarget.count > 0 ? 'Удалить вместе с содержимым' : 'Удалить'}
              </button>
            </div>
          </div>
        </div>
      )}

      <footer className="footer">
        <span>© 2026 MODALCLOUD · MODAL VOLUME & LOCAL STORAGE</span>
        <span>ZERO-KNOWLEDGE VAULT <span className="footer-heart">✳</span></span>
      </footer>
    </div>
  );
}

createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);
