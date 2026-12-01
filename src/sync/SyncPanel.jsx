/**
 * Панель синхронизации папки с облачным хранилищем.
 *
 * Сценарий: пользователь один раз выбирает папку в Проводнике → браузер
 * запоминает её (File System Access API) → при следующих синхронизациях
 * папку выбирать заново не нужно, достаточно подтвердить доступ.
 *
 * Если браузер не умеет открывать Проводник (Firefox, Safari), остаётся
 * запасной путь — обычный выбор папки через input webkitdirectory. Тогда
 * папку придётся выбирать заново при каждой синхронизации.
 *
 * Обратной выкачки нет: облако — одностороннее зеркало локальной папки.
 */

import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  X, Check, AlertCircle, LoaderCircle, Upload, Trash2,
  FolderOpen, FolderInput, RefreshCw, ShieldCheck
} from 'lucide-react';
import { buildPlan, detectRootName, executePlan } from './runner.js';
import { syncScope } from './plan.js';
import {
  clearFolder, loadFolder, queryFolderPermission,
  requestFolderPermission, saveFolder
} from './folderStore.js';
import { collectFiles, isDirectoryPickerSupported, pickDirectory } from './directory.js';
import './sync.css';

const MAX_LIST = 60;

function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 Б';
  if (bytes < 1024) return `${bytes} Б`;
  if (bytes < 1024 ** 2) return `${(bytes / 1024).toFixed(1)} КБ`;
  if (bytes < 1024 ** 3) return `${(bytes / 1024 ** 2).toFixed(1)} МБ`;
  return `${(bytes / 1024 ** 3).toFixed(2)} ГБ`;
}

function FileRow({ name, size, extra }) {
  return (
    <div className="mc-sync-row" title={name}>
      <span className="mc-sync-row-name">{name}</span>
      {size !== undefined ? <span className="mc-sync-row-size">{formatBytes(size)}</span> : null}
      {extra ? <span className="mc-sync-row-tag">{extra}</span> : null}
    </div>
  );
}

export default function SyncPanel({
  cloudPath = '',
  masterPassword = '',
  keyId = null,
  onClose = null,
  onFinished = null
}) {
  const [phase, setPhase] = useState('folder');
  const [withHash, setWithHash] = useState(false);
  const [deleteRemoved, setDeleteRemoved] = useState(true);
  const [files, setFiles] = useState(null);
  const [folder, setFolder] = useState(null);
  const [permission, setPermission] = useState('unknown');
  const [state, setState] = useState(null);
  const [progress, setProgress] = useState(null);
  const [report, setReport] = useState(null);
  const [error, setError] = useState('');

  const fallbackRef = useRef(null);
  const syncAbortRef = useRef(null);

  // ---------- Запомненная папка ----------

  useEffect(() => {
    let cancelled = false;

    (async () => {
      setPhase('folder');
      setError('');
      setState(null);
      setReport(null);

      const saved = await loadFolder(cloudPath);
      if (cancelled) return;

      if (!saved || !saved.handle) {
        setFolder(null);
        setFiles(null);
        setPermission(isDirectoryPickerSupported() ? 'unknown' : 'unsupported');
        return;
      }

      setFolder({ name: saved.name, cloudBase: saved.cloudBase, ephemeral: false });

      const perm = await queryFolderPermission(saved.handle);
      if (cancelled) return;
      setPermission(perm);

      if (perm !== 'granted') {
        setFiles(null);
        return;
      }

      setPhase('scanning');
      const collected = await collectFiles(saved.handle);
      if (cancelled) return;

      if (!collected.files.length) {
        setError('В папке нет файлов.');
        setFiles(null);
        setPhase('folder');
        return;
      }
      setFiles(collected.files);
    })().catch((err) => {
      if (cancelled) return;
      setError(err && err.message ? err.message : 'Не удалось прочитать запомненную папку.');
      setPhase('error');
    });

    return () => { cancelled = true; };
  }, [cloudPath]);

  // ---------- План дельт ----------

  useEffect(() => {
    let cancelled = false;
    if (!files || !files.length) return undefined;

    setPhase('scanning');
    setError('');

    buildPlan({ files, cloudBase: cloudPath, withHash })
      .then((result) => {
        if (cancelled) return;
        setState(result);
        setPhase('plan');
      })
      .catch((err) => {
        if (cancelled) return;
        setError(err && err.message ? err.message : 'Не удалось проанализировать папку.');
        setPhase('error');
      });

    return () => { cancelled = true; };
  }, [files, cloudPath, withHash]);

  // ---------- Действия ----------

  const chooseFolder = useCallback(async () => {
    setError('');
    try {
      const handle = await pickDirectory();
      await saveFolder({ handle, cloudBase: cloudPath, name: handle.name });
      setFolder({ name: handle.name, cloudBase: cloudPath, ephemeral: false });
      setPermission('granted');
      setPhase('scanning');

      const collected = await collectFiles(handle);
      if (!collected.files.length) {
        setError('В выбранной папке нет файлов.');
        setFiles(null);
        setPhase('folder');
        return;
      }
      setFiles(collected.files);
    } catch (err) {
      if (err && err.name === 'AbortError') {
        setPhase('folder');
        return;
      }
      setError(err && err.message ? err.message : 'Не удалось выбрать папку.');
      setPhase('error');
    }
  }, [cloudPath]);

  const restoreAccess = useCallback(async () => {
    setError('');
    const saved = await loadFolder(cloudPath);
    if (!saved || !saved.handle) {
      setFolder(null);
      setPermission('unknown');
      setPhase('folder');
      return;
    }

    setPhase('scanning');
    const perm = await requestFolderPermission(saved.handle);
    setPermission(perm);

    if (perm !== 'granted') {
      setError(
        perm === 'denied'
          ? 'Браузер запретил доступ к папке. Выберите папку заново.'
          : 'Доступ к папке не получен. Выберите папку заново.'
      );
      setFiles(null);
      setPhase('folder');
      return;
    }

    const collected = await collectFiles(saved.handle);
    if (!collected.files.length) {
      setError('В папке нет файлов.');
      setFiles(null);
      setPhase('folder');
      return;
    }
    setFiles(collected.files);
  }, [cloudPath]);

  const forgetFolder = useCallback(async () => {
    await clearFolder(cloudPath);
    setFolder(null);
    setFiles(null);
    setState(null);
    setError('');
    setPermission(isDirectoryPickerSupported() ? 'unknown' : 'unsupported');
    setPhase('folder');
  }, [cloudPath]);

  const handleFallbackFiles = useCallback((event) => {
    const picked = Array.from(event.target.files || []);
    event.target.value = '';
    if (!picked.length) return;
    setFolder({
      name: detectRootName(picked) || 'Выбранная папка',
      cloudBase: cloudPath,
      ephemeral: true
    });
    setPermission('granted');
    setFiles(picked);
  }, [cloudPath]);

  const apply = useCallback(async () => {
    if (!state) return;
    setPhase('running');
    setProgress({
      phase: 'upload',
      index: 0,
      completed: 0,
      total: state.plan.upload.length,
      activeCount: 0,
      activeNames: [],
      name: '',
      percent: 0,
      waitingForNetwork: false,
      customLabel: ''
    });
    try {
      const result = await executePlan({
        ...state,
        masterPassword,
        keyId,
        deleteRemoved,
        concurrency: 4,
        abortRef: syncAbortRef,
        onProgress: setProgress
      });
      setReport(result);
      setPhase('done');
      if (onFinished) onFinished();
    } catch (err) {
      setError(err && err.message ? err.message : 'Синхронизация прервана.');
      setPhase('error');
    } finally {
      syncAbortRef.current = null;
    }
  }, [state, masterPassword, keyId, deleteRemoved, onFinished]);

  const cancelSync = useCallback(() => {
    if (typeof syncAbortRef.current === 'function') {
      syncAbortRef.current();
    }
  }, []);

  const plan = state ? state.plan : null;
  const scope = state ? state.scope : syncScope(folder ? folder.name : '', cloudPath);
  const uploadList = plan ? plan.upload : [];
  const removeList = plan ? plan.remove : [];
  const skippedCount = state ? state.skipped.length : 0;

  // ---------- Отрисовка ----------

  const renderFolder = () => (
    <>
      {folder ? (
        <div className="mc-sync-folder">
          <FolderInput size={16}/>
          <div className="mc-sync-folder-info">
            <strong title={folder.name}>{folder.name}</strong>
            <span>
              {folder.ephemeral
                ? 'Выбрана вручную — в следующий раз придётся выбрать заново'
                : 'Запомнена в браузере — синхронизация запускается без повторного выбора'}
            </span>
          </div>
          {folder.ephemeral ? null : (
            <button
              type="button"
              className="mc-icon-btn"
              onClick={forgetFolder}
              title="Забыть папку"
            >
              <X size={14}/>
            </button>
          )}
        </div>
      ) : null}

      {permission === 'prompt' && folder ? (
        <>
          <p className="mc-sync-note">
            После перезагрузки страницы браузер просит заново подтвердить доступ к папке.
            Нажмите кнопку — доступ восстановится, повторно выбирать папку не придётся.
          </p>
          <button type="button" className="mc-btn primary" onClick={restoreAccess}>
            <ShieldCheck size={14}/> Восстановить доступ
          </button>
        </>
      ) : null}

      {permission === 'denied' ? (
        <div className="mc-sync-empty danger">
          <AlertCircle size={15}/> Браузер запретил доступ к папке — выберите её заново.
        </div>
      ) : null}

      {permission === 'unsupported' ? (
        <div className="mc-sync-empty">
          <AlertCircle size={15}/>
          Браузер не умеет открывать Проводник для выбора папки (нужен Chrome или Edge).
          Ниже — обычный способ выбора, но папку придётся указывать заново при каждой синхронизации.
        </div>
      ) : null}

      {error ? (
        <div className="mc-sync-empty danger">
          <AlertCircle size={15}/> {error}
        </div>
      ) : null}

      <div className="mc-sync-choose">
        {isDirectoryPickerSupported() ? (
          <button type="button" className="mc-btn primary" onClick={chooseFolder}>
            <FolderOpen size={14}/> {folder && !folder.ephemeral ? 'Выбрать другую папку' : 'Выбрать папку в Проводнике'}
          </button>
        ) : null}
        <label className="mc-sync-fallback">
          Выбрать папку обычным способом
          <input
            ref={fallbackRef}
            type="file"
            webkitdirectory=""
            directory=""
            multiple
            hidden
            onChange={handleFallbackFiles}
          />
        </label>
      </div>

      <p className="mc-sync-note">
        Облако становится зеркалом выбранной папки: новые и изменённые файлы отправляются,
        а удалённые локально — убираются из облака.
      </p>
    </>
  );

  const renderPlan = () => (
    <>
      <div className="mc-sync-summary">
        <div className="mc-sync-stat">
          <strong>{plan.newCount}</strong>
          <span>новых</span>
        </div>
        <div className="mc-sync-stat">
          <strong>{plan.changedCount}</strong>
          <span>изменённых</span>
        </div>
        <div className="mc-sync-stat">
          <strong>{plan.unchanged.length}</strong>
          <span>без изменений</span>
        </div>
        <div className="mc-sync-stat danger">
          <strong>{removeList.length}</strong>
          <span>удалить из облака</span>
        </div>
      </div>

      <p className="mc-sync-note">
        Зеркало: <code>{cloudPath || 'корень хранилища'}/{state.rootName}</code>
        {skippedCount ? ` · пропущено служебных файлов: ${skippedCount}` : ''}
      </p>

      {uploadList.length ? (
        <div className="mc-sync-block">
          <div className="mc-sync-block-head">
            <Upload size={13}/> Отправить в облако ({uploadList.length})
          </div>
          <div className="mc-sync-list">
            {uploadList.slice(0, MAX_LIST).map((item) => (
              <FileRow
                key={item.relPath}
                name={item.relPath}
                size={item.size}
                extra={item.reason === 'new' ? 'новый' : 'изменён'}
              />
            ))}
            {uploadList.length > MAX_LIST ? (
              <div className="mc-sync-more">и ещё {uploadList.length - MAX_LIST}…</div>
            ) : null}
          </div>
        </div>
      ) : (
        <div className="mc-sync-empty">
          <Check size={15}/> Все файлы в облаке актуальны — загружать нечего.
        </div>
      )}

      {removeList.length ? (
        <div className="mc-sync-block">
          <div className="mc-sync-block-head">
            <Trash2 size={13}/> Удалить из облака ({removeList.length})
          </div>
          <div className="mc-sync-list">
            {removeList.slice(0, MAX_LIST).map((item) => (
              <FileRow key={item.relPath} name={item.relPath} extra="нет локально" />
            ))}
            {removeList.length > MAX_LIST ? (
              <div className="mc-sync-more">и ещё {removeList.length - MAX_LIST}…</div>
            ) : null}
          </div>
        </div>
      ) : null}

      <label className="mc-sync-check">
        <input
          type="checkbox"
          checked={deleteRemoved}
          disabled={!removeList.length}
          onChange={(event) => setDeleteRemoved(event.target.checked)}
        />
        <span>Удалять в облаке файлы, удалённые локально ({removeList.length})</span>
      </label>

      <label className="mc-sync-check">
        <input
          type="checkbox"
          checked={withHash}
          onChange={(event) => setWithHash(event.target.checked)}
        />
        <span>Точная сверка по SHA-256 (медленнее, но находит правки с тем же размером)</span>
      </label>
    </>
  );

  const renderRunning = () => {
    const isDelete = progress && progress.phase === 'delete';
    const waiting = Boolean(progress && progress.waitingForNetwork);
    const phaseLabel = waiting
      ? 'Ожидание восстановления сети…'
      : (isDelete ? 'Удаление из облака' : 'Загрузка в облако');
    const total = progress && progress.total ? progress.total : 1;
    const completed = progress && typeof progress.completed === 'number'
      ? progress.completed
      : (progress ? progress.index : 0);
    const activeCount = progress && progress.activeCount ? progress.activeCount : 0;
    const activeNames = progress && Array.isArray(progress.activeNames) ? progress.activeNames : [];
    const percent = isDelete
      ? Math.round((completed / Math.max(1, total)) * 100)
      : (progress ? progress.percent || 0 : 0);

    const activeText = waiting && progress.customLabel
      ? progress.customLabel
      : (activeNames.length > 1
        ? `${activeNames[0]} и ещё ${activeNames.length - 1}`
        : (activeNames[0] || (progress && progress.name) || '…'));

    return (
      <div className="mc-sync-running">
        <div className="mc-sync-running-head">
          <LoaderCircle size={16} className="mc-spin"/>
          <span>{phaseLabel}</span>
          <span className="mc-sync-running-count">
            Очередь: {completed} / {total} ({percent}%)
            {activeCount > 1 ? ` · потоков: ${activeCount}` : ''}
          </span>
        </div>
        <div className="mc-sync-bar"><span style={{ width: `${Math.min(100, percent)}%` }}/></div>
        <div className="mc-sync-running-file" title={activeNames.join(', ') || (progress ? progress.name : '')}>
          {activeText}
        </div>
        <p className="mc-sync-note">
          {waiting
            ? 'Связь прервана. Загрузка автоматически продолжится с того же места, как только интернет вернётся.'
            : 'Не закрывайте вкладку — передача идёт в облако (до 4 потоков одновременно).'}
        </p>
      </div>
    );
  };

  const renderDone = () => (
    <>
      <div className="mc-sync-summary">
        <div className="mc-sync-stat">
          <strong>{report.uploaded}</strong>
          <span>загружено</span>
        </div>
        <div className="mc-sync-stat">
          <strong>{report.updated}</strong>
          <span>обновлено</span>
        </div>
        <div className="mc-sync-stat">
          <strong>{report.skipped}</strong>
          <span>без изменений</span>
        </div>
        <div className="mc-sync-stat">
          <strong>{report.deleted}</strong>
          <span>удалено</span>
        </div>
      </div>

      {report.failed.length ? (
        <div className="mc-sync-block">
          <div className="mc-sync-block-head danger">
            <AlertCircle size={13}/> Ошибки ({report.failed.length})
          </div>
          <div className="mc-sync-list">
            {report.failed.slice(0, MAX_LIST).map((item, index) => (
              <FileRow key={`${item.path}-${index}`} name={item.path} extra={item.error} />
            ))}
          </div>
        </div>
      ) : (
        <div className="mc-sync-empty success">
          <Check size={15}/> Синхронизация завершена без ошибок.
        </div>
      )}
    </>
  );

  const renderError = () => (
    <div className="mc-sync-empty danger">
      <AlertCircle size={16}/> {error}
    </div>
  );

  return (
    <div className="mc-modal-backdrop" onClick={() => (phase === 'running' ? null : onClose && onClose())}>
      <div className="mc-modal mc-modal-sync" onClick={(event) => event.stopPropagation()}>
        <div className="mc-modal-head">
          <div className="mc-sync-title">
            <FolderOpen size={15}/>
            <strong>Синхронизация папки</strong>
            <span className="mc-sub">
              {cloudPath ? `в «${cloudPath}»` : 'в корень хранилища'}
              {folder ? ` · папка «${folder.name}»` : ''}
            </span>
          </div>
          <div className="mc-modal-actions">
            <button
              type="button"
              className="mc-icon-btn"
              onClick={() => onClose && onClose()}
              disabled={phase === 'running'}
              title="Закрыть"
            >
              <X size={16}/>
            </button>
          </div>
        </div>

        <div className="mc-modal-body mc-sync-body">
          {phase === 'folder' ? renderFolder() : null}
          {phase === 'scanning' ? (
            <div className="mc-preview-loading">
              <LoaderCircle size={20} className="mc-spin"/> Анализ папки…
            </div>
          ) : null}
          {phase === 'plan' ? renderPlan() : null}
          {phase === 'running' ? renderRunning() : null}
          {phase === 'done' ? renderDone() : null}
          {phase === 'error' ? renderError() : null}
        </div>

        <div className="mc-modal-actions mc-sync-actions">
          {phase === 'folder' ? (
            <button type="button" className="mc-btn small" onClick={() => onClose && onClose()}>Закрыть</button>
          ) : null}
          {phase === 'plan' ? (
            <>
              <button type="button" className="mc-btn small" onClick={() => onClose && onClose()}>Отмена</button>
              <button
                type="button"
                className="mc-btn primary"
                onClick={apply}
                disabled={!uploadList.length && !(deleteRemoved && removeList.length)}
              >
                <RefreshCw size={14}/> Синхронизировать
              </button>
            </>
          ) : null}
          {phase === 'running' ? (
            <>
              <span className="mc-sub">
                {progress && progress.waitingForNetwork ? 'Ожидание сети…' : 'Идёт передача…'}
              </span>
              <button type="button" className="mc-btn small" onClick={cancelSync}>
                Отменить
              </button>
            </>
          ) : null}
          {phase === 'done' ? (
            <button type="button" className="mc-btn primary" onClick={() => onClose && onClose()}>Готово</button>
          ) : null}
          {phase === 'error' ? (
            <>
              <button type="button" className="mc-btn small" onClick={() => onClose && onClose()}>Закрыть</button>
              <button type="button" className="mc-btn primary" onClick={() => setPhase(files && files.length ? 'plan' : 'folder')}>
                {files && files.length ? 'К плану' : 'К выбору папки'}
              </button>
            </>
          ) : null}
        </div>
      </div>
    </div>
  );
}
