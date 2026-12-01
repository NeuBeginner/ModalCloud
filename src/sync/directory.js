/**
 * Выбор папки в Проводнике и обход её содержимого (File System Access API).
 *
 * API доступен только в Chromium (Chrome, Edge) и только в защищённом
 * контексте (HTTPS или localhost). В остальных браузерах синхронизация
 * работает через обычный выбор папки (input webkitdirectory) — там папку
 * приходится выбирать заново при каждой синхронизации.
 *
 * Модуль не зависит от React и может проверяться обычным node --test:
 * collectFiles работает с любым объектом, у которого есть name и values().
 */

/** Умеет ли браузер открывать Проводник для выбора папки. */
export function isDirectoryPickerSupported() {
  try {
    return typeof window !== 'undefined' && typeof window.showDirectoryPicker === 'function';
  } catch (_) {
    return false;
  }
}

/**
 * Открывает системный диалог выбора папки.
 * Вызывать только из обработчика клика пользователя (нужен user activation).
 */
export async function pickDirectory(options = {}) {
  if (!isDirectoryPickerSupported()) {
    throw new Error('Браузер не умеет открывать Проводник для выбора папки. Используйте Chrome или Edge.');
  }
  return await window.showDirectoryPicker({ mode: 'read', ...options });
}

/**
 * Проставляет файлу путь относительно корня папки — как это делает
 * webkitRelativePath у обычного выбора папки. Общий сканер синхронизации
 * работает по этому полю, поэтому оба способа выбора совместимы.
 */
function withRelativePath(file, relPath) {
  try {
    Object.defineProperty(file, 'webkitRelativePath', {
      value: relPath,
      configurable: true,
      enumerable: true,
      writable: false
    });
  } catch (_) {
    /* браузер не разрешил своё свойство — путь возьмётся из имени файла */
  }
  return file;
}

/**
 * Рекурсивно собирает файлы папки.
 *
 * Возвращает:
 *   files      — массив File с проставленным webkitRelativePath;
 *   skipped    — список пропущенных служебных путей;
 *   rootName   — имя корневой папки (используется как имя зеркала).
 *
 * Каталоги и файлы, чьё имя начинается с точки, пропускаются: такие пути
 * сервер не принимает, и в манифесте им не место.
 */
export async function collectFiles(dirHandle, { rootName = '', skipHidden = true } = {}) {
  const root = rootName || (dirHandle && dirHandle.name) || '';
  const files = [];
  const skipped = [];

  if (!dirHandle || typeof dirHandle.values !== 'function') {
    throw new Error('Папка недоступна: не удалось прочитать её содержимое.');
  }

  await walk(dirHandle, root, '', files, skipped, skipHidden);

  return { files, skipped, rootName: root };
}

async function walk(handle, root, prefix, files, skipped, skipHidden) {
  for await (const entry of handle.values()) {
    const name = entry && entry.name ? entry.name : '';
    if (!name) continue;

    if (skipHidden && name.startsWith('.')) {
      skipped.push({ path: `${prefix}${name}`, reason: 'служебный путь' });
      continue;
    }

    if (entry.kind === 'directory') {
      const child = typeof entry.values === 'function' ? entry : await handle.getDirectoryHandle(name);
      await walk(child, root, `${prefix}${name}/`, files, skipped, skipHidden);
      continue;
    }

    const file = await entry.getFile();
    files.push(withRelativePath(file, `${root}/${prefix}${name}`));
  }
}
