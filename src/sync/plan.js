/**
 * Планирование односторонней синхронизации папки с облачным хранилищем.
 *
 * Вариант A (one-way push): браузер отправляет в облако только новые и
 * изменённые файлы, а файлы, удалённые локально, убирает из облака.
 * Обратной выкачки нет — облако остаётся «зеркалом» выбранной локальной папки.
 *
 * Что считается изменением файла:
 *   - размер отличается от записанного в манифест;
 *   - время модификации отличается от записанного в манифест;
 *   - SHA-256 отличается (если хеш был посчитан при прошлой синхронизации
 *     или включён режим точной сверки).
 *
 * Модуль не зависит от браузера — его можно проверять обычным node --test.
 */

export const SYNC_SCHEMA_VERSION = 1;

/** Файлы крупнее этого предела не хешируются: для них достаточно размера и времени. */
export const HASH_LIMIT_BYTES = 32 * 1024 * 1024;

/** Приводит путь к каноническому виду: прямые слэши, без «.», «..» и пустых сегментов. */
export function normalizeRelPath(value) {
  const raw = String(value ?? '').replace(/\\/g, '/');
  return raw
    .split('/')
    .map((part) => part.trim())
    .filter((part) => part && part !== '.' && part !== '..')
    .join('/');
}

/** Имя корневой папки по полю webkitRelativePath: «Документы/под/a.txt» → «Документы». */
export function rootNameOf(webkitRelativePath) {
  const normalized = normalizeRelPath(webkitRelativePath);
  if (!normalized) return '';
  const index = normalized.indexOf('/');
  return index === -1 ? normalized : normalized.slice(0, index);
}

/** Путь файла внутри корневой папки: «Документы/под/a.txt» → «под/a.txt». */
export function relPathInsideRoot(webkitRelativePath) {
  const normalized = normalizeRelPath(webkitRelativePath);
  const root = rootNameOf(normalized);
  if (!root) return '';
  if (normalized === root) return '';
  return normalized.slice(root.length + 1);
}

/** Соединяет части пути хранилища, пропуская пустые. */
export function joinCloudPath(...parts) {
  return parts
    .map((part) => normalizeRelPath(part))
    .filter(Boolean)
    .join('/');
}

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder();

function truncateUtf8Bytes(text, maxBytes) {
  const bytes = utf8Encoder.encode(text);
  if (bytes.length <= maxBytes) return text;
  let end = maxBytes;
  // Откатываемся до начала последнего полного символа UTF-8.
  while (end > 0 && (bytes[end] & 0xc0) === 0x80) {
    end -= 1;
  }
  return utf8Decoder.decode(bytes.subarray(0, end));
}

/**
 * Безопасное имя объекта — повторяет правила сервера (sanitize_filename):
 * только буквы, цифры, точка, дефис, подчёркивание и пробел, до 200 байт UTF-8.
 */
export function sanitizeCloudName(name) {
  const base = String(name ?? '').split(/[\\/]/).pop() || '';
  const clean = [...base]
    .filter((char) => /[\p{L}\p{N}._\- ]/u.test(char))
    .join('')
    .replace(/^[. ]+|[. ]+$/g, '');
  const suffix = '.modalcloud';
  if (clean.toLowerCase().endsWith(suffix) && clean.length > suffix.length) {
    const stem = clean.slice(0, -suffix.length).replace(/[. ]+$/g, '');
    const trimmedStem = truncateUtf8Bytes(stem, 200 - suffix.length).replace(/[. ]+$/g, '') || 'vault_file';
    return `${trimmedStem}${clean.slice(-suffix.length)}`;
  }
  return truncateUtf8Bytes(clean, 200).replace(/[. ]+$/g, '');
}

/** Имя контейнера для локального файла: безопасное имя с суффиксом .modalcloud (до 200 байт UTF-8). */
export function containerNameFor(filename) {
  const base = String(filename ?? '').split(/[\\/]/).pop() || 'file';
  const clean = sanitizeCloudName(base) || 'vault_file';
  const suffix = '.modalcloud';
  if (clean.toLowerCase().endsWith(suffix) && clean.length > suffix.length) {
    const stem = clean.slice(0, -suffix.length).replace(/[. ]+$/g, '');
    const trimmed = truncateUtf8Bytes(stem, 200 - suffix.length).replace(/[. ]+$/g, '') || 'vault_file';
    return `${trimmed}${suffix}`;
  }
  const trimmed = truncateUtf8Bytes(clean, 200 - suffix.length).replace(/[. ]+$/g, '') || 'vault_file';
  return `${trimmed}${suffix}`;
}

/**
 * Предсказывает облачный путь контейнера (сервер подтверждает его в ответе).
 *
 * relPath — путь файла внутри зеркала целиком, вместе с именем файла.
 */
export function cloudPathFor({ cloudBase = '', rootName = '', relPath = '' } = {}) {
  const segments = normalizeRelPath(relPath).split('/').filter(Boolean);
  const fileName = segments.pop() || 'file';
  const directory = segments
    .map((part) => sanitizeCloudName(part))
    .filter(Boolean)
    .join('/');
  const root = sanitizeCloudName(rootName);
  const parts = [joinCloudPath(cloudBase), root, directory].filter(Boolean);
  return `${parts.join('/')}/${containerNameFor(fileName)}`;
}

/** Идентификатор «зеркала»: папка + облачная база. Разные папки не мешают друг другу. */
export function syncScope(rootName, cloudBase = '') {
  return `${rootName || 'root'}||${joinCloudPath(cloudBase)}`;
}

/** Отпечаток файла для манифеста. */
export function fingerprintOf(file) {
  return {
    size: Number(file?.size ?? 0),
    mtimeMs: Number.isFinite(file?.mtimeMs) ? file.mtimeMs : null,
    hash: file?.hash || null
  };
}

/** Совпадают ли два отпечатка (null-хеш не мешает сравнению). */
export function isSameFingerprint(left, right) {
  if (!left || !right) return false;
  if (Number(left.size ?? 0) !== Number(right.size ?? 0)) return false;
  if (left.mtimeMs !== null && right.mtimeMs !== null && left.mtimeMs !== right.mtimeMs) return false;
  if (left.hash && right.hash && left.hash !== right.hash) return false;
  return true;
}

/**
 * Строит план дельт.
 *
 * localFiles — [{ relPath, name, size, mtimeMs, hash }]
 * manifest   — { files: { relPath: { size, mtimeMs, hash, cloudPath } } }
 *
 * Возвращает:
 *   upload    — файлы, которые нужно отправить в облако (новые или изменённые);
 *   unchanged — файлы, совпадающие с манифестом (повторно не отправляются);
 *   remove    — файлы, которые были в манифесте, но локально исчезли.
 */
export function computeSyncPlan({ localFiles = [], manifest = null, cloudBase = '', rootName = '' }) {
  const stored = manifest && manifest.files && typeof manifest.files === 'object' ? manifest.files : {};
  const upload = [];
  const unchanged = [];
  const seen = new Set();

  for (const file of localFiles) {
    const relPath = file.relPath;
    if (!relPath) continue;
    seen.add(relPath);

    const previous = stored[relPath];
    const cloudPath = (previous && previous.cloudPath)
      || cloudPathFor({ cloudBase, rootName, relPath });
    const containerName = containerNameFor(file.name);

    if (!previous) {
      upload.push({ ...file, reason: 'new', cloudPath, containerName });
      continue;
    }

    const changed = !isSameFingerprint(previous, fingerprintOf(file));
    if (changed) upload.push({ ...file, reason: 'changed', cloudPath, containerName });
    else unchanged.push({ relPath, name: file.name, cloudPath, containerName });
  }

  const remove = [];
  for (const [relPath, entry] of Object.entries(stored)) {
    if (seen.has(relPath)) continue;
    remove.push({
      relPath,
      name: entry && entry.name ? entry.name : relPath.split('/').pop(),
      cloudPath: (entry && entry.cloudPath) || ''
    });
  }

  return {
    upload,
    unchanged,
    remove,
    total: localFiles.length,
    newCount: upload.filter((item) => item.reason === 'new').length,
    changedCount: upload.filter((item) => item.reason === 'changed').length
  };
}
