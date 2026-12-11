const encoder = new TextEncoder();
const decoder = new TextDecoder();
const MAGIC = 'MODALCLOUD';
const VERSION = 2;
const SUPPORTED_VERSIONS = new Set([1, 2, 3]);
const ITERATIONS = 600000;

export function bytesToBase64(bytes) {
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

export function base64ToBytes(value) {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function safeBase64ToBytes(value, fieldName) {
  if (typeof value !== 'string' || !value) {
    throw new Error(`Поле "${fieldName}" отсутствует или имеет неверный формат.`);
  }
  try {
    return base64ToBytes(value);
  } catch {
    throw new Error(`Поле "${fieldName}" содержит повреждённые base64-данные.`);
  }
}

async function deriveKey(password, salt, iterations = ITERATIONS) {
  const material = await crypto.subtle.importKey(
    'raw', encoder.encode(password), 'PBKDF2', false, ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

/**
 * Выводит 256-битный ключ шифрования файла (PBKDF2-SHA-256) в виде Base64.
 * Используется для прямой передачи ключа серверу при сервер-серверном переносе
 * (например, Google Drive <-> Modal) без прокачки файла через ПК.
 */
export async function deriveFileKey(password, saltBase64 = null, iterations = ITERATIONS) {
  if (!globalThis.crypto?.subtle) {
    throw new Error('Web Crypto недоступен. Откройте приложение через HTTPS или localhost.');
  }
  if (!password || typeof password !== 'string') {
    throw new Error('Введите пароль для шифрования.');
  }
  if (!Number.isInteger(iterations) || iterations < 100000 || iterations > 2000000) {
    throw new Error(`Недопустимые параметры PBKDF2 (${iterations} итераций). Допустимо от 100 000 до 2 000 000.`);
  }

  let salt;
  if (saltBase64 !== null && saltBase64 !== undefined) {
    salt = safeBase64ToBytes(saltBase64, 'salt');
    if (salt.length !== 16) {
      throw new Error(`Некорректная длина соли (${salt.length} байт, ожидается 16 байт).`);
    }
  } else {
    salt = crypto.getRandomValues(new Uint8Array(16));
  }

  const material = await crypto.subtle.importKey(
    'raw', encoder.encode(password), 'PBKDF2', false, ['deriveBits']
  );
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    material,
    256
  );

  return {
    keyBase64: bytesToBase64(new Uint8Array(bits)),
    saltBase64: bytesToBase64(salt),
    iterations
  };
}

export async function encryptFile(fileOrBlob, password, options = {}) {
  if (!globalThis.crypto?.subtle) {
    throw new Error('Web Crypto недоступен. Откройте приложение через HTTPS или localhost.');
  }
  if (!password || typeof password !== 'string') {
    throw new Error('Введите пароль для шифрования.');
  }
  // Пароль любой длины - ограничений на минимальную длину нет
  if (!fileOrBlob) {
    throw new Error('Файл или папка не выбраны.');
  }

  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(password, salt, ITERATIONS);
  const plaintext = await fileOrBlob.arrayBuffer();
  const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, tagLength: 128 }, key, plaintext);

  const header = {
    format: MAGIC,
    version: VERSION,
    cipher: 'AES-256-GCM',
    kdf: 'PBKDF2-SHA-256',
    iterations: ITERATIONS,
    salt: bytesToBase64(salt),
    iv: bytesToBase64(iv),
    originalName: options.originalName || fileOrBlob.name || 'file',
    originalType: options.originalType || fileOrBlob.type || 'application/octet-stream',
    originalSize: options.originalSize ?? (fileOrBlob.size ?? plaintext.byteLength),
    isFolder: Boolean(options.isFolder),
    folderName: options.folderName || null,
    fileCount: options.fileCount || 1,
    filesList: options.filesList || null,
    // scope: каким паролем зашифрован контейнер ('master' — мастер-паролем,
    // 'file' — отдельным паролем файла). epoch: эпоха ключа хранилища,
    // по ней видно, какие контейнеры ещё нужно перешифровать после смены пароля.
    scope: options.scope || 'master',
    epoch: options.epoch || null
  };

  // Формат v2: однострочный UTF-8 JSON-заголовок + '\n' + сырой шифротекст AES-256-GCM (без +33% Base64).
  const headerBytes = encoder.encode(`${JSON.stringify(header)}\n`);
  return new Blob([headerBytes, ciphertext], { type: 'application/octet-stream' });
}

function splitContainerBytes(rawBytes) {
  const nl = rawBytes.indexOf(0x0a);
  if (nl > 1 && rawBytes[nl - 1] === 0x7d) {
    try {
      const header = JSON.parse(decoder.decode(rawBytes.subarray(0, nl)));
      if (header && typeof header === 'object' && (header.version === 2 || header.version === 3)) {
        return { envelope: header, rawCiphertext: rawBytes.subarray(nl + 1) };
      }
    } catch {
      // Фоллбэк к разбору всего файла как JSON (формат v1)
    }
  }

  let envelope;
  try {
    envelope = JSON.parse(decoder.decode(rawBytes));
  } catch {
    throw new Error('Файл не является корректным JSON-контейнером ModalCloud или повреждён.');
  }
  return { envelope, rawCiphertext: null };
}

export async function decryptFile(containerFile, password) {
  if (!globalThis.crypto?.subtle) {
    throw new Error('Web Crypto недоступен. Откройте приложение через HTTPS или localhost.');
  }
  if (!containerFile) {
    throw new Error('Файл контейнера не выбран.');
  }
  if (!password || typeof password !== 'string') {
    throw new Error('Введите пароль для расшифровки.');
  }

  const rawBytes = new Uint8Array(await containerFile.arrayBuffer());
  const { envelope, rawCiphertext } = splitContainerBytes(rawBytes);

  if (!envelope || typeof envelope !== 'object') {
    throw new Error('Некорректная структура контейнера.');
  }

  if (envelope.format !== MAGIC) {
    throw new Error(`Неизвестный формат файла. Ожидался контейнер "${MAGIC}".`);
  }
  if (!SUPPORTED_VERSIONS.has(envelope.version)) {
    throw new Error(`Версия контейнера v${envelope.version} не поддерживается (текущая версия v${VERSION}).`);
  }
  if (envelope.cipher !== 'AES-256-GCM') {
    throw new Error(`Неподдерживаемый алгоритм шифрования: ${envelope.cipher}.`);
  }
  if (envelope.kdf !== 'PBKDF2-SHA-256') {
    throw new Error(`Неподдерживаемый алгоритм KDF: ${envelope.kdf}.`);
  }

  const iterations = envelope.iterations;
  if (!Number.isInteger(iterations) || iterations < 100000 || iterations > 2000000) {
    throw new Error(`Недопустимые параметры PBKDF2 (${iterations} итераций). Допустимо от 100 000 до 2 000 000.`);
  }

  const salt = safeBase64ToBytes(envelope.salt, 'salt');
  const iv = safeBase64ToBytes(envelope.iv, 'iv');
  let ciphertextBytes;
  if (envelope.version === 2 || envelope.version === 3) {
    const minLen = envelope.version === 3 ? 20 : 16;
    if (!rawCiphertext || rawCiphertext.length < minLen) {
      throw new Error(`Контейнер v${envelope.version} не содержит корректный бинарный шифротекст.`);
    }
    ciphertextBytes = rawCiphertext;
  } else {
    ciphertextBytes = safeBase64ToBytes(envelope.ciphertext, 'ciphertext');
  }

  if (salt.length !== 16) {
    throw new Error(`Некорректная длина соли (${salt.length} байт, ожидается 16 байт).`);
  }
  if (iv.length !== 12) {
    throw new Error(`Некорректная длина вектора инициализации IV (${iv.length} байт, ожидается 12 байт).`);
  }

  const key = await deriveKey(password, salt, iterations);

  let blob;
  let totalPlainBytes = 0;
  try {
    if (envelope.version === 3) {
      const view = new DataView(ciphertextBytes.buffer, ciphertextBytes.byteOffset, ciphertextBytes.byteLength);
      const ivView = new DataView(iv.buffer, iv.byteOffset, iv.byteLength);
      const ivTail = ivView.getBigUint64(4, false);
      const plainParts = [];
      let offset = 0;
      let chunkIdx = 0n;
      let sawLast = false;
      while (offset < ciphertextBytes.length) {
        if (ciphertextBytes.length - offset < 4) {
          throw new Error('Повреждённый заголовок сегмента v3.');
        }
        const ctLen = view.getUint32(offset, false);
        offset += 4;
        if (ctLen < 16 || offset + ctLen > ciphertextBytes.length) {
          throw new Error('Повреждённый размер сегмента v3.');
        }
        const segCt = ciphertextBytes.subarray(offset, offset + ctLen);
        offset += ctLen;
        const isLast = offset === ciphertextBytes.length;

        const segIv = new Uint8Array(12);
        segIv.set(iv.subarray(0, 4), 0);
        new DataView(segIv.buffer).setBigUint64(4, ivTail ^ chunkIdx, false);

        const aad = new Uint8Array(9);
        const aadView = new DataView(aad.buffer);
        aadView.setBigUint64(0, chunkIdx, false);
        aadView.setUint8(8, isLast ? 1 : 0);

        const segPlain = await crypto.subtle.decrypt(
          { name: 'AES-GCM', iv: segIv, additionalData: aad, tagLength: 128 },
          key,
          segCt
        );
        plainParts.push(segPlain);
        totalPlainBytes += segPlain.byteLength;
        if (isLast) sawLast = true;
        chunkIdx += 1n;
      }
      if (!sawLast) {
        throw new Error('Контейнер v3 оборван до завершающего сегмента.');
      }
      blob = new Blob(plainParts, { type: envelope.originalType || 'application/octet-stream' });
    } else {
      const plaintext = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv, tagLength: 128 },
        key,
        ciphertextBytes
      );
      totalPlainBytes = plaintext.byteLength;
      blob = new Blob([plaintext], { type: envelope.originalType || 'application/octet-stream' });
    }
  } catch {
    throw new Error('Не удалось расшифровать файл. Проверьте правильность пароля и целостность контейнера (ошибка проверки аутентичности AES-GCM).');
  }

  return {
    blob,
    name: safeFilename(envelope.originalName || 'decrypted-file'),
    originalName: envelope.originalName || 'file',
    originalType: envelope.originalType || 'application/octet-stream',
    originalSize: envelope.originalSize ?? totalPlainBytes,
    isFolder: Boolean(envelope.isFolder),
    folderName: envelope.folderName || null,
    fileCount: envelope.fileCount || 1,
    filesList: envelope.filesList || null,
    scope: envelope.scope || null,
    epoch: envelope.epoch || null
  };
}

/**
 * Перешифровка контейнера новым паролем.
 *
 * Контейнер расшифровывается старым паролем и сразу зашифровывается новым;
 * открытый текст наружу не отдаётся. Используется при смене мастер-пароля.
 */
export async function reencryptContainer(containerFile, oldPassword, newPassword, options = {}) {
  const plain = await decryptFile(containerFile, oldPassword);
  const encrypted = await encryptFile(plain.blob, newPassword, {
    originalName: plain.originalName,
    originalType: plain.originalType,
    originalSize: plain.originalSize,
    isFolder: plain.isFolder,
    folderName: plain.folderName,
    fileCount: plain.fileCount,
    filesList: plain.filesList,
    scope: options.scope || plain.scope || 'master',
    epoch: options.epoch || null
  });
  return { blob: encrypted, originalName: plain.originalName, scope: options.scope || plain.scope || 'master' };
}

function safeFilename(name) {
  const cleaned = String(name ?? '')
    .replace(/[\\/:*?"<>|\u0000-\u001f]/g, '_')
    .replace(/^\.+$/, 'file')
    .trim()
    .slice(0, 240);
  return cleaned || 'decrypted-file';
}
