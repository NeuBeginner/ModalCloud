import { test } from 'node:test';
import assert from 'node:assert/strict';

import { encryptFile, decryptFile, deriveFileKey } from '../src/crypto.js';

const PASSWORD = 'correct-horse-battery';

function makeFile(name, content, type = 'text/plain') {
  return new File([content], name, { type });
}

async function encryptToParts(file, password = PASSWORD) {
  const blob = await encryptFile(file, password);
  const bytes = new Uint8Array(await blob.arrayBuffer());
  const nl = bytes.indexOf(0x0a);
  assert.ok(nl > 1 && bytes[nl - 1] === 0x7d, 'v2 контейнер должен иметь однострочный JSON-заголовок + \\n');
  const envelope = JSON.parse(new TextDecoder().decode(bytes.subarray(0, nl)));
  const ciphertext = bytes.subarray(nl + 1);
  return { blob, bytes, envelope, ciphertext };
}

test('шифрование создаёт корректный бинарный контейнер MODALCLOUD v2 без перерасхода Base64', async () => {
  const file = makeFile('report.txt', 'секретные данные');
  const { bytes, envelope, ciphertext } = await encryptToParts(file);

  assert.equal(envelope.format, 'MODALCLOUD');
  assert.equal(envelope.version, 2);
  assert.equal(envelope.cipher, 'AES-256-GCM');
  assert.equal(envelope.kdf, 'PBKDF2-SHA-256');
  assert.equal(envelope.iterations, 600000);
  assert.equal(envelope.originalName, 'report.txt');
  assert.equal(envelope.originalType, 'text/plain');
  assert.equal(envelope.originalSize, file.size);
  assert.equal(envelope.ciphertext, undefined);

  // соль — 16 байт, IV — 12 байт, сырой шифротекст = plaintext + 16 байт GCM tag
  assert.equal(Buffer.from(envelope.salt, 'base64').length, 16);
  assert.equal(Buffer.from(envelope.iv, 'base64').length, 12);
  assert.equal(ciphertext.length, file.size + 16);

  // открытый текст не должен попадать в контейнер
  const raw = Buffer.from(bytes).toString('utf8');
  assert.ok(!raw.includes('секретные данные'));
});

test('обратная совместимость: расшифровка legacy-контейнера MODALCLOUD v1 (JSON + Base64)', async () => {
  const file = makeFile('legacy.txt', 'старый контейнер v1');
  const { envelope, ciphertext } = await encryptToParts(file);
  const v1Envelope = {
    ...envelope,
    version: 1,
    ciphertext: Buffer.from(ciphertext).toString('base64')
  };
  const v1Blob = new File([JSON.stringify(v1Envelope, null, 2)], 'legacy.txt.modalcloud', { type: 'application/json' });
  const result = await decryptFile(v1Blob, PASSWORD);
  assert.equal(await result.blob.text(), 'старый контейнер v1');
  assert.equal(result.name, 'legacy.txt');
});

test('расшифровка возвращает исходные данные и имя файла', async () => {
  const file = makeFile('report.txt', 'секретные данные');
  const blob = await encryptFile(file, PASSWORD);

  const result = await decryptFile(blob, PASSWORD);
  assert.equal(await result.blob.text(), 'секретные данные');
  assert.equal(result.name, 'report.txt');
});

test('расшифровка бинарного файла сохраняет байты', async () => {
  const bytes = new Uint8Array(4096);
  for (let i = 0; i < bytes.length; i++) bytes[i] = i % 256;
  const file = new File([bytes], 'blob.bin', { type: 'application/octet-stream' });

  const blob = await encryptFile(file, PASSWORD);
  const result = await decryptFile(blob, PASSWORD);
  const restored = new Uint8Array(await result.blob.arrayBuffer());

  assert.equal(restored.length, bytes.length);
  assert.ok(restored.every((value, index) => value === bytes[index]));
});

test('неверный пароль отклоняется', async () => {
  const file = makeFile('report.txt', 'секретные данные');
  const blob = await encryptFile(file, PASSWORD);

  await assert.rejects(
    () => decryptFile(blob, 'неправильный-пароль'),
    /Не удалось расшифровать файл/
  );
});

test('изменённый шифротекст отклоняется (проверка целостности)', async () => {
  const file = makeFile('report.txt', 'секретные данные');
  const { bytes } = await encryptToParts(file);
  const nl = bytes.indexOf(0x0a);
  const tampered = new Uint8Array(bytes);
  tampered[nl + 1] ^= 0xff;

  await assert.rejects(
    () => decryptFile(new File([tampered], 'x.modalcloud'), PASSWORD),
    /Не удалось расшифровать файл/
  );
});

test('две шифровки одного файла дают разные шифротексты', async () => {
  const file = makeFile('report.txt', 'одно и то же');
  const first = await encryptToParts(file);
  const second = await encryptToParts(file);

  assert.notEqual(first.envelope.salt, second.envelope.salt);
  assert.notEqual(first.envelope.iv, second.envelope.iv);
  assert.notDeepEqual(first.ciphertext, second.ciphertext);
});

test('неизвестный формат контейнера отклоняется', async () => {
  const { envelope, ciphertext } = await encryptToParts(makeFile('a.txt', 'x'));
  envelope.format = 'SOMETHINGELSE';
  const headerBytes = new TextEncoder().encode(`${JSON.stringify(envelope)}\n`);

  await assert.rejects(
    () => decryptFile(new File([headerBytes, ciphertext], 'x.modalcloud'), PASSWORD),
    /Неизвестный формат файла/
  );
});

test('неподдерживаемая версия контейнера отклоняется', async () => {
  const { envelope, ciphertext } = await encryptToParts(makeFile('a.txt', 'x'));
  envelope.version = 99;

  await assert.rejects(
    () => decryptFile(new File([JSON.stringify({ ...envelope, ciphertext: Buffer.from(ciphertext).toString('base64') })], 'x.modalcloud'), PASSWORD),
    /не поддерживается/
  );
});

test('некорректный JSON отклоняется', async () => {
  await assert.rejects(
    () => decryptFile(new File(['не json вовсе'], 'x.modalcloud'), PASSWORD),
    /не является корректным JSON-контейнером/
  );
});

test('пароль любой длины успешно работает (включая 1 символ)', async () => {
  const file = makeFile('a.txt', 'данные с коротким паролем');
  const blob = await encryptFile(file, 'x');
  const res = await decryptFile(blob, 'x');
  assert.equal(await res.blob.text(), 'данные с коротким паролем');
});

test('шифрование и расшифровка с метаданными папки', async () => {
  const folderZip = makeFile('myfolder.zip', 'PK0304zipmockdata');
  const blob = await encryptFile(folderZip, 'pass1', {
    isFolder: true,
    folderName: 'myfolder',
    fileCount: 5,
    filesList: [
      { path: 'myfolder/a.txt', size: 10 },
      { path: 'myfolder/sub/b.txt', size: 20 }
    ]
  });
  const res = await decryptFile(blob, 'pass1');
  assert.equal(res.isFolder, true);
  assert.equal(res.folderName, 'myfolder');
  assert.equal(res.fileCount, 5);
  assert.equal(res.filesList.length, 2);
});

test('имя файла очищается от опасных символов', async () => {
  const file = makeFile('отчёт:2024?.txt', 'данные');
  const blob = await encryptFile(file, PASSWORD);
  const result = await decryptFile(blob, PASSWORD);

  assert.ok(!result.name.includes(':'));
  assert.ok(!result.name.includes('?'));
  assert.ok(!result.name.includes('/'));
  assert.ok(!result.name.includes('\\'));
});

test('deriveFileKey выводит 256-битный ключ PBKDF2, совместимый с encryptFile/decryptFile', async () => {
  const randomDerived = await deriveFileKey(PASSWORD);
  assert.equal(Buffer.from(randomDerived.keyBase64, 'base64').length, 32);
  assert.equal(Buffer.from(randomDerived.saltBase64, 'base64').length, 16);
  assert.equal(randomDerived.iterations, 600000);

  const file = makeFile('bridge.txt', 'прямой перенос без трафика');
  const { envelope, ciphertext } = await encryptToParts(file, PASSWORD);
  const derivedForEnvelope = await deriveFileKey(PASSWORD, envelope.salt, envelope.iterations);
  assert.equal(derivedForEnvelope.saltBase64, envelope.salt);

  const rawKey = Buffer.from(derivedForEnvelope.keyBase64, 'base64');
  const aesKey = await crypto.subtle.importKey('raw', rawKey, { name: 'AES-GCM' }, false, ['decrypt']);
  const iv = Buffer.from(envelope.iv, 'base64');
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv, tagLength: 128 }, aesKey, ciphertext);
  assert.equal(new TextDecoder().decode(plain), 'прямой перенос без трафика');
});
