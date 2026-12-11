import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  deriveAuthBits,
  computeSignature,
  requestPath,
  AUTH_LABEL,
  AUTH_VERSION,
  AUTH_SCHEME,
  AUTH_ITERATIONS,
  AUTH_NONCE_BYTES,
} from '../src/auth.js';

// Эталон посчитан на стороне сервера (tests/vault_auth.py):
//   PBKDF2-SHA-256("test-master-password", "0123456789abcdef", 600000) -> 32 байта
//   HMAC-SHA-256(key, "modalcloud-auth-v2:1700000000:<nonce>:GET:/api/files")
const EXPECTED_KEY_B64 = 'IH5cnEtUsWXlSB4+ScpX4uZpuK8JoOc6tDLbDdzJwOg=';
const NONCE = '0123456789abcdef0123456789abcdef';
const OTHER_NONCE = 'fedcba9876543210fedcba9876543210';
const EXPECTED_SIGNATURE = '19018a7b788b91a7f0e407ab313872091905a4f304a53311a626a47df01abb00';
const EXPECTED_SIGNATURE_UPLOAD = 'b1b0b323b8ce8f241ad289bf414169ae39b57b87eda308c89bb703e72b3e84ab';
const EXPECTED_SIGNATURE_STATS = '59b762312dbcba14881312e21d5da0959a298637b5b556f74c79e4dbf2b44b81';
const SALT = new Uint8Array([...'0123456789abcdef'].map((c) => c.charCodeAt(0)));
const TIMESTAMP = 1700000000;

test('метка и параметры авторизации совпадают с серверными', () => {
  assert.equal(AUTH_LABEL, 'modalcloud-auth-v2');
  assert.equal(AUTH_VERSION, 'v2');
  assert.equal(AUTH_SCHEME, 'ModalCloud');
  assert.equal(AUTH_ITERATIONS, 600000);
  assert.equal(AUTH_NONCE_BYTES, 16);
});

test('клиент выводит из мастер-пароля тот же ключ, что и сервер', async () => {
  const keyBits = await deriveAuthBits('test-master-password', SALT);
  assert.equal(Buffer.from(keyBits).toString('base64'), EXPECTED_KEY_B64);
});

test('подпись запроса совпадает с серверной', async () => {
  const keyBits = await deriveAuthBits('test-master-password', SALT);
  const signature = await computeSignature(keyBits, TIMESTAMP, NONCE, 'GET', '/api/files');
  assert.equal(signature, EXPECTED_SIGNATURE);
});

test('подпись привязана к HTTP-методу', async () => {
  const keyBits = await deriveAuthBits('test-master-password', SALT);
  const upload = await computeSignature(keyBits, TIMESTAMP, OTHER_NONCE, 'POST', '/api/upload');
  assert.equal(upload, EXPECTED_SIGNATURE_UPLOAD);
  const files = await computeSignature(keyBits, TIMESTAMP, OTHER_NONCE, 'GET', '/api/upload');
  assert.notEqual(files, EXPECTED_SIGNATURE_UPLOAD);
});

test('подпись привязана к пути запроса', async () => {
  const keyBits = await deriveAuthBits('test-master-password', SALT);
  const stats = await computeSignature(keyBits, TIMESTAMP, NONCE, 'GET', '/api/stats');
  assert.equal(stats, EXPECTED_SIGNATURE_STATS);
  assert.notEqual(stats, EXPECTED_SIGNATURE);
});

test('подпись привязана к одноразовому nonce', async () => {
  const keyBits = await deriveAuthBits('test-master-password', SALT);
  const first = await computeSignature(keyBits, TIMESTAMP, NONCE, 'GET', '/api/files');
  const second = await computeSignature(keyBits, TIMESTAMP, OTHER_NONCE, 'GET', '/api/files');
  assert.notEqual(first, second);
});

test('подпись зависит от времени запроса', async () => {
  const keyBits = await deriveAuthBits('test-master-password', SALT);
  const first = await computeSignature(keyBits, TIMESTAMP, NONCE, 'GET', '/api/files');
  const second = await computeSignature(keyBits, TIMESTAMP + 1, NONCE, 'GET', '/api/files');
  assert.notEqual(first, second);
});

test('неверный пароль даёт другой ключ и подпись', async () => {
  const keyBits = await deriveAuthBits('wrong-password', SALT);
  assert.notEqual(Buffer.from(keyBits).toString('base64'), EXPECTED_KEY_B64);
  const signature = await computeSignature(keyBits, TIMESTAMP, NONCE, 'GET', '/api/files');
  assert.notEqual(signature, EXPECTED_SIGNATURE);
});

test('в подпись попадает путь без query-строки', () => {
  assert.equal(requestPath('/api/files?path=&sort=modified'), '/api/files');
  assert.equal(requestPath('/api/preview/file.txt?meta=1'), '/api/preview/file.txt');
  assert.equal(requestPath('/'), '/');
});

test('fetchVaultStatus выдаёт понятную ошибку, если вместо JSON пришёл HTML', async () => {
  const { fetchVaultStatus } = await import('../src/auth.js');
  const origFetch = globalThis.fetch;
  globalThis.fetch = async () => new Response('<!doctype html><html></html>', {
    status: 200,
    headers: { 'content-type': 'text/html; charset=utf-8' }
  });
  try {
    await assert.rejects(
      () => fetchVaultStatus(),
      /Сервер API недоступен \(получен HTML вместо JSON\)/
    );
  } finally {
    globalThis.fetch = origFetch;
  }
});
