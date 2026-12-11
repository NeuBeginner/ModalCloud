import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  SYNC_SCHEMA_VERSION,
  HASH_LIMIT_BYTES,
  cloudPathFor,
  computeSyncPlan,
  containerNameFor,
  fingerprintOf,
  isSameFingerprint,
  joinCloudPath,
  normalizeRelPath,
  relPathInsideRoot,
  rootNameOf,
  sanitizeCloudName,
  syncScope
} from '../src/sync/plan.js';

import { detectRootName, scanLocalFiles } from '../src/sync/runner.js';

function fakeFile(relativePath, { size = 10, mtimeMs = 1700000000000 } = {}) {
  const segments = relativePath.split('/');
  return {
    name: segments[segments.length - 1],
    size,
    lastModified: mtimeMs,
    webkitRelativePath: relativePath
  };
}

test('нормализация пути убирает обратные слэши, точки и пустые сегменты', () => {
  assert.equal(normalizeRelPath('Docs\\sub\\a.txt'), 'Docs/sub/a.txt');
  assert.equal(normalizeRelPath('./Docs/./sub/a.txt'), 'Docs/sub/a.txt');
  assert.equal(normalizeRelPath('Docs//sub/'), 'Docs/sub');
  assert.equal(normalizeRelPath(''), '');
  assert.equal(normalizeRelPath(null), '');
});

test('корневая папка и путь внутри зеркала вычисляются из webkitRelativePath', () => {
  assert.equal(rootNameOf('Документы/под/a.txt'), 'Документы');
  assert.equal(rootNameOf('Документы'), 'Документы');
  assert.equal(rootNameOf(''), '');
  assert.equal(relPathInsideRoot('Документы/под/a.txt'), 'под/a.txt');
  assert.equal(relPathInsideRoot('Документы/a.txt'), 'a.txt');
  assert.equal(relPathInsideRoot('Документы'), '');
});

test('имя объекта повторяет правила сервера: буквы, цифры, точка, дефис, пробел', () => {
  assert.equal(sanitizeCloudName('Отчёт (2026).txt'), 'Отчёт 2026.txt');
  assert.equal(sanitizeCloudName('  .hidden  '), 'hidden');
  assert.equal(sanitizeCloudName('a/b/c.txt'), 'c.txt');
  assert.equal(sanitizeCloudName('x'.repeat(300)).length, 200);
});

test('контейнер получает безопасное имя с суффиксом .modalcloud', () => {
  assert.equal(containerNameFor('photo.jpg'), 'photo.jpg.modalcloud');
  assert.equal(containerNameFor('отчёт:1.txt'), 'отчёт1.txt.modalcloud');
  assert.equal(containerNameFor('a/b/c.txt'), 'c.txt.modalcloud');
  assert.ok(containerNameFor('x'.repeat(300)).endsWith('.modalcloud'));
  assert.ok(containerNameFor('x'.repeat(300)).length <= 200);

  const longCyrillic =
    'Китайское облачное хранилище данных Yunpan 360. 36 Терабайт в облаке бесплатно Хотите Легко Блог RomWeb реальное использование технологий.html';
  const cleanCyrillic = sanitizeCloudName(longCyrillic);
  assert.ok(Buffer.byteLength(cleanCyrillic, 'utf8') <= 200);
  const containerCyrillic = containerNameFor(longCyrillic);
  assert.ok(containerCyrillic.endsWith('.modalcloud'));
  assert.ok(Buffer.byteLength(containerCyrillic, 'utf8') <= 200);
});

test('облачный путь зеркалит локальную структуру папки', () => {
  assert.equal(
    cloudPathFor({ cloudBase: 'Архив', rootName: 'Документы', relPath: 'под/внутри/a.txt' }),
    'Архив/Документы/под/внутри/a.txt.modalcloud'
  );
  assert.equal(
    cloudPathFor({ cloudBase: '', rootName: 'Документы', relPath: 'a.txt' }),
    'Документы/a.txt.modalcloud'
  );
});

test('пути хранилища склеиваются без пустых сегментов', () => {
  assert.equal(joinCloudPath('', 'Архив', '', 'Документы'), 'Архив/Документы');
  assert.equal(joinCloudPath('a//b'), 'a/b');
});

test('ключ зеркала различает папки и облачные базы', () => {
  assert.equal(syncScope('Документы', 'Архив'), 'Документы||Архив');
  assert.notEqual(syncScope('Документы', ''), syncScope('Документы', 'Архив'));
  assert.notEqual(syncScope('Документы', ''), syncScope('Фото', ''));
});

test('отпечаток файла включает размер, время и хеш', () => {
  const fingerprint = fingerprintOf({ size: 42, mtimeMs: 1700000000000, hash: 'abc' });
  assert.deepEqual(fingerprint, { size: 42, mtimeMs: 1700000000000, hash: 'abc' });
  assert.equal(SYNC_SCHEMA_VERSION, 1);
  assert.equal(HASH_LIMIT_BYTES, 32 * 1024 * 1024);
});

test('отпечатки совпадают, если размер и время равны, а хеш не противоречит', () => {
  const base = { size: 10, mtimeMs: 1000, hash: 'aaa' };
  assert.equal(isSameFingerprint(base, { size: 10, mtimeMs: 1000, hash: 'aaa' }), true);
  assert.equal(isSameFingerprint(base, { size: 11, mtimeMs: 1000, hash: 'aaa' }), false);
  assert.equal(isSameFingerprint(base, { size: 10, mtimeMs: 2000, hash: 'aaa' }), false);
  assert.equal(isSameFingerprint(base, { size: 10, mtimeMs: 1000, hash: 'bbb' }), false);
  assert.equal(isSameFingerprint(base, { size: 10, mtimeMs: 1000, hash: null }), true);
});

test('план без манифеста загружает все файлы и ничего не удаляет', () => {
  const plan = computeSyncPlan({
    localFiles: [
      { relPath: 'a.txt', name: 'a.txt', size: 1, mtimeMs: 1000, hash: null },
      { relPath: 'sub/b.txt', name: 'b.txt', size: 2, mtimeMs: 1000, hash: null }
    ],
    manifest: null,
    cloudBase: '',
    rootName: 'Документы'
  });

  assert.equal(plan.upload.length, 2);
  assert.equal(plan.newCount, 2);
  assert.equal(plan.changedCount, 0);
  assert.equal(plan.unchanged.length, 0);
  assert.equal(plan.remove.length, 0);
  assert.equal(plan.upload[0].cloudPath, 'Документы/a.txt.modalcloud');
  assert.equal(plan.upload[1].cloudPath, 'Документы/sub/b.txt.modalcloud');
});

test('план переиспользует облачный путь из манифеста и не трогает неизменные файлы', () => {
  const manifest = {
    files: {
      'a.txt': { size: 10, mtimeMs: 1000, hash: null, cloudPath: 'Документы/a.txt.modalcloud' }
    }
  };
  const plan = computeSyncPlan({
    localFiles: [{ relPath: 'a.txt', name: 'a.txt', size: 10, mtimeMs: 1000, hash: null }],
    manifest,
    cloudBase: '',
    rootName: 'Документы'
  });

  assert.equal(plan.upload.length, 0);
  assert.equal(plan.unchanged.length, 1);
  assert.equal(plan.unchanged[0].cloudPath, 'Документы/a.txt.modalcloud');
  assert.equal(plan.remove.length, 0);
});

test('изменение размера, времени или хеша вызывает повторную загрузку', () => {
  const manifest = {
    files: {
      'a.txt': { size: 10, mtimeMs: 1000, hash: 'aaa', cloudPath: 'Документы/a.txt.modalcloud' }
    }
  };
  const base = { relPath: 'a.txt', name: 'a.txt', cloudBase: '', rootName: 'Документы' };

  const bySize = computeSyncPlan({ ...base, localFiles: [{ ...base, size: 11, mtimeMs: 1000, hash: 'aaa' }], manifest });
  assert.equal(bySize.changedCount, 1);
  assert.equal(bySize.upload[0].reason, 'changed');
  assert.equal(bySize.upload[0].cloudPath, 'Документы/a.txt.modalcloud');

  const byTime = computeSyncPlan({ ...base, localFiles: [{ ...base, size: 10, mtimeMs: 2000, hash: 'aaa' }], manifest });
  assert.equal(byTime.changedCount, 1);

  const byHash = computeSyncPlan({ ...base, localFiles: [{ ...base, size: 10, mtimeMs: 1000, hash: 'bbb' }], manifest });
  assert.equal(byHash.changedCount, 1);
});

test('файл, удалённый локально, попадает в список на удаление из облака', () => {
  const manifest = {
    files: {
      'a.txt': { size: 10, mtimeMs: 1000, hash: null, cloudPath: 'Документы/a.txt.modalcloud', name: 'a.txt' },
      'b.txt': { size: 20, mtimeMs: 1000, hash: null, cloudPath: 'Документы/b.txt.modalcloud', name: 'b.txt' }
    }
  };
  const plan = computeSyncPlan({
    localFiles: [{ relPath: 'a.txt', name: 'a.txt', size: 10, mtimeMs: 1000, hash: null }],
    manifest,
    cloudBase: '',
    rootName: 'Документы'
  });

  assert.equal(plan.remove.length, 1);
  assert.equal(plan.remove[0].relPath, 'b.txt');
  assert.equal(plan.remove[0].cloudPath, 'Документы/b.txt.modalcloud');
});

test('сканирование папки строит список файлов и пропускает служебные пути', async () => {
  const files = [
    fakeFile('Документы/a.txt', { size: 5 }),
    fakeFile('Документы/под/b.txt', { size: 7 }),
    fakeFile('Документы/.git/config', { size: 1 }),
    fakeFile('Документы/под/.tmp', { size: 1 })
  ];

  const scan = await scanLocalFiles(files, { withHash: false });
  assert.equal(scan.files.length, 2);
  assert.deepEqual(scan.files.map((item) => item.relPath).sort(), ['a.txt', 'под/b.txt']);
  assert.equal(scan.files[0].name, 'a.txt');
  assert.equal(scan.skipped.length, 2);
  assert.equal(detectRootName(files), 'Документы');
});

test('сканирование папки без корня считается некорректным набором', async () => {
  const scan = await scanLocalFiles([{ name: 'a.txt', size: 1, lastModified: 5, webkitRelativePath: '' }], {});
  assert.equal(scan.files.length, 0);
  assert.equal(scan.skipped.length, 1);
});
