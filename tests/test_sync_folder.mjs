import { test } from 'node:test';
import assert from 'node:assert/strict';

import { collectFiles, isDirectoryPickerSupported, pickDirectory } from '../src/sync/directory.js';
import { folderKey } from '../src/sync/folderStore.js';
import { scanLocalFiles } from '../src/sync/runner.js';
import { relPathInsideRoot } from '../src/sync/plan.js';

/** Заглушка файлового дескриптора File System Access API. */
function mockFileHandle(name, { content = 'данные', lastModified = 1700000000000 } = {}) {
  return {
    kind: 'file',
    name,
    async getFile() {
      return new File([content], name, { lastModified });
    }
  };
}

/** Заглушка каталогового дескриптора File System Access API. */
function mockDirHandle(name, children = []) {
  return {
    kind: 'directory',
    name,
    values: async function* values() {
      for (const child of children) yield child;
    },
    async getDirectoryHandle(childName) {
      const found = children.find((child) => child.kind === 'directory' && child.name === childName);
      if (!found) throw new Error(`Каталог ${childName} не найден`);
      return found;
    }
  };
}

test('обход папки собирает вложенные файлы и проставляет webkitRelativePath', async () => {
  const dir = mockDirHandle('Мои документы', [
    mockFileHandle('заметки.txt', { content: 'заметки' }),
    mockDirHandle('под', [
      mockFileHandle('отчёт.docx', { content: 'отчёт' }),
      mockDirHandle('глубже', [
        mockFileHandle('файл.bin', { content: 'данные' })
      ])
    ])
  ]);

  const { files, skipped, rootName } = await collectFiles(dir);

  assert.equal(rootName, 'Мои документы');
  assert.equal(skipped.length, 0);
  assert.equal(files.length, 3);

  const paths = files.map((file) => file.webkitRelativePath).sort();
  assert.deepEqual(paths, [
    'Мои документы/заметки.txt',
    'Мои документы/под/глубже/файл.bin',
    'Мои документы/под/отчёт.docx'
  ]);

  const byPath = (path) => files.find((file) => file.webkitRelativePath === path);

  assert.equal(relPathInsideRoot(byPath('Мои документы/под/глубже/файл.bin').webkitRelativePath), 'под/глубже/файл.bin');
  assert.equal(byPath('Мои документы/заметки.txt').size > 0, true);
  assert.equal(byPath('Мои документы/под/отчёт.docx').name, 'отчёт.docx');
});

test('обход папки пропускает служебные каталоги и файлы, начинающиеся с точки', async () => {
  const dir = mockDirHandle('Корень', [
    mockFileHandle('обычный.txt'),
    mockFileHandle('.скрытый'),
    mockDirHandle('.git', [
      mockFileHandle('config')
    ])
  ]);

  const { files, skipped } = await collectFiles(dir);

  assert.equal(files.length, 1);
  assert.equal(files[0].webkitRelativePath, 'Корень/обычный.txt');
  assert.equal(skipped.length, 2);
  assert.deepEqual(skipped.map((item) => item.path).sort(), ['.git', '.скрытый']);
});

test('имя корневой папки можно задать явно', async () => {
  const dir = mockDirHandle('Имя на диске', [mockFileHandle('a.txt')]);
  const { rootName, files } = await collectFiles(dir, { rootName: 'Зеркало' });

  assert.equal(rootName, 'Зеркало');
  assert.equal(files[0].webkitRelativePath, 'Зеркало/a.txt');
});

test('пустая папка даёт пустой список файлов', async () => {
  const { files, skipped, rootName } = await collectFiles(mockDirHandle('Пусто', []));

  assert.equal(files.length, 0);
  assert.equal(skipped.length, 0);
  assert.equal(rootName, 'Пусто');
});

test('собранные файлы проходят общий сканер синхронизации без потерь', async () => {
  const dir = mockDirHandle('Проект', [
    mockFileHandle('readme.md', { content: 'привет' }),
    mockDirHandle('src', [mockFileHandle('main.js', { content: 'код' })])
  ]);

  const { files } = await collectFiles(dir);
  const scan = await scanLocalFiles(files);

  assert.equal(scan.skipped.length, 0);
  assert.deepEqual(scan.files.map((item) => item.relPath).sort(), ['readme.md', 'src/main.js']);
  assert.deepEqual(scan.files.map((item) => item.name).sort(), ['main.js', 'readme.md']);
});

test('браузер без File System Access API не считается поддерживающим выбор папки', () => {
  assert.equal(isDirectoryPickerSupported(), false);
});

test('выбор папки идёт через системный диалог в режиме чтения', async () => {
  const expected = mockDirHandle('Выбрано', []);
  let captured = null;

  globalThis.window = {
    async showDirectoryPicker(options) {
      captured = options;
      return expected;
    }
  };

  try {
    assert.equal(isDirectoryPickerSupported(), true);
    const handle = await pickDirectory();
    assert.equal(handle, expected);
    assert.deepEqual(captured, { mode: 'read' });
  } finally {
    delete globalThis.window;
  }
});

test('без поддержки API выбор папки падает с понятным сообщением', async () => {
  await assert.rejects(() => pickDirectory(), /Проводник/);
});

test('ключ запомненной папки различает облачные каталоги', () => {
  assert.equal(folderKey(''), 'folder:');
  assert.equal(folderKey('Документы'), 'folder:Документы');
  assert.notEqual(folderKey('Документы'), folderKey('Фото'));
});
