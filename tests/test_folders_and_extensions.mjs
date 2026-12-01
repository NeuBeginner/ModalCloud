import test from 'node:test';
import assert from 'node:assert/strict';
import JSZip from 'jszip';
import { encryptFile, decryptFile } from '../src/crypto.js';

test('End-to-End: работа с папками, вложенными файлами и произвольным паролем', async () => {
  const zip = new JSZip();
  zip.file('project/README.md', '# My Project');
  zip.file('project/src/index.js', 'console.log("hello");');
  zip.file('project/src/assets/logo.svg', '<svg>logo</svg>');
  zip.file('project/docs/nested/deep/spec.txt', 'Deep nested documentation content');

  const zipBlob = await zip.generateAsync({ type: 'blob', compression: 'DEFLATE' });

  // Пароль из 1 символа
  const singleCharPassword = 'Z';
  const customExtension = '.vault';

  const encryptedBlob = await encryptFile(zipBlob, singleCharPassword, {
    originalName: 'project.zip',
    isFolder: true,
    folderName: 'project',
    fileCount: 4,
    filesList: [
      { path: 'project/README.md', size: 12 },
      { path: 'project/src/index.js', size: 22 },
      { path: 'project/src/assets/logo.svg', size: 15 },
      { path: 'project/docs/nested/deep/spec.txt', size: 35 }
    ]
  });

  assert.ok(encryptedBlob.size > 0, 'Зашифрованный контейнер не пустой');

  // Расшифровка
  const decrypted = await decryptFile(encryptedBlob, singleCharPassword);
  assert.equal(decrypted.isFolder, true);
  assert.equal(decrypted.folderName, 'project');
  assert.equal(decrypted.fileCount, 4);

  // Распаковка и проверка целостности структуры вложенных папок
  const restoredZip = await JSZip.loadAsync(decrypted.blob);
  const readmeContent = await restoredZip.file('project/README.md').async('text');
  assert.equal(readmeContent, '# My Project');

  const specContent = await restoredZip.file('project/docs/nested/deep/spec.txt').async('text');
  assert.equal(specContent, 'Deep nested documentation content');

  const logoContent = await restoredZip.file('project/src/assets/logo.svg').async('text');
  assert.equal(logoContent, '<svg>logo</svg>');
});

test('End-to-End: пароль любой длины (1 символ, 2 символа, 40 символов)', async () => {
  const passwords = ['1', 'ab', 'short', 'a-very-long-super-secure-passphrase-with-numbers-1234567890!'];
  for (const pwd of passwords) {
    const file = new File(['secret payload'], 'doc.pdf', { type: 'application/pdf' });
    const encrypted = await encryptFile(file, pwd);
    const decrypted = await decryptFile(encrypted, pwd);
    assert.equal(await decrypted.blob.text(), 'secret payload');
    assert.equal(decrypted.name, 'doc.pdf');
  }
});
