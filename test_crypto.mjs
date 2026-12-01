import { encryptFile, decryptFile } from './src/crypto.js';
import assert from 'assert';

console.log('--- Starting Web Crypto Integration Tests ---');

async function runTests() {
  const password = 'SuperSecretVaultPassword2026!';
  const sampleData = new TextEncoder().encode('Hello ModalCloud! Secret Data Payload 1234567890 🔒');
  const mockFile = {
    name: 'test_notes.txt',
    type: 'text/plain',
    size: sampleData.byteLength,
    arrayBuffer: async () => sampleData.buffer.slice(sampleData.byteOffset, sampleData.byteOffset + sampleData.byteLength)
  };

  // 1. Basic Encryption & Decryption
  console.log('[Test 1] Encrypting and decrypting with correct password...');
  const encryptedBlob = await encryptFile(mockFile, password);
  assert(encryptedBlob.size > 0, 'Encrypted blob should not be empty');
  
  const decrypted = await decryptFile(encryptedBlob, password);
  assert.strictEqual(decrypted.name, 'test_notes.txt', 'Restored file name must match');
  const decryptedBuf = await decrypted.blob.arrayBuffer();
  const decryptedText = new TextDecoder().decode(decryptedBuf);
  assert.strictEqual(decryptedText, 'Hello ModalCloud! Secret Data Payload 1234567890 🔒', 'Decrypted payload must match original');
  console.log('✓ Test 1 passed: Exact match verified.');

  // 2. Wrong Password Test
  console.log('[Test 2] Decrypting with wrong password...');
  let wrongPassCaught = false;
  try {
    await decryptFile(encryptedBlob, 'WrongPassword12345!');
  } catch (err) {
    wrongPassCaught = true;
    assert(err.message.includes('не удалось расшифровать') || err.message.includes('пароля'), 'Error message should indicate auth/password failure');
  }
  assert(wrongPassCaught, 'Decryption with wrong password MUST fail');
  console.log('✓ Test 2 passed: Wrong password rejected.');

  // 3. Corrupted Container JSON Test
  console.log('[Test 3] Corrupted JSON test...');
  let corruptCaught = false;
  try {
    const corruptBlob = new Blob(['{ "format": "MODALCLOUD", corrupted...'], { type: 'application/json' });
    await decryptFile(corruptBlob, password);
  } catch (err) {
    corruptCaught = true;
    assert(err.message.includes('JSON'), 'Error should mention invalid JSON');
  }
  assert(corruptCaught, 'Corrupted JSON MUST fail');
  console.log('✓ Test 3 passed: Corrupted JSON rejected.');

  // 4. Tampered Ciphertext Test
  console.log('[Test 4] Tampered ciphertext (integrity test)...');
  const rawBytes = new Uint8Array(await encryptedBlob.arrayBuffer());
  const nl = rawBytes.indexOf(0x0a);
  assert(nl > 0, 'v2 container must contain newline separator');
  const tamperedBytes = new Uint8Array(rawBytes);
  // Flip one byte in raw binary ciphertext
  tamperedBytes[nl + 1] ^= 0xff;
  const tamperedBlob = new Blob([tamperedBytes], { type: 'application/octet-stream' });
  let tamperCaught = false;
  try {
    await decryptFile(tamperedBlob, password);
  } catch (err) {
    tamperCaught = true;
  }
  assert(tamperCaught, 'Tampered ciphertext MUST fail GCM authentication check');
  console.log('✓ Test 4 passed: Tampered ciphertext detected and rejected.');

  // 5. Large File Test (1 MB) — verify no +33% Base64 overhead
  console.log('[Test 5] 1 MB payload encryption & decryption (no Base64 overhead)...');
  const largeBytes = new Uint8Array(1024 * 1024);
  crypto.getRandomValues(largeBytes.subarray(0, 65536)); // populate some entropy
  const largeMock = {
    name: 'large_archive.bin',
    type: 'application/octet-stream',
    size: largeBytes.byteLength,
    arrayBuffer: async () => largeBytes.buffer
  };
  const startEnc = Date.now();
  const largeEncBlob = await encryptFile(largeMock, password);
  const encTime = Date.now() - startEnc;
  const overhead = largeEncBlob.size - largeBytes.byteLength;
  assert(overhead < 4096, `Expected negligible container overhead (<4KB), got ${overhead} bytes`);
  const startDec = Date.now();
  const largeDecrypted = await decryptFile(largeEncBlob, password);
  const decTime = Date.now() - startDec;
  assert.strictEqual(largeDecrypted.name, 'large_archive.bin');
  assert.strictEqual(largeDecrypted.blob.size, largeBytes.byteLength);
  console.log(`✓ Test 5 passed: 1MB processed (Encrypt: ${encTime}ms, Decrypt: ${decTime}ms, overhead: ${overhead} bytes).`);

  console.log('\n>>> ALL 5 CRYPTO TESTS PASSED! <<<');
}

runTests().catch(err => {
  console.error('Test failed:', err);
  process.exit(1);
});
