import { writeFile, mkdir } from 'node:fs/promises';
import { encryptFile } from '../src/crypto.js';

const secret = 'Проверка ModalCloud: содержимое контейнера не должно быть видно на сервере.';
const file = new File([secret], 'отчёт_проверка.txt', { type: 'text/plain' });

const blob = await encryptFile(file, 'очень-длинный-пароль-123');
await mkdir(new URL('./tmp/', import.meta.url), { recursive: true });
await writeFile(new URL('./tmp/sample.modalcloud', import.meta.url), Buffer.from(await blob.arrayBuffer()));

console.log('container written:', blob.size, 'bytes');
console.log('content leaked to server:', (await blob.text()).includes('Проверка ModalCloud'));
