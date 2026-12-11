import { defineConfig } from 'vite';

// Адрес локального бэкенда. По умолчанию — порт локального стенда
// (C:\Users\Telekom\.minimax\scratch\run_local.py поднимает uvicorn на 8099).
// Переопределяется переменной MC_API_TARGET, например:
//   $env:MC_API_TARGET='http://127.0.0.1:8000'
const API_TARGET = process.env.MC_API_TARGET || 'http://127.0.0.1:8099';

export default defineConfig({
  server: {
    // Локальный бэкенд для режима разработки.
    proxy: {
      '/api': API_TARGET
    }
  },
  preview: {
    // Прокси для `vite preview`, чтобы /api не падал в SPA fallback index.html.
    proxy: {
      '/api': API_TARGET
    }
  }
});
