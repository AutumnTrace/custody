import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

// The console API. The proxy keeps the browser on one origin, so the session
// cookie (SameSite=Strict, path /api) works in dev exactly as in production,
// where the console serves this build itself.
const target = process.env.CONSOLE_URL ?? 'http://127.0.0.1:4300';
const proxy = { '/api': { target } };

export default defineConfig({
  plugins: [react()],
  server: { host: '127.0.0.1', port: 5173, strictPort: true, proxy },
  preview: { host: '127.0.0.1', port: 5173, strictPort: true, proxy },
  build: { sourcemap: true },
});
