import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

export default defineConfig({
  plugins: [react()],
  build: {
    // The Content Security Policy allows files from the server and nothing inline.
    assetsInlineLimit: 0,
    modulePreload: { polyfill: false },
    target: 'es2023',
  },
  server: {
    // For `npm run dev`, with `make serve` in another terminal.
    proxy: { '/api': { target: 'https://127.0.0.1:8445', secure: false } },
  },
})
