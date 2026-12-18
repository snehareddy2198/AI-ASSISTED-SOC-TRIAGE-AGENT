import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// https://vite.dev/config/
export default defineConfig({
  plugins: [react()],
  server: {
    fs: { deny: ['.env', '.env.*', '*.{crt,pem}', '**/.git/**', '**/.threatsense/**', '**/data/**'] },
    proxy: {
      '/api': 'http://127.0.0.1:3001',
    },
  },
})
