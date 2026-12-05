import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

export default defineConfig({
  plugins: [react()],
  server: {
    allowedHosts: [".ts.net"],
    proxy: {
      '/api': { target: 'http://127.0.0.1:8000', changeOrigin: true },
      '/chat': { target: 'http://127.0.0.1:8000', changeOrigin: true },
      '/login': { target: 'http://127.0.0.1:8000', changeOrigin: true },
      '/honeypot': { target: 'http://127.0.0.1:8000', changeOrigin: true },
      '/telemetry': { target: 'http://127.0.0.1:8000', changeOrigin: true },
      '/audit-code': { target: 'http://127.0.0.1:8000', changeOrigin: true },
      '/audit-linux': { target: 'http://127.0.0.1:8000', changeOrigin: true },
      '/audit-cloud': { target: 'http://127.0.0.1:8000', changeOrigin: true },
      '/audit-api': { target: 'http://127.0.0.1:8000', changeOrigin: true },
      '/audit-ad': { target: 'http://127.0.0.1:8000', changeOrigin: true },
      '/voice': { target: 'http://127.0.0.1:8000', changeOrigin: true },
      '/threat-intel': { target: 'http://127.0.0.1:8000', changeOrigin: true },
    },
  },
})
