import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

export default defineConfig({
  plugins: [react()],
  server: {
    allowedHosts: true,
    proxy: {
      // Cubre todo /api/iam/*, incluido POST /api/iam/audit-linux/apply-patch (HITL).
      '/api': { target: 'http://127.0.0.1:8000', changeOrigin: true },
      '/chat': { target: 'http://127.0.0.1:8000', changeOrigin: true, xfwd: true },
      '/login': {
        target: 'http://127.0.0.1:8000',
        changeOrigin: true,
        bypass(req) {
          if (req.headers.accept?.includes('text/html')) return '/index.html'
        },
      },
      '/mfa': { target: 'http://127.0.0.1:8000', changeOrigin: true },
      '/honeypot': { target: 'http://127.0.0.1:8000', changeOrigin: true, xfwd: true },
      '/remediate': { target: 'http://127.0.0.1:8000', changeOrigin: true, xfwd: true },
      '/report': { target: 'http://127.0.0.1:8000', changeOrigin: true, xfwd: true },
      '/webhooks': { target: 'http://127.0.0.1:8000', changeOrigin: true, xfwd: true },
      '/auth/challenge': { target: 'http://127.0.0.1:8000', changeOrigin: true, xfwd: true },
      '/auth/login-sim': { target: 'http://127.0.0.1:8000', changeOrigin: true, xfwd: true },
      '/auth': { target: 'http://127.0.0.1:8000', changeOrigin: true, xfwd: true },
      '/security': { target: 'http://127.0.0.1:8000', changeOrigin: true, xfwd: true },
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
