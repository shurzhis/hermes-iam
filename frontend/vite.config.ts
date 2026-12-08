import fs from "node:fs"
import path from "node:path"
import { fileURLToPath } from "node:url"
import react from "@vitejs/plugin-react"
import { defineConfig } from "vite"

const __dirname = path.dirname(fileURLToPath(import.meta.url))

export default defineConfig({
  plugins: [react()],
  server: {
    host: true,
    allowedHosts: true,
    https: {
      key: fs.readFileSync(path.resolve(__dirname, ".cert/key.pem")),
      cert: fs.readFileSync(path.resolve(__dirname, ".cert/cert.pem")),
    },
    proxy: {
      "/api": { target: "http://127.0.0.1:8000", changeOrigin: true, xfwd: true },
      "/chat": { target: "http://127.0.0.1:8000", changeOrigin: true, xfwd: true },
      "/login": {
        target: "http://127.0.0.1:8000",
        changeOrigin: true,
        xfwd: true,
        bypass(req) {
          if (req.headers.accept?.includes("text/html")) return "/index.html"
        },
      },
      "/mfa": { target: "http://127.0.0.1:8000", changeOrigin: true, xfwd: true },
      "/honeypot": { target: "http://127.0.0.1:8000", changeOrigin: true, xfwd: true },
      "/remediate": { target: "http://127.0.0.1:8000", changeOrigin: true, xfwd: true },
      "/report": { target: "http://127.0.0.1:8000", changeOrigin: true, xfwd: true },
      "/webhooks": { target: "http://127.0.0.1:8000", changeOrigin: true, xfwd: true },
      "/auth/challenge": { target: "http://127.0.0.1:8000", changeOrigin: true, xfwd: true },
      "/auth/login-sim": { target: "http://127.0.0.1:8000", changeOrigin: true, xfwd: true },
      "/auth": { target: "http://127.0.0.1:8000", changeOrigin: true, xfwd: true },
      "/security": { target: "http://127.0.0.1:8000", changeOrigin: true, xfwd: true },
      "/telemetry": { target: "http://127.0.0.1:8000", changeOrigin: true, xfwd: true },
      "/audit-code": { target: "http://127.0.0.1:8000", changeOrigin: true, xfwd: true },
      "/audit-linux": { target: "http://127.0.0.1:8000", changeOrigin: true, xfwd: true },
      "/audit-cloud": { target: "http://127.0.0.1:8000", changeOrigin: true, xfwd: true },
      "/audit-api": { target: "http://127.0.0.1:8000", changeOrigin: true, xfwd: true },
      "/audit-ad": { target: "http://127.0.0.1:8000", changeOrigin: true, xfwd: true },
      "/voice": { target: "http://127.0.0.1:8000", changeOrigin: true, xfwd: true },
      "/threat-intel": { target: "http://127.0.0.1:8000", changeOrigin: true, xfwd: true },
    },
  },
})
