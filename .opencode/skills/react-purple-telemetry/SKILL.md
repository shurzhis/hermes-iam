---
name: react-purple-telemetry
description: Interfaz Split-Screen en Vite + React + TypeScript para simulación y telemetría Purple Team.
---
1. Nunca uses `localStorage` ni `sessionStorage`; guarda el JWT solo en `useState`.
2. Izquierda: login con `simulated_ip` y `simulated_ua`, botón rojo de honeytoken (`GET /api/iam/honeypot/admin-keys`), auditor de código/JWT/URL (`POST /api/iam/audit-code`), selector de nube `ALL/AWS/AZURE/GCP` (`POST /api/iam/audit-cloud`) y botón de auditoría Linux (`POST /api/iam/audit-linux`).
3. Derecha: radar en vivo consultando `GET /api/iam/telemetry` cada 3 segundos con limpieza en `useEffect`.
