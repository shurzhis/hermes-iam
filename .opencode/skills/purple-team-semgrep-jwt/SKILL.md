---
name: purple-team-semgrep-jwt
description: Seguridad JWT con PyJWT, auditoría dinámica y Semgrep offline. Úsalo en autenticación o auditoría de código.
---
1. Usa `PyJWT` (`import jwt`), `algorithms=["HS256"]`, `exp` (15 min), `iat` y `jti` (UUIDv4).
2. En `CODE_AUDIT`: si `code_snippet` empieza por `eyJ`, audita cabecera/claims (`alg: none`, `exp`, `jti`) y prueba secretos débiles con `PyJWT`; si empieza por `http://` o `https://`, sondea CORS y rechazo de `alg: none` con `httpx.AsyncClient(timeout=5.0, follow_redirects=False)`; de lo contrario ejecuta Semgrep con `rules/iam_appsec_rules.yaml` (guardando snippets en `.tsx` si parecen JS/React o `.py` por defecto).
3. Códigos de salida Semgrep: `0` = limpio, `1` = vulnerabilidades encontradas (válido, no lanzar error), `> 1` = error real.
