---
name: django-ninja-async-pgvector
description: Patrones asíncronos para Django 5+, Django Ninja, Pydantic v2 y pgvector. Úsalo en backend/iam/.
---
1. Prohibido usar `objects.get()`, `objects.filter()`, `.save()` o `authenticate()` síncronos dentro de `async def`. Usa `aget()`, `acreate()`, `aupdate()`, `afilter()`, `asave()` y `await user.acheck_password()`.
2. Modelos en `iam/models.py`: `UserIdentity`, `BehaviorVector` (`VectorField(dimensions=8)`), `ActiveSession` (`jti` UUIDv4 único, `ip_address`, `user_agent`, `is_revoked`), `Honeytoken` (`token`, `description`, `triggered_count`) y `SecurityIncident` (`timestamp`, `attack_type`, `severity`, `source_ip`, `ai_diagnosis`, `alert_dispatched`).
3. En `GET /honeypot/admin-keys` (y si llega el token canario `htk_live_aws_root_9f8a7b6c5d4e` en cabeceras), incrementa `triggered_count` con `F()`, revoca sesiones de esa IP con `.aupdate(is_revoked=True)` y guarda el `SecurityIncident` ANTES de devolver `403`.
4. Habilita CORS para `http://localhost:5173`.
