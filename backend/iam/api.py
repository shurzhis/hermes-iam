"""
API pública de Hermes-IAM (django-ninja, endpoints asíncronos).

Montada en la raíz de ``core.urls``. Endpoints:

- POST /login               — auth con evaluación de riesgo IA (JWT HS256).
- GET  /honeypot/admin-keys — señuelo; siempre 403 y persiste hallazgos.
- GET  /telemetry           — telemetría (también /api/iam/telemetry; Bearer).
- POST /audit-api           — sondeo real de endpoints HTTP (también
                              /api/iam/audit-api; evaluate_iam_event
                              "API_AUDIT").
- POST /audit-ad            — auditoría de Active Directory (también
                              /api/iam/audit-ad; evaluate_iam_event
                              "AD_AUDIT"; sin contraseñas ni hashes en BD).
- POST /api/iam/audit-code  — auditoría de código, JWT y URLs.
- POST /api/iam/audit-cloud — auditoría de postura multi-nube.
- POST /api/iam/audit-linux — auditoría de identidades Linux.
- POST /api/iam/chat        — copiloto conversacional (alias /chat) que
                              evalúa el turno con CHAT_COPILOT y ejecuta
                              auditorías según la intención del mensaje.
- POST /voice/transcribe    — voz a texto con Groq Whisper (también
                              /api/iam/voice/transcribe; audio efímero).
- POST /threat-intel/sync    — indexa las últimas 30 vulnerabilidades
                              explotadas del catálogo CISA KEV en la base
                              de conocimiento pgvector (idempotente).


Las respuestas de chat, las auditorías y el señuelo exponen siempre
``spoken_reply``: la versión hablada (TTS) del resultado — la del motor si
la aporta o un fallback limpio determinista (``iam.spoken``) — pensada
para la consola de voz Purple Team.


La evaluación de riesgo se delega a ``hermes_engine.graph.evaluate_iam_event``
(contrato de 7 claves, CONTRACTS.md) a través de ``iam.engine_client``, que
importa el motor de forma perezosa y degrada a un fallback heurístico si no
está disponible: el arranque del servidor nunca se bloquea.
"""

from ninja import NinjaAPI

from iam.routers import audit_ad as audit_ad_router
from iam.routers import audit_api as audit_api_router
from iam.routers import audit_cloud as audit_cloud_router
from iam.routers import audit_code as audit_code_router
from iam.routers import audit_linux as audit_linux_router
from iam.routers import auth as auth_router
from iam.routers import chat as chat_router
from iam.routers import honeypot as honeypot_router
from iam.routers import telemetry as telemetry_router
from iam.routers import threat_intel as threat_intel_router
from iam.routers import voice as voice_router

api = NinjaAPI(
    title="Hermes IAM API",
    version="0.1.0",
    description=(
        "Identidades, señuelos y telemetría Purple Team con decisiones de "
        "riesgo generadas por el motor Hermes (evaluate_iam_event)."
    ),
)

# Routers montados en la raíz: /login, /honeypot/admin-keys, /telemetry,
# /audit-api y /audit-ad (alias /api/iam/*), /api/iam/audit-code,
# /api/iam/audit-linux, /api/iam/audit-cloud, el copiloto /api/iam/chat
# (alias /chat), /voice/transcribe (alias /api/iam/voice/transcribe) y
# /threat-intel/sync.
api.add_router("", auth_router.router)
api.add_router("", honeypot_router.router)
api.add_router("", telemetry_router.router)
api.add_router("", audit_api_router.router)
api.add_router("", audit_ad_router.router)
api.add_router("", audit_code_router.router)
api.add_router("", audit_linux_router.router)
api.add_router("", audit_cloud_router.router)
api.add_router("", chat_router.router)
api.add_router("", voice_router.router)
api.add_router("", threat_intel_router.router)

__all__ = ["api"]
