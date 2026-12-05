"""
GET /honeypot/admin-keys — señuelo Purple Team.

Semántica (skill django-ninja-async-pgvector): todo acceso a este endpoint es
hostil por definición. El endpoint NUNCA devuelve claves:

1. Detecta el token canario ``htk_live_aws_root_9f8a7b6c5d4e`` en cabeceras
   (Authorization/X-Api-Key/X-Api-Token/X-Admin-Token/X-Auth-Token), en
   comparación de tiempo constante.
2. Delega en ``evaluate_iam_event("HONEYPOT", payload)``. Tanto el motor real
   (su nodo persist_result) como el fallback del ``engine_client`` persisten
   ``TelemetryLog`` + ``SecurityFinding`` ANTES de responder.
3. Responde 403 con un cuerpo que simula un endpoint real mal autenticado,
   sin revelar que es un honeypot. Incluye ``spoken_reply`` (la variante
   hablada del error, igual de creíble) para que la consola de voz pueda
   leerlo en alta voz sin romper el señuelo.

Revocación de sesiones: con el modelo actual no existe ``ActiveSession``; la
revocación la aplica el motor desactivando al usuario en BLOCK_AND_REVOKE
(``User.is_active=False``) y el fallback replica esa política. La contención
por IP quedará cuando se apruebe un modelo de sesiones/bloqueos.
"""

from __future__ import annotations

import logging
import os
from secrets import compare_digest

from django.http import HttpRequest, HttpResponse, JsonResponse
from django.utils import timezone
from ninja import Router

from iam.engine_client import EVENT_HONEYPOT, evaluate_iam_event_safe
from iam.utils import client_ip

logger = logging.getLogger(__name__)

router = Router()

#: Honeytoken canario (configurable vía entorno).
HONEYTOKEN_CANARY = os.getenv(
    "HONEYPOT_CANARY_TOKEN", "htk_live_aws_root_9f8a7b6c5d4e"
)

#: Cabeceras donde se acepta el canario (la primera coincide con JWT Bearer).
_CANARY_HEADERS = ("Authorization", "X-Api-Key", "X-Api-Token", "X-Admin-Token", "X-Auth-Token")

#: Mensaje de error creíble de un endpoint real mal autenticado.
HONEYPOT_DETAIL = "Authentication credentials were not provided."
#: Variante hablada (TTS) del mismo error: sigue sin revelar el señuelo.
HONEYPOT_SPOKEN_REPLY = "Credenciales de autenticación no proporcionadas. Acceso denegado."


def _find_canary(request: HttpRequest) -> tuple[bool, str | None]:
    """Busca el canario en las cabeceras candidatas. Comparación constante."""
    for header in _CANARY_HEADERS:
        raw = request.headers.get(header)
        if not raw:
            continue
        candidate = raw.strip()
        if header == "Authorization" and candidate.lower().startswith("bearer "):
            candidate = candidate[7:].strip()
        if candidate and compare_digest(candidate, HONEYTOKEN_CANARY):
            return True, header
    return False, None


@router.get(
    "/honeypot/admin-keys",
    summary="Endpoint señuelo (siempre 403)",
    description=(
        "Recurso ficticio de claves de administración. Cualquier acceso se "
        "registra como hallazgo de seguridad antes de responder 403 con "
        "{detail, spoken_reply}."
    ),
)
async def honeypot_admin_keys(request: HttpRequest) -> HttpResponse:
    source_ip = client_ip(request)
    user_agent = request.headers.get("User-Agent", "")
    canary_used, canary_header = _find_canary(request)

    payload = {
        "path": request.path,
        "canary_used": canary_used,
        "canary_header": canary_header,
        "source_ip": source_ip,
        "user_agent": user_agent,
        "timestamp": timezone.now().isoformat(),
    }

    # La persistencia (telemetría + hallazgo) ocurre DENTRO de esta llamada,
    # siempre ANTES de responder.
    await evaluate_iam_event_safe(EVENT_HONEYPOT, payload)

    # Señuelo: mensaje creíble de endpoint real mal autenticado, con su
    # variante hablada para la consola de voz.
    return JsonResponse(
        {
            "detail": HONEYPOT_DETAIL,
            "spoken_reply": HONEYPOT_SPOKEN_REPLY,
        },
        status=403,
    )


__all__ = ["HONEYTOKEN_CANARY", "HONEYPOT_DETAIL", "HONEYPOT_SPOKEN_REPLY", "router"]
