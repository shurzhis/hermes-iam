"""POST /threat-intel/sync — inteligencia de amenazas CISA KEV → pgvector.

Expone el mismo flujo que ``python manage.py sync_threat_intel``
(comparten ``iam.threat_intel``): descarga con ``httpx`` el feed público
de CISA, toma las últimas 30 vulnerabilidades por ``dateAdded`` y las
indexa de forma idempotente en ``OwaspKnowledgeChunk`` con embeddings
deterministas de 384 dimensiones, bajo el estándar ``CISA KEV``.

Sin telemetría ni hallazgos: indexar inteligencia no es un evento del
contrato ``evaluate_iam_event``. Los fallos de red/payload se degradan a
502 sin propagar detalles del proveedor.
"""

from __future__ import annotations

import logging

from django.http import HttpRequest
from ninja import Router
from ninja.errors import HttpError

from iam.schemas import ThreatIntelSyncOut
from iam.threat_intel import DEFAULT_LIMIT, ThreatIntelSyncError, sync_kev_catalog

logger = logging.getLogger(__name__)

router = Router()


@router.post(
    "/threat-intel/sync",
    response=ThreatIntelSyncOut,
    summary="Sincronizar vulnerabilidades explotadas (CISA KEV)",
    description=(
        "Descarga el feed público de CISA KEV, toma las últimas "
        f"{DEFAULT_LIMIT} vulnerabilidades por dateAdded y las indexa de "
        "forma idempotente en la base de conocimiento pgvector "
        "(aupdate_or_create por CVE, embeddings deterministas de 384 dims, "
        "estándar CISA KEV). Responde el resumen de la pasada "
        "{synced, created, updated, skipped, cves, ...}. Los fallos de red "
        "o payload degradan a 502."
    ),
)
async def sync_threat_intel(request: HttpRequest) -> ThreatIntelSyncOut:
    try:
        result = await sync_kev_catalog(limit=DEFAULT_LIMIT)
    except ThreatIntelSyncError as exc:
        logger.warning("POST /threat-intel/sync falló: %s", exc)
        raise HttpError(502, str(exc)) from exc
    return ThreatIntelSyncOut(**result)


__all__ = ["router"]
