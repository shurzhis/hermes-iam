"""POST /threat-intel/sync — inteligencia de amenazas (KEV + NVD) → pgvector.

Expone el mismo flujo que ``python manage.py sync_threat_intel``
(comparten ``iam.threat_intel``): descarga con ``httpx`` el feed público
de CISA (últimas 30 vulnerabilidades por ``dateAdded``, estándar
``CISA KEV``) y los CVEs ``CRITICAL`` más recientes de NIST NVD API v2.0
(estándar ``NIST NVD Critical``), indexándolos de forma idempotente en
``OwaspKnowledgeChunk`` con embeddings deterministas de 384 dimensiones.

Sin telemetría ni hallazgos: indexar inteligencia no es un evento del
contrato ``evaluate_iam_event``. Los fallos de CISA se degradan a 502 sin
propagar detalles del proveedor; los de NVD (rate-limit/timeout) solo
registran un warning y la respuesta sigue reflejando la ingesta de KEV.
"""

from __future__ import annotations

import logging

from django.http import HttpRequest
from ninja import Router
from ninja.errors import HttpError

from iam.schemas import ThreatIntelSyncOut
from iam.threat_intel import (
    DEFAULT_LIMIT,
    DEFAULT_NVD_DAYS,
    DEFAULT_NVD_LIMIT,
    ThreatIntelSyncError,
    sync_kev_catalog,
)

logger = logging.getLogger(__name__)

router = Router()


@router.post(
    "/threat-intel/sync",
    response=ThreatIntelSyncOut,
    summary="Sincronizar inteligencia de amenazas (CISA KEV + NIST NVD)",
    description=(
        "Descarga el feed público de CISA KEV, toma las últimas "
        f"{DEFAULT_LIMIT} vulnerabilidades por dateAdded, consulta los CVEs "
        f"CRITICAL de los últimos {DEFAULT_NVD_DAYS} días en NIST NVD "
        f"(hasta {DEFAULT_NVD_LIMIT}) y lo indexa todo de forma idempotente "
        "en la base de conocimiento pgvector (aupdate_or_create por CVE, "
        "embeddings deterministas de 384 dims). Responde el resumen por "
        "fuente {kev_synced, nvd_synced, nvd_cves, ...}. Un fallo de CISA "
        "degrada a 502; un rate-limit/timeout de NVD solo genera un warning "
        "y mantiene la ingesta de KEV."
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
