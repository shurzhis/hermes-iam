"""Inteligencia de amenazas (CISA KEV) indexada en pgvector para ``iam``.

Descarga con ``httpx`` el catálogo público de vulnerabilidades explotadas
(``known_exploited_vulnerabilities.json``), selecciona las últimas N por
``dateAdded`` y las indexa de forma IDEMPOTENTE en
``OwaspKnowledgeChunk`` (``aupdate_or_create`` por ``code`` = CVE) con
embeddings **deterministas** de 384 dimensiones
(``iam.owasp.build_chunk_embedding``), de modo que las KEV participan del
mismo pool RAG que los controles OWASP (``search_owasp_context`` ordena
por ``CosineDistance`` sin distinguir estándar).

Sin telemetría ni hallazgos: indexar inteligencia no es un evento del
contrato ``evaluate_iam_event``; la persistencia es únicamente la propia
base de conocimiento. Los fallos (red, HTTP distinto de 200, payload
inválido) se degradan a ``ThreatIntelSyncError`` — quien llama decide cómo
reportarlos (``CommandError`` en el comando, ``HttpError`` 502 en el
endpoint).
"""

from __future__ import annotations

import logging
import re
from typing import Any

import httpx

from iam.models import OwaspKnowledgeChunk
from iam.owasp import STANDARD_CISA_KEV, build_chunk_embedding

logger = logging.getLogger(__name__)

#: Feed público del catálogo de vulnerabilidades explotadas (CISA KEV).
KEV_FEED_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)

#: Número de vulnerabilidades indexadas por defecto (las últimas N).
DEFAULT_LIMIT = 30

#: La descarga del feed es un GET grande pero puntual: conexión rápida,
#: lectura holgada (el catálogo completo ronda los 2 MB).
_FETCH_TIMEOUT = httpx.Timeout(30.0, connect=10.0)

#: Corte defensivo del tamaño del feed (hoy ~2 MB; margen de sobra).
_MAX_FEED_BYTES = 32 * 1024 * 1024

#: CVEs válidos tal como los publica CISA (``code`` es clave natural,
#: max_length=20 del modelo: CVE-YYYY-NNNN...NNNN encaja justo).
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,10}$", re.IGNORECASE)


class ThreatIntelSyncError(RuntimeError):
    """Fallo controlado de la sincronización: red, HTTP o payload."""


async def fetch_kev_catalog(limit: int = DEFAULT_LIMIT) -> dict[str, Any]:
    """Descarga el feed KEV y devuelve las últimas ``limit`` vulnerabilidades.

    Ordena por ``dateAdded`` descendente (con desempate por ``cveID``) y
    recorta a ``limit``. El resto del catálogo no se descarga de nuevo: el
    feed completo llega en una sola petición y aquí solo se selecciona.
    """
    if not isinstance(limit, int) or limit < 1:
        raise ValueError("limit debe ser un entero mayor o igual que 1.")
    try:
        async with httpx.AsyncClient(
            timeout=_FETCH_TIMEOUT, follow_redirects=True
        ) as client:
            response = await client.get(KEV_FEED_URL)
    except httpx.HTTPError as exc:
        logger.warning("Fallo de red descargando el feed KEV de CISA: %s", exc)
        raise ThreatIntelSyncError(
            "No se pudo descargar el feed KEV de CISA."
        ) from exc

    if response.status_code != 200:
        raise ThreatIntelSyncError(
            f"CISA respondió HTTP {response.status_code} para el feed KEV."
        )
    if len(response.content) > _MAX_FEED_BYTES:
        raise ThreatIntelSyncError(
            "El feed KEV supera el tamaño máximo esperado (32 MB)."
        )
    try:
        catalog = response.json()
    except ValueError as exc:
        raise ThreatIntelSyncError("El feed KEV no es JSON válido.") from exc
    if not isinstance(catalog, dict):
        raise ThreatIntelSyncError("El feed KEV no es un objeto JSON.")

    vulnerabilities = catalog.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        raise ThreatIntelSyncError(
            "El feed KEV no trae la lista 'vulnerabilities'."
        )

    ordered = sorted(
        (item for item in vulnerabilities if isinstance(item, dict)),
        key=lambda item: (
            str(item.get("dateAdded") or ""),
            str(item.get("cveID") or ""),
        ),
        reverse=True,
    )
    return {
        "catalog_version": str(catalog.get("catalogVersion") or "") or None,
        "date_released": str(catalog.get("dateReleased") or "") or None,
        "vulnerabilities": ordered[:limit],
    }


def kev_entry(item: dict[str, Any]) -> dict[str, Any] | None:
    """Adapta una entrada KEV a la forma ``OwaspChunkData``.

    ``keywords`` (solo alimentan el embedding, no se persisten) llevan
    vendor/producto y la marca de ransomware para que consultas como
    ``ivanti rce`` o ``ransomware known`` colisionen con el CVE correcto.
    Devuelve ``None`` si la entrada no trae un CVE válido (se descarta).
    """
    cve = str(item.get("cveID") or "").strip().upper()
    if _CVE_RE.fullmatch(cve) is None:
        return None

    vendor = str(item.get("vendorProject") or "").strip()
    product = str(item.get("product") or "").strip()
    title = (
        str(item.get("vulnerabilityName") or "").strip()
        or f"{vendor} {product}".strip()
    )
    description = str(item.get("shortDescription") or "").strip()
    notes = str(item.get("notes") or "").strip()
    if notes:
        description = f"{description}\n\nNotas CISA: {notes}".strip()
    if vendor or product:
        description = f"{description}\n\nProducto: {vendor} {product}".strip()

    remediation = str(item.get("requiredAction") or "").strip()
    due_date = str(item.get("dueDate") or "").strip()
    if due_date:
        remediation = (
            f"{remediation}\n\nFecha límite de remediación exigida por "
            f"CISA: {due_date}."
        ).strip()

    ransomware = str(item.get("knownRansomwareCampaignUse") or "").strip()
    keywords = tuple(
        value
        for value in (
            vendor,
            product,
            "cisa kev",
            "known exploited vulnerability",
            "vulnerabilidad explotada",
            "in the wild",
            f"ransomware {ransomware.lower()}" if ransomware else "",
        )
        if value
    )

    return {
        "code": cve,
        "standard": STANDARD_CISA_KEV,
        "title": title[:255],
        "description": description,
        "remediation_guide": remediation,
        "keywords": keywords,
    }


async def sync_kev_catalog(limit: int = DEFAULT_LIMIT) -> dict[str, Any]:
    """Descarga las últimas ``limit`` KEV y las indexa (idempotente).

    ``aupdate_or_create`` por ``code`` (CVE): la primera sincronización crea
    cada fragmento y las siguientes actualizan contenido y embedding con el
    mismo texto (el embedding es determinista, así que re-sincronizar no
    deriva el vector). Devuelve el resumen para el comando/endpoint.
    """
    catalog = await fetch_kev_catalog(limit)

    created = 0
    updated = 0
    skipped = 0
    cves: list[str] = []
    for item in catalog["vulnerabilities"]:
        entry = kev_entry(item)
        if entry is None:
            skipped += 1
            continue
        embedding = build_chunk_embedding(entry)
        _chunk, was_created = await OwaspKnowledgeChunk.objects.aupdate_or_create(
            code=entry["code"],
            defaults={
                "standard": entry["standard"],
                "title": entry["title"],
                "description": entry["description"],
                "remediation_guide": entry["remediation_guide"],
                "embedding": embedding,
            },
        )
        cves.append(entry["code"])
        if was_created:
            created += 1
        else:
            updated += 1

    return {
        "synced": created + updated,
        "created": created,
        "updated": updated,
        "skipped": skipped,
        "source": KEV_FEED_URL,
        "catalog_version": catalog["catalog_version"],
        "date_released": catalog["date_released"],
        "cves": cves,
    }


__all__ = [
    "DEFAULT_LIMIT",
    "KEV_FEED_URL",
    "ThreatIntelSyncError",
    "fetch_kev_catalog",
    "kev_entry",
    "sync_kev_catalog",
]
