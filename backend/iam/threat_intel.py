"""Inteligencia de amenazas (CISA KEV + NIST NVD) indexada en pgvector.

Descarga con ``httpx``:

- el catálogo público de vulnerabilidades explotadas de CISA
  (``known_exploited_vulnerabilities.json``), selecciona las últimas N por
  ``dateAdded`` y las indexa bajo ``CISA KEV``;
- los CVEs ``CRITICAL`` más recientes de NIST NVD API v2.0 (últimos
  ``NVD_DAYS`` días, hasta ``NVD_LIMIT`` resultados) bajo
  ``NIST NVD Critical``.

Ambas fuentes se persisten de forma IDEMPOTENTE en ``OwaspKnowledgeChunk``
(``aupdate_or_create`` por ``code`` = CVE) con embeddings **deterministas**
de 384 dimensiones (``iam.owasp.build_chunk_embedding``), de modo que
participan del mismo pool RAG que los controles OWASP
(``search_owasp_context`` ordena por ``CosineDistance`` sin distinguir
estándar).

Sin telemetría ni hallazgos: indexar inteligencia no es un evento del
contrato ``evaluate_iam_event``; la persistencia es únicamente la propia
base de conocimiento. Un fallo de CISA KEV se degrada a
``ThreatIntelSyncError`` y aborta la pasada (``CommandError`` en el
comando, ``HttpError`` 502 en el endpoint). Un fallo de NVD (rate-limit,
timeout, payload inválido) solo registra un warning y conserva intacta la
sincronización de CISA KEV.
"""

from __future__ import annotations

import logging
import os
import re
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

from iam.models import STANDARD_NVD_CRITICAL, OwaspKnowledgeChunk
from iam.owasp import STANDARD_CISA_KEV, build_chunk_embedding

logger = logging.getLogger(__name__)

#: Feed público del catálogo de vulnerabilidades explotadas (CISA KEV).
KEV_FEED_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)

#: Endpoint de NIST NVD API v2.0.
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

#: Número de vulnerabilidades indexadas por defecto (las últimas N).
DEFAULT_LIMIT = 30

#: Número de CVEs críticos de NVD indexados por defecto.
DEFAULT_NVD_LIMIT = 20

#: Ventana temporal (días) de publicación consultada en NVD.
DEFAULT_NVD_DAYS = 14

#: La descarga del feed es un GET grande pero puntual: conexión rápida,
#: lectura holgada (el catálogo completo ronda los 2 MB).
_FETCH_TIMEOUT = httpx.Timeout(30.0, connect=10.0)

#: NVD limita agresivamente el acceso público: 20 s de margen total.
_NVD_TIMEOUT = httpx.Timeout(20.0)

#: Corte defensivo del tamaño del feed (hoy ~2 MB; margen de sobra).
_MAX_FEED_BYTES = 32 * 1024 * 1024

#: CVEs válidos tal como los publica CISA (``code`` es clave natural,
#: max_length=20 del modelo: CVE-YYYY-NNNN...NNNN encaja justo).
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,10}$", re.IGNORECASE)

#: Preferencia de métricas CVSS de NVD (primera disponible).
_NVD_CVSS_METRIC_KEYS = ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40")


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


def _nvd_isoformat(moment: datetime) -> str:
    """Formatea una fecha UTC exactamente como exige NVD (``...000Z``)."""
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _nvd_english_description(cve: dict[str, Any]) -> str:
    """Devuelve la primera descripción en inglés publicada por NVD."""
    for description in cve.get("descriptions") or []:
        if not isinstance(description, dict):
            continue
        if description.get("lang") == "en" and description.get("value"):
            return str(description["value"]).strip()
    return ""


def _nvd_base_score(cve: dict[str, Any]) -> tuple[float | None, str | None]:
    """Extrae la puntuación base CVSS (v3.1 > v3.0 > v4.0) y su severidad."""
    metrics = cve.get("metrics")
    if not isinstance(metrics, dict):
        return None, None
    for key in _NVD_CVSS_METRIC_KEYS:
        entries = metrics.get(key)
        if not isinstance(entries, list):
            continue
        for metric in entries:
            if not isinstance(metric, dict):
                continue
            cvss_data = metric.get("cvssData")
            if not isinstance(cvss_data, dict):
                continue
            raw_score = cvss_data.get("baseScore")
            if raw_score is None:
                continue
            try:
                score = float(raw_score)
            except (TypeError, ValueError):
                continue
            severity = str(
                cvss_data.get("baseSeverity")
                or metric.get("baseSeverity")
                or ""
            ).strip()
            return score, severity or None
    return None, None


def _nvd_primary_cwe(cve: dict[str, Any]) -> str | None:
    """Extrae el CWE principal (prefiriendo ``CWE-NNN`` sobre ``NVD-CWE-*``)."""
    fallback: str | None = None
    for weakness in cve.get("weaknesses") or []:
        if not isinstance(weakness, dict):
            continue
        for description in weakness.get("description") or []:
            if not isinstance(description, dict):
                continue
            value = str(description.get("value") or "").strip()
            if not value:
                continue
            if value.upper().startswith("CWE-"):
                return value
            if fallback is None and value.upper().startswith("NVD-CWE-"):
                fallback = value
    return fallback


def _normalise_nvd_item(item: dict[str, Any]) -> dict[str, Any] | None:
    """Normaliza un elemento de NVD (o uno ya normalizado) a un dict plano.

    Acepta tanto la forma cruda de la API (``{"cve": {...}}``) como la
    salida de ``fetch_nvd_critical_cves``; así la persistencia es tolerante
    a tests y a futuras envolturas del proveedor.
    """
    nested = item.get("cve")
    cve = nested if isinstance(nested, dict) else item
    cve_id = str(
        cve.get("id")
        or item.get("id")
        or item.get("cve_id")
        or item.get("code")
        or (item.get("cve") if isinstance(item.get("cve"), str) else "")
        or ""
    ).strip().upper()
    if _CVE_RE.fullmatch(cve_id) is None:
        return None

    description = _nvd_english_description(cve)
    if not description:
        description = str(
            item.get("description") or item.get("summary") or ""
        ).strip()

    score = item.get("base_score")
    if score is None:
        score = item.get("cvss_score", item.get("score"))
    if score is not None:
        try:
            score = float(score)
        except (TypeError, ValueError):
            score = None
    severity = item.get("severity")
    if score is None:
        score, detected_severity = _nvd_base_score(cve)
        severity = severity or detected_severity

    cwe = str(
        item.get("cwe") or item.get("cwe_id") or item.get("weakness") or ""
    ).strip() or _nvd_primary_cwe(cve)
    published = str(
        cve.get("published")
        or item.get("published")
        or item.get("published_date")
        or ""
    ).strip()

    return {
        "id": cve_id,
        "cve_id": cve_id,
        "code": cve_id,
        "description": description,
        "base_score": score,
        "cvss_score": score,
        "severity": str(severity or "").strip() or None,
        "cwe": cwe or None,
        "published": published or None,
    }


async def fetch_nvd_critical_cves(
    limit: int = DEFAULT_NVD_LIMIT, days: int = DEFAULT_NVD_DAYS
) -> list[dict[str, Any]]:
    """Consulta NVD API v2.0 y devuelve los CVEs ``CRITICAL`` recientes.

    Filtra por ``cvssV3Severity=CRITICAL`` y por publicación dentro de los
    últimos ``days`` días. Si existe ``NVD_API_KEY`` (no vacía) la envía en
    la cabecera ``apiKey``; en caso contrario respeta el límite público.
    Cada elemento incluye el identificador, la descripción en inglés, la
    puntuación base CVSS y el CWE principal (cuando existen).
    """
    if not isinstance(limit, int) or limit < 1:
        raise ValueError("limit debe ser un entero mayor o igual que 1.")
    if not isinstance(days, int) or days < 1:
        raise ValueError("days debe ser un entero mayor o igual que 1.")

    now = datetime.now(timezone.utc)
    params = {
        "cvssV3Severity": "CRITICAL",
        "pubStartDate": _nvd_isoformat(now - timedelta(days=days)),
        "pubEndDate": _nvd_isoformat(now),
        "resultsPerPage": limit,
    }
    api_key = (os.getenv("NVD_API_KEY") or "").strip()
    request_kwargs: dict[str, Any] = {"params": params}
    if api_key:
        request_kwargs["headers"] = {"apiKey": api_key}

    try:
        async with httpx.AsyncClient(
            timeout=_NVD_TIMEOUT, follow_redirects=True
        ) as client:
            response = await client.get(NVD_API_URL, **request_kwargs)
    except httpx.TimeoutException as exc:
        logger.warning("Timeout consultando NIST NVD API v2.0: %s", exc)
        raise ThreatIntelSyncError(
            "Timeout consultando NIST NVD API v2.0."
        ) from exc
    except httpx.HTTPError as exc:
        logger.warning("Fallo de red consultando NIST NVD API v2.0: %s", exc)
        raise ThreatIntelSyncError(
            "No se pudo consultar NIST NVD API v2.0."
        ) from exc

    if response.status_code in (403, 429):
        raise ThreatIntelSyncError(
            "NIST NVD limitó la consulta "
            f"(HTTP {response.status_code}); se reintentará en la próxima "
            "sincronización."
        )
    if response.status_code != 200:
        raise ThreatIntelSyncError(
            f"NIST NVD respondió HTTP {response.status_code}."
        )

    try:
        payload = response.json()
    except ValueError as exc:
        raise ThreatIntelSyncError("La respuesta de NVD no es JSON válido.") from exc
    if not isinstance(payload, dict):
        raise ThreatIntelSyncError("La respuesta de NVD no es un objeto JSON.")

    vulnerabilities = payload.get("vulnerabilities")
    if vulnerabilities is None:
        return []
    if not isinstance(vulnerabilities, list):
        raise ThreatIntelSyncError(
            "La respuesta de NVD no trae la lista 'vulnerabilities'."
        )

    results: list[dict[str, Any]] = []
    for item in vulnerabilities:
        if not isinstance(item, dict):
            continue
        normalised = _normalise_nvd_item(item)
        if normalised is None:
            continue
        results.append(normalised)
        if len(results) >= limit:
            break
    return results


def nvd_entry(item: dict[str, Any]) -> dict[str, Any] | None:
    """Adapta un CVE de NVD a la forma ``OwaspChunkData`` para persistirlo.

    El título resume la descripción; el score CVSS y el CWE se conservan en
    descripción/guía y alimentan las keywords del embedding determinista.
    Devuelve ``None`` si el elemento no trae un CVE válido.
    """
    normalised = _normalise_nvd_item(item)
    if normalised is None:
        return None

    cve = normalised["code"]
    description = normalised["description"] or (
        "NIST NVD no publicó una descripción en inglés para este CVE."
    )
    score = normalised["base_score"]
    cwe = normalised["cwe"]
    published = normalised["published"]

    snippet = " ".join(description.split())
    title = f"{cve} CRITICAL"
    if cwe:
        title = f"{title} ({cwe})"
    if snippet:
        title = f"{title}: {snippet}"
    title = title[:255]

    details = [description]
    if score is not None:
        details.append(f"Puntuación base CVSS: {score:.1f}.")
    else:
        details.append("Severidad CRITICAL según NIST NVD (sin score CVSS).")
    if cwe:
        details.append(f"CWE principal: {cwe}.")
    if published:
        details.append(f"Publicado: {published}.")

    remediation = (
        f"Revisar {cve} y aplicar las actualizaciones o mitigaciones del "
        "fabricante; NIST NVD la clasifica como CRITICAL."
    )
    if score is not None:
        remediation = f"{remediation}\n\nPuntuación base CVSS: {score:.1f}."
    if cwe:
        remediation = f"{remediation}\n\nCWE principal: {cwe}."
    remediation = (
        f"{remediation}\n\nReferencia: "
        f"https://nvd.nist.gov/vuln/detail/{cve}"
    )

    keywords = tuple(
        value
        for value in (
            "nist nvd",
            "nvd critical",
            "critical vulnerability",
            "vulnerabilidad crítica",
            cwe or "",
            f"cvss {score:.1f}" if score is not None else "",
            f"nvd {published[:10]}" if published else "",
        )
        if value
    )

    return {
        "code": cve,
        "standard": STANDARD_NVD_CRITICAL,
        "title": title,
        "description": "\n\n".join(details),
        "remediation_guide": remediation,
        "keywords": keywords,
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


async def _upsert_entry(entry: dict[str, Any]) -> bool:
    """Indexa un fragmento por ``code`` y devuelve si fue creado."""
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
    return was_created


async def sync_kev_catalog(
    limit: int = DEFAULT_LIMIT,
    *,
    nvd_limit: int = DEFAULT_NVD_LIMIT,
    nvd_days: int = DEFAULT_NVD_DAYS,
) -> dict[str, Any]:
    """Sincroniza CISA KEV y los CVEs críticos recientes de NIST NVD.

    Primero descarga las últimas ``limit`` KEV. Si CISA falla, la excepción
    se propaga (el comando/endpoint la traducen a error). Después consulta
    NVD con ``nvd_limit``/``nvd_days``: cualquier fallo de NVD (rate-limit,
    timeout, payload inválido) se registra como warning y NO revierte ni
    aborta la ingesta de KEV ya completada.

    Ambas fuentes usan ``aupdate_or_create`` por ``code`` (CVE): la primera
    sincronización crea cada fragmento y las siguientes actualizan
    contenido y embedding con el mismo texto (el embedding es determinista,
    así que re-sincronizar no deriva el vector). El resumen separa los
    contadores por fuente (``kev_synced`` y ``nvd_synced``) y mantiene las
    claves históricas de CISA KEV para compatibilidad.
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
        was_created = await _upsert_entry(entry)
        cves.append(entry["code"])
        if was_created:
            created += 1
        else:
            updated += 1
    kev_synced = created + updated

    nvd_created = 0
    nvd_updated = 0
    nvd_skipped = 0
    nvd_cves: list[str] = []
    nvd_error: str | None = None
    try:
        nvd_items = await fetch_nvd_critical_cves(
            limit=nvd_limit, days=nvd_days
        )
    except Exception as exc:  # NVD nunca debe tumbar la ingesta de KEV.
        nvd_items = []
        nvd_error = str(exc)
        logger.warning(
            "Sincronización NIST NVD omitida (CISA KEV continúa): %s", exc
        )

    for item in nvd_items:
        entry = nvd_entry(item)
        if entry is None:
            nvd_skipped += 1
            continue
        was_created = await _upsert_entry(entry)
        nvd_cves.append(entry["code"])
        if was_created:
            nvd_created += 1
        else:
            nvd_updated += 1
    nvd_synced = nvd_created + nvd_updated

    return {
        # Claves históricas (CISA KEV), conservadas para no romper clientes.
        "synced": kev_synced,
        "created": created,
        "updated": updated,
        "skipped": skipped,
        "source": KEV_FEED_URL,
        "catalog_version": catalog["catalog_version"],
        "date_released": catalog["date_released"],
        "cves": cves,
        # Resumen por fuente solicitado por el contrato extendido.
        "kev_synced": kev_synced,
        "nvd_synced": nvd_synced,
        "nvd_created": nvd_created,
        "nvd_updated": nvd_updated,
        "nvd_skipped": nvd_skipped,
        "nvd_source": NVD_API_URL,
        "nvd_cves": nvd_cves,
        "nvd_error": nvd_error,
    }


__all__ = [
    "DEFAULT_LIMIT",
    "DEFAULT_NVD_DAYS",
    "DEFAULT_NVD_LIMIT",
    "KEV_FEED_URL",
    "NVD_API_URL",
    "ThreatIntelSyncError",
    "fetch_kev_catalog",
    "fetch_nvd_critical_cves",
    "kev_entry",
    "nvd_entry",
    "sync_kev_catalog",
]
