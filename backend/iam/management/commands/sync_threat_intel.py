"""Comando ``python manage.py sync_threat_intel``.

Sincroniza dos fuentes con ``httpx``:

- el catálogo CISA KEV
  (https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json),
  tomando las últimas ``--limit`` vulnerabilidades (por defecto 30,
  ordenadas por ``dateAdded`` descendente) bajo el estándar ``CISA KEV``;
- los CVEs ``CRITICAL`` más recientes de NIST NVD API v2.0 (últimos 14
  días, hasta 20 resultados) bajo ``NIST NVD Critical``.

Todo se indexa de forma IDEMPOTENTE en ``OwaspKnowledgeChunk`` con
``aupdate_or_create`` por ``code`` (CVE) y embeddings deterministas de 384
dimensiones (``iam.owasp.build_chunk_embedding``). Un fallo de NVD
(rate-limit/timeout) registra un warning y no aborta la ingesta de CISA
KEV; un fallo de CISA sí se reporta como ``CommandError``.

Ejecutarlo dos veces produce exactamente el mismo estado: cada CVE se crea
la primera vez y se actualiza (mismo contenido, mismo embedding) en las
siguientes. El mismo flujo está expuesto en POST /threat-intel/sync
(``iam.routers.threat_intel``), que comparte ``iam.threat_intel``.
"""

from __future__ import annotations

import asyncio

from django.core.management.base import BaseCommand, CommandError

from iam.threat_intel import (
    DEFAULT_LIMIT,
    DEFAULT_NVD_DAYS,
    DEFAULT_NVD_LIMIT,
    KEV_FEED_URL,
    ThreatIntelSyncError,
    sync_kev_catalog,
)


class Command(BaseCommand):
    help = (
        "Sincroniza (idempotente) las últimas N vulnerabilidades explotadas "
        f"del catálogo CISA KEV (por defecto {DEFAULT_LIMIT}) y los CVEs "
        f"CRITICAL de NIST NVD de los últimos {DEFAULT_NVD_DAYS} días "
        f"(hasta {DEFAULT_NVD_LIMIT}) en la base de conocimiento pgvector, "
        "con embeddings deterministas de 384 dims."
    )

    def add_arguments(self, parser) -> None:
        parser.add_argument(
            "--limit",
            type=int,
            default=DEFAULT_LIMIT,
            help=f"Últimas N vulnerabilidades a indexar (defecto: {DEFAULT_LIMIT}).",
        )

    def handle(self, *args: object, **options: object) -> None:
        limit = int(options.get("limit", DEFAULT_LIMIT) or DEFAULT_LIMIT)
        if limit < 1:
            raise CommandError("--limit debe ser un entero mayor o igual que 1.")
        verbosity = int(options.get("verbosity", 1) or 0)

        try:
            result = asyncio.run(sync_kev_catalog(limit=limit))
        except ThreatIntelSyncError as exc:
            raise CommandError(str(exc)) from exc

        if verbosity >= 2:
            for cve in result["cves"]:
                self.stdout.write(f"  {cve}")
            for cve in result.get("nvd_cves", []):
                self.stdout.write(f"  [NVD] {cve}")

        self.stdout.write(
            self.style.SUCCESS(
                f"Sincronización CISA KEV lista: {result['synced']} "
                f"vulnerabilidades indexadas ({result['created']} creadas, "
                f"{result['updated']} actualizadas"
                + (
                    f", {result['skipped']} descartadas sin CVE válido"
                    if result["skipped"]
                    else ""
                )
                + ")."
            )
        )
        if result["catalog_version"]:
            self.stdout.write(
                f"Catálogo {result['catalog_version']} "
                f"(publicado: {result['date_released'] or 'n/d'})."
            )
        self.stdout.write(f"Fuente: {KEV_FEED_URL}")
        nvd_synced = int(result.get("nvd_synced", 0) or 0)
        if nvd_synced or result.get("nvd_error"):
            if nvd_synced:
                self.stdout.write(
                    self.style.SUCCESS(
                        f"Sincronización NIST NVD lista: {nvd_synced} CVEs "
                        f"CRITICAL indexados ({result.get('nvd_created', 0)} "
                        f"creados, {result.get('nvd_updated', 0)} "
                        f"actualizados"
                        + (
                            f", {result.get('nvd_skipped', 0)} descartados "
                            "sin CVE válido"
                            if result.get("nvd_skipped")
                            else ""
                        )
                        + ")."
                    )
                )
            if result.get("nvd_error"):
                self.stdout.write(
                    self.style.WARNING(
                        f"NVD omitido en esta pasada: {result['nvd_error']}"
                    )
                )
        self.stdout.write(
            "Búsqueda semántica: iam.owasp.search_owasp_context() "
            "(KEV y NVD comparten pool RAG con los controles OWASP)."
        )
