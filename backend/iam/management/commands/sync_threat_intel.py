"""Comando ``python manage.py sync_threat_intel``.

Descarga con ``httpx`` el catálogo CISA KEV
(https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json),
toma las últimas ``--limit`` vulnerabilidades (por defecto 30, ordenadas
por ``dateAdded`` descendente) y las indexa de forma IDEMPOTENTE en
``OwaspKnowledgeChunk`` con ``aupdate_or_create`` por ``code`` (CVE) y
embeddings deterministas de 384 dimensiones
(``iam.owasp.build_chunk_embedding``), bajo el estándar ``CISA KEV``.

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
    KEV_FEED_URL,
    ThreatIntelSyncError,
    sync_kev_catalog,
)


class Command(BaseCommand):
    help = (
        "Sincroniza (idempotente) las últimas N vulnerabilidades explotadas "
        f"del catálogo CISA KEV (por defecto {DEFAULT_LIMIT}) en la base de "
        "conocimiento pgvector, con embeddings deterministas de 384 dims."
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
        self.stdout.write(
            "Búsqueda semántica: iam.owasp.search_owasp_context() "
            "(las KEV comparten pool RAG con los controles OWASP)."
        )
