"""
Comando ``python manage.py seed_owasp``.

Siembra (de forma IDEMPOTENTE, ``update_or_create`` por ``code``) los 10
controles del **OWASP Top 10:2025** y los 10 del **OWASP Top 10 for LLM
Applications 2026**, con descripciones, guías de remediación concretas y
embeddings deterministas de 384 dimensiones generados con
``iam.owasp.build_chunk_embedding`` (secciones ponderadas que reutilizan la
normalización del generador determinista del proyecto,
``hermes_engine.behavior``).

El dataset incluye **palabras clave de código** — ``SELECT``,
``cursor.execute``, ``subprocess`` (A05:2025 Injection) y ``alg: none``
(A07:2025 Authentication Failures) — para que las consultas formuladas
sobre snippets reales (un ``SELECT`` concatenado, un
``cursor.execute(raw)`` o un JWT con ``alg: none`` pegado en el chat)
colisionen con el control correcto en el vocabulario indexado del RAG
(``iam.owasp.search_owasp_context`` restringe la consulta a ese
vocabulario: sin estas keywords, esos tokens serían ruido eliminado).

Ejecutarlo dos veces produce exactamente el mismo estado: cada control se
crea la primera vez y se actualiza (mismo contenido, mismo embedding) en
las siguientes.
"""

from __future__ import annotations

from django.core.management.base import BaseCommand

from iam.models import OwaspKnowledgeChunk
from iam.owasp import OWASP_KNOWLEDGE_DATASET, build_chunk_embedding


class Command(BaseCommand):
    help = (
        "Carga (idempotente) los 10 controles del OWASP Top 10:2025 y los "
        "10 del OWASP Top 10 for LLM Applications 2026 con sus guías de "
        "remediación y embeddings deterministas de 384 dimensiones."
    )

    def handle(self, *args: object, **options: object) -> None:
        verbosity = int(options.get("verbosity", 1) or 0)

        created_count = 0
        updated_count = 0
        for entry in OWASP_KNOWLEDGE_DATASET:
            embedding = build_chunk_embedding(entry)
            _chunk, created = OwaspKnowledgeChunk.objects.update_or_create(
                code=entry["code"],
                defaults={
                    "standard": entry["standard"],
                    "title": entry["title"],
                    "description": entry["description"],
                    "remediation_guide": entry["remediation_guide"],
                    "embedding": embedding,
                },
            )
            if created:
                created_count += 1
            else:
                updated_count += 1
            if verbosity >= 2:
                state = "creado" if created else "actualizado"
                self.stdout.write(f"{state}: {entry['code']} {entry['title']}")

        total = created_count + updated_count
        self.stdout.write(
            self.style.SUCCESS(
                f"Base de conocimiento OWASP lista: {total} controles "
                f"({created_count} creados, {updated_count} actualizados). "
                "Búsqueda semántica: iam.owasp.search_owasp_context()."
            )
        )
