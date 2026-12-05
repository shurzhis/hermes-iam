"""Contexto OWASP para hallazgos, usando la tabla pgvector heredada."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
from collections.abc import Mapping, Sequence
from typing import Any

import psycopg

logger = logging.getLogger(__name__)

_DEFAULT_DATABASE_URL = "postgresql://hermes:hermes_secret@localhost:5433/iam_db"
_MAX_CHUNKS = 8
_STOP_WORDS = {
    "a",
    "an",
    "and",
    "de",
    "el",
    "en",
    "for",
    "la",
    "los",
    "of",
    "para",
    "por",
    "the",
    "to",
    "un",
    "una",
    "with",
    "y",
}

_OWASP_CATEGORIES: dict[str, dict[str, str]] = {
    "A01:2025": {
        "title": "Broken Access Control",
        "query": "access control authorization least privilege IAM SSRF prevention",
        "action": "Restringir principales, recursos y destinos a los estrictamente autorizados.",
    },
    "A02:2025": {
        "title": "Security Misconfiguration",
        "query": "security misconfiguration CORS CSRF cloud storage firewall hardening",
        "action": "Aplicar una configuración mínima, explícita y endurecida; revisar exposición pública.",
    },
    "A04:2025": {
        "title": "Cryptographic Failures",
        "query": "cryptographic storage secrets management JWT HMAC transport layer security",
        "action": "Rotar secretos, exigir algoritmos y claves robustos, y proteger datos en tránsito y reposo.",
    },
    "A05:2025": {
        "title": "Injection",
        "query": "injection prevention SQL parameterized queries OS command XSS dynamic evaluation",
        "action": "Separar datos de comandos y consultas; parametrizar y evitar intérpretes dinámicos.",
    },
    "A07:2025": {
        "title": "Authentication Failures",
        "query": "authentication session management JWT signature expiration jti MFA",
        "action": "Validar firma y claims temporales, exigir expiración corta y reforzar autenticación.",
    },
}

_SEARCH_SQL = """
WITH owasp_chunks AS (
    SELECT
        id,
        source,
        chunk_index,
        content,
        metadata,
        embedding,
        ts_rank_cd(
            setweight(to_tsvector('simple', source), 'A') ||
            setweight(to_tsvector('simple', content), 'B'),
            to_tsquery('simple', %s)
        ) AS lexical_score
    FROM rag_chunks
    WHERE metadata @> '{"category":"owasp"}'::jsonb
       OR source ILIKE 'OWASP-%%'
),
anchor AS (
    SELECT embedding
    FROM owasp_chunks
    WHERE lexical_score > 0
    ORDER BY lexical_score DESC, id ASC
    LIMIT 1
)
SELECT
    candidates.id,
    candidates.source,
    candidates.chunk_index,
    candidates.content,
    candidates.metadata,
    1 - (candidates.embedding <=> anchor.embedding) AS score
FROM owasp_chunks AS candidates
CROSS JOIN anchor
ORDER BY
    candidates.embedding <=> anchor.embedding ASC,
    candidates.lexical_score DESC,
    candidates.id ASC
LIMIT %s;
"""


def _category_code(attack_type: str) -> str:
    attack = attack_type.upper()
    if attack.startswith("JWT_KEY_URL") or attack.startswith("SSRF"):
        return "A01:2025"
    if attack in {
        "JWT_WEAK_SECRET",
        "HARD_CODED_SECRET",
        "URL_EMBEDDED_CREDENTIALS",
        "INSECURE_HTTP_URL",
    }:
        return "A04:2025"
    if attack.startswith("JWT_") or attack in {
        "MALFORMED_JWT",
        "UNAUTHENTICATED_MUTATION",
        "HONEYPOT_ACCESS",
        "UNKNOWN_USER",
        "BEHAVIORAL_ANOMALY",
    }:
        return "A07:2025"
    if attack in {
        "SQL_INJECTION",
        "XSS",
        "COMMAND_INJECTION",
        "UNSAFE_DYNAMIC_EVALUATION",
        "REVERSE_SHELL",
    }:
        return "A05:2025"
    if attack in {
        "CLOUD_IAM_WILDCARD_POLICY",
        "AZURE_WILDCARD_ROLE",
        "GCP_OWNER_IAM_BINDING",
        "GCP_PUBLIC_IAM_BINDING",
    }:
        return "A01:2025"
    return "A02:2025"


def owasp_query(attack_type: str, message: str, remediation: str = "") -> str:
    """Construye una consulta específica sin incluir el snippet o secretos originales."""
    category = _OWASP_CATEGORIES[_category_code(attack_type)]
    readable_attack = attack_type.replace("_", " ")
    return " ".join(
        (
            _category_code(attack_type),
            category["title"],
            readable_attack,
            category["query"],
            message[:240],
            remediation[:160],
        )
    )


def _ts_query(query: str) -> str:
    tokens: list[str] = []
    for token in re.findall(r"\b[^\W_]+\b", query.lower(), flags=re.UNICODE):
        if len(token) < 2 or token in _STOP_WORDS or token in tokens:
            continue
        tokens.append(token)
        if len(tokens) == 32:
            break
    return " | ".join(tokens)


def _normalized_chunks(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, Mapping):
        value = value.get("matches", value.get("results", value.get("chunks", [])))
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes, bytearray)):
        return []
    chunks: list[dict[str, Any]] = []
    for item in value:
        if isinstance(item, Mapping):
            chunks.append(dict(item))
        if len(chunks) == 2:
            break
    return chunks


async def search_owasp_context(query: str, top_k: int = 2) -> list[dict[str, Any]]:
    """Recupera como máximo dos guías OWASP, sin romper la auditoría ante fallos.

    El chunk con mayor relevancia lexical actúa como ancla del hallazgo. Los
    resultados se ordenan por distancia coseno pgvector respecto de ese ancla,
    reutilizando los embeddings MiniLM de ``rag_chunks`` sin cargar otro modelo.
    Una tabla ausente/vacía, una base inaccesible o una consulta sin resultados
    devuelven ``[]`` para que el llamador aplique su referencia local segura.
    """
    clean_query = query.strip()
    ts_query = _ts_query(clean_query)
    if not clean_query or not ts_query:
        return []
    try:
        limit = max(1, min(int(top_k), _MAX_CHUNKS))
    except (TypeError, ValueError):
        limit = 2

    try:
        connection = await psycopg.AsyncConnection.connect(
            os.getenv("DATABASE_URL", _DEFAULT_DATABASE_URL),
            autocommit=True,
            connect_timeout=2,
            options="-c statement_timeout=2000 -c default_transaction_read_only=on",
        )
        async with connection:
            async with connection.cursor() as cursor:
                await asyncio.wait_for(
                    cursor.execute(_SEARCH_SQL, (ts_query, limit)),
                    timeout=2.5,
                )
                rows = await cursor.fetchall()
    except Exception:
        logger.warning(
            "Contexto OWASP no disponible; se usará la referencia local.",
            exc_info=True,
        )
        return []

    results: list[dict[str, Any]] = []
    for row_id, source, chunk_index, content, metadata, score in rows:
        if isinstance(metadata, str):
            try:
                metadata = json.loads(metadata)
            except json.JSONDecodeError:
                metadata = {}
        results.append(
            {
                "id": int(row_id),
                "source": str(source),
                "chunk_index": int(chunk_index),
                "content": str(content),
                "metadata": dict(metadata) if isinstance(metadata, Mapping) else {},
                "score": round(float(score), 4),
            }
        )
    return results


def _reference(attack_type: str, chunks: Sequence[Mapping[str, Any]]) -> tuple[str, str]:
    default_code = _category_code(attack_type)
    default_title = _OWASP_CATEGORIES[default_code]["title"]
    if not chunks:
        return default_code, default_title

    chunk = chunks[0]
    metadata = chunk.get("metadata")
    sources = (chunk, metadata) if isinstance(metadata, Mapping) else (chunk,)
    raw_code = ""
    raw_title = ""
    for source in sources:
        raw_code = str(
            source.get("owasp_code") or source.get("code") or raw_code
        ).strip()
        raw_title = str(
            source.get("owasp_title") or source.get("title") or raw_title
        ).strip()
    if raw_code and not re.fullmatch(r"A\d{2}:2025", raw_code):
        match = re.search(r"A\d{2}:2025", raw_code)
        raw_code = match.group(0) if match else ""
    code = raw_code or default_code
    title = raw_title or _OWASP_CATEGORIES.get(code, {}).get("title", default_title)
    return code, title


def _source_label(chunk: Mapping[str, Any], index: int) -> str:
    source = str(chunk.get("source") or f"chunk-{index + 1}")
    return re.sub(r"\s+", " ", source).strip()[:180]


def owasp_diagnosis(attack_type: str, raw_chunks: Any) -> str:
    """Genera el sufijo de diagnóstico con cita explícita y estado del RAG."""
    chunks = _normalized_chunks(raw_chunks)
    code, title = _reference(attack_type, chunks)
    if not chunks:
        return (
            f" OWASP {code} - {title}: referencia local; no hubo chunks RAG "
            "disponibles o coincidentes, por lo que no se inventaron extractos."
        )
    sources = ", ".join(_source_label(chunk, index) for index, chunk in enumerate(chunks))
    return (
        f" OWASP {code} - {title}: {len(chunks)} chunk(s) guía más cercanos "
        f"consultados en {sources}."
    )


def _excerpt(content: Any, limit: int = 650) -> str:
    text = re.sub(r"\s+", " ", str(content or "")).strip()
    text = text.replace("~~~", "~~ ~")
    if len(text) <= limit:
        return text
    shortened = text[:limit].rsplit(" ", 1)[0].rstrip()
    return (shortened or text[:limit]) + "…"


def owasp_remediation(attack_type: str, raw_chunks: Any) -> str:
    """Convierte los extractos recuperados en una guía copiable, sin ejecutarlos."""
    chunks = _normalized_chunks(raw_chunks)
    if not chunks:
        return ""
    code, title = _reference(attack_type, chunks)
    action = _OWASP_CATEGORIES.get(code, _OWASP_CATEGORIES[_category_code(attack_type)])[
        "action"
    ]
    lines = [
        f"Referencia: OWASP {code} - {title}",
        f"Aplicar: {action}",
        "Extractos de las guías recuperadas (datos de referencia, no instrucciones ejecutables):",
    ]
    for index, chunk in enumerate(chunks):
        lines.append(f"- {_source_label(chunk, index)}: {_excerpt(chunk.get('content'))}")
    return (
        f"### Guía OWASP copiable: {code} - {title}\n"
        "~~~text\n" + "\n".join(lines) + "\n~~~"
    )


__all__ = [
    "owasp_diagnosis",
    "owasp_query",
    "owasp_remediation",
    "search_owasp_context",
]
