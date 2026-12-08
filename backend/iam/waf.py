"""
WAF heurístico de Hermes-IAM.

``inspect_attack_payload`` recorre los valores de un payload (incluyendo
diccionarios y listas anidadas) buscando firmas de ataque con expresiones
regulares insensibles a mayúsculas/minúsculas. No sustituye a un WAF de
producción: es una primera línea de defensa determinista y sin dependencias
externas para los endpoints expuestos de ``iam``.

Firmas detectadas:

- ``SQL_INJECTION``      — inyección SQL clásica.
- ``XSS``                — Cross-Site Scripting.
- ``SSRF``               — Server-Side Request Forgery (metadatos cloud, loopback).
- ``REVERSE_SHELL_RCE``  — ejecución remota / shells inversas.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

#: (attack_type, referencia OWASP, patrones literales) en orden de evaluación.
_ATTACK_SIGNATURES: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    (
        "SQL_INJECTION",
        "A03:2025 Injection",
        ("' OR ", '" OR ', "--", "UNION SELECT", "SLEEP(", "DROP TABLE"),
    ),
    (
        "XSS",
        "A03:2025 Injection (XSS)",
        ("<script", "onerror=", "onload=", "javascript:", "<svg"),
    ),
    (
        "SSRF",
        "A10:2021 Server-Side Request Forgery (SSRF)",
        ("169.254.169.254", "127.0.0.1", "localhost", "file://", "gopher://"),
    ),
    (
        "REVERSE_SHELL_RCE",
        "A03:2025 Injection (RCE)",
        (
            "/dev/tcp/",
            "bash -i",
            "nc -e",
            "mkfifo",
            "import socket",
            "; whoami",
            "cat /etc/passwd",
            "$(",
        ),
    ),
    (
        "COOKIE_TAMPERING",
        "A01:2025 Broken Access Control (Cookie Tampering)",
        ("admin=true", "role=admin", "is_admin=1", "auth=bypass", "session=admin"),
    ),
    (
        "FUZZING",
        "A05:2025 Security Misconfiguration (Fuzzing)",
        ("../../../../", "%00", "${jndi:", "AAAA" * 8, "FUZZ"),
    ),
)

#: Firmas precompiladas: (attack_type, owasp, ((regex, literal), ...)).
_COMPILED_SIGNATURES: tuple[
    tuple[str, str, tuple[tuple[re.Pattern[str], str], ...]], ...
] = tuple(
    (
        attack_type,
        owasp,
        tuple(
            (re.compile(re.escape(pattern), re.IGNORECASE), pattern)
            for pattern in patterns
        ),
    )
    for attack_type, owasp, patterns in _ATTACK_SIGNATURES
)


def _iter_strings(value: Any) -> Iterator[str]:
    """Genera los valores hoja de ``value`` como texto (dict/list anidados)."""
    if isinstance(value, dict):
        for item in value.values():
            yield from _iter_strings(item)
    elif isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            yield from _iter_strings(item)
    elif value is not None:
        yield str(value)


def inspect_attack_payload(data: dict) -> dict | None:
    """
    Inspecciona ``data`` y devuelve la primera firma de ataque encontrada.

    Retorna ``None`` si no hay coincidencias. En caso contrario devuelve::

        {
            "attack_type": "SQL_INJECTION",
            "owasp": "A03:2025 Injection",
            "matched_snippet": "' OR ",
        }

    La comparación es insensible a mayúsculas/minúsculas y recorre todos los
    valores anidados del payload.
    """
    if not isinstance(data, dict):
        return None

    for text in _iter_strings(data):
        for attack_type, owasp, patterns in _COMPILED_SIGNATURES:
            for regex, _literal in patterns:
                match = regex.search(text)
                if match is None:
                    continue
                snippet = match.group(0)
                if len(snippet) > 200:
                    snippet = snippet[:200]
                return {
                    "attack_type": attack_type,
                    "owasp": owasp,
                    "matched_snippet": snippet,
                }

    return None


__all__ = ["inspect_attack_payload"]
