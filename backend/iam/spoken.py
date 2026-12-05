"""Respuesta hablada (TTS) compartida por los endpoints de ``iam``.

``spoken_reply`` es la variante oral de cada respuesta: texto plano, sin
Markdown, sin URLs y con longitud acotada, pensada para síntesis de voz en
la consola Purple Team.

Fuentes, por orden de prioridad:

1. La clave opcional ``spoken_reply`` (o aliases ``voice_reply`` /
   ``spoken_text``) que el motor puede añadir al resultado crudo de
   ``evaluate_iam_event`` — la extrae ``iam.engine_client`` junto al
   contrato de 7 claves.
2. Un fallback determinista construido aquí a partir del propio contrato
   (``spoken_fallback``) cuando la clave viene vacía o ausente.

Este módulo NO redacta secretos: solo condensa texto. Quien llama decide
qué textos pasan (los endpoints solo hablan de textos ya saneados o de
los textos propios del contrato).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

#: Longitud máxima del texto hablado (una locución razonable para TTS).
_MAX_SPOKEN_CHARS = 600
#: Recorte del diagnóstico dentro del fallback hablado.
_MAX_DIAGNOSIS_CHARS = 240

#: Decisiones del contrato en palabras, para no deletrear identificadores.
_DECISION_SPOKEN: dict[str, str] = {
    "ALLOW": "acceso permitido",
    "REQUIRE_MFA": "se requiere autenticación multifactor",
    "BLOCK_AND_REVOKE": "bloqueo y revocación de la sesión",
}

_CODE_FENCE_RE = re.compile(r"```.*?```", re.DOTALL)
_INLINE_CODE_RE = re.compile(r"`[^`\n]*`")
_MARKDOWN_LINK_RE = re.compile(r"!?\[[^\]]*\]\([^)]*\)")
_URL_RE = re.compile(r"\bhttps?://\S+", re.IGNORECASE)
_EMPHASIS_RE = re.compile(r"[*_#>`]+")
_SEPARATOR_SPACE_RE = re.compile(r"\s+([,.;:!?])")
_WHITESPACE_RE = re.compile(r"\s+")


def clean_spoken_text(value: str | None) -> str:
    """Condensa texto para TTS: plano, sin Markdown ni URLs, una línea.

    Conserva el contenido (incluidos saltos de línea semánticos de la
    remediación) en el campo original del que parte; aquí se aplana todo a
    una sola frase. Devuelve ``""`` para entradas vacías o ``None``.
    """
    if not value:
        return ""
    text = _CODE_FENCE_RE.sub(" ", value)
    text = _INLINE_CODE_RE.sub(" ", text)
    text = _MARKDOWN_LINK_RE.sub(" ", text)
    text = _URL_RE.sub(" ", text)
    text = _EMPHASIS_RE.sub(" ", text)
    text = _WHITESPACE_RE.sub(" ", text).strip()
    text = _SEPARATOR_SPACE_RE.sub(r"\1", text)
    return text[:_MAX_SPOKEN_CHARS].strip()


def spoken_fallback(
    result: Mapping[str, Any],
    *,
    label: str,
    attack_type: str | None = None,
    ai_diagnosis: str | None = None,
) -> str:
    """Fallback hablado determinista a partir del contrato de 7 claves.

    Habla la decisión en palabras naturales, el nivel de riesgo y, si los
    hay, el ataque detectado y un extracto del diagnóstico. Siempre devuelve
    una cadena no vacía apta para síntesis de voz.

    ``attack_type`` y ``ai_diagnosis`` son los textos YA SANEADOS por el
    router (redactados de secretos): si se aportan, se prefieren sobre los
    crudos del contrato — el fallback jamás debe reintroducir material que
    el router ya redactó.
    """
    decision = str(result.get("decision") or "").strip().upper()
    decision_spoken = _DECISION_SPOKEN.get(decision)
    if decision_spoken is None:
        decision_spoken = decision.lower().replace("_", " ") or "sin decisión"
    try:
        risk = float(result.get("risk_score") or 0.0)
    except (TypeError, ValueError):
        risk = 0.0

    parts: list[str] = [
        f"{label} completada.",
        f"Decisión del motor: {decision_spoken}.",
        f"Nivel de riesgo: {risk:.0f} sobre 100.",
    ]
    if result.get("attack_detected"):
        spoken_attack = clean_spoken_text(
            str(attack_type if attack_type is not None else result.get("attack_type") or "")
        ).replace("_", " ")
        parts.append(
            f"Se detectó un ataque: {spoken_attack}."
            if spoken_attack
            else "Se detectó un ataque."
        )
    spoken_diagnosis = clean_spoken_text(
        str(
            ai_diagnosis
            if ai_diagnosis is not None
            else (result.get("ai_diagnosis") or "")
        )
    )[:_MAX_DIAGNOSIS_CHARS].rstrip(" ,.;:")
    if spoken_diagnosis:
        parts.append(f"{spoken_diagnosis}.")

    return clean_spoken_text(" ".join(parts))


__all__ = ["clean_spoken_text", "spoken_fallback"]
