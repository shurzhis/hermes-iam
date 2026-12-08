"""
Cliente del motor de evaluación Hermes para los endpoints de ``iam``.

Contrato público (CONTRACTS.md), implementado por
``backend/hermes_engine/graph.py``::

    async def evaluate_iam_event(event_type: str, payload: dict) -> dict

    Retorna siempre las 7 claves:
        decision ("ALLOW" | "REQUIRE_MFA" | "BLOCK_AND_REVOKE"),
        risk_score (float),
        attack_detected (bool),
        attack_type (str | None),
        ai_diagnosis (str),
        remediation (str | None),
        alert_dispatched (bool)

Este módulo importa el motor DE FORMA PERZOSA (en tiempo de request, nunca
durante el arranque) para que el servidor suba aunque ``hermes_engine`` esté
incompleto. Si el motor no existe, falla, se cuelga o devuelve un resultado
que no cumple el contrato, se aplica un fallback heurístico determinista que:

- devuelve exactamente las mismas 7 claves;
- para ``AUDIT_CODE`` / ``CODE_AUDIT`` ejecuta el mismo análisis determinista
  que el motor (``hermes_engine.auditors.code_jwt``: ``audit_code`` +
  ``build_code_remediation``), de modo que un timeout del LLM remoto nunca
  sustituye las vulnerabilidades reales y su código parcheado por el aviso
  genérico «flujo no implementado»;
- persiste ``TelemetryLog``/``SecurityFinding`` SOLO cuando el motor no llegó
  a invocarse (el motor real ya persiste en su nodo ``persist_result_node``,
  incluida la revocación vía ``User.is_active`` y el envío de alertas, así
  que aquí no se duplica nada);
- nunca lanza excepciones hacia los endpoints: cualquier fallo se degrada a
  una decisión conservadora y queda registrado en el log.

Además de las 7 claves del contrato, el diccionario devuelto añade tres claves
internas (no forman parte del contrato del motor):

- ``engine_invoked``:      si se llegó a invocar el motor real;
- ``persisted_by_engine``: si el motor completó con éxito (y por tanto ya
  persistió telemetría y hallazgos por sí mismo);
- ``spoken_reply``:        respuesta hablada (TTS) opcional que el motor puede
                           añadir a su resultado crudo (claves ``spoken_reply``
                           / ``voice_reply`` / ``spoken_text``); ``None`` si
                           no la aporta — cada endpoint construye entonces su
                           fallback determinista (``iam.spoken``).

Nota: si el motor se invocó pero falló a mitad del grafo, no se persiste nada
desde aquí (no se puede saber si el nodo de persistencia alcanzó a ejecutarse
y no se arriesgan duplicados); el fallo queda en el log.
"""

from __future__ import annotations

import asyncio
import importlib
import logging
import math
import os
import re
from collections.abc import Mapping
from typing import Any

from iam.models import SecurityFinding, TelemetryLog, User

logger = logging.getLogger(__name__)

# Eventos soportados por el contrato.
EVENT_LOGIN = "LOGIN"
EVENT_HONEYPOT = "HONEYPOT"
EVENT_CODE_AUDIT = "CODE_AUDIT"
EVENT_API_AUDIT = "API_AUDIT"
EVENT_AWS_AUDIT = "AWS_AUDIT"
EVENT_CLOUD_AUDIT = "CLOUD_AUDIT"
EVENT_LINUX_AUDIT = "LINUX_AUDIT"
EVENT_AD_AUDIT = "AD_AUDIT"

# Evento del copiloto conversacional (POST /api/iam/chat, alias /chat). El
# motor decide si lo soporta: si aún no está implementado responde con el
# resultado genérico "flujo no implementado", que sigue cumpliendo el
# contrato, y el endpoint degrada a su copiloto local determinista.
EVENT_CHAT_COPILOT = "CHAT_COPILOT"

#: Alias que envían los endpoints de ``iam`` a la auditoría de código; el
#: motor lo normaliza a ``CODE_AUDIT`` (ver ``hermes_engine/graph.py``).
EVENT_AUDIT_CODE = "AUDIT_CODE"

#: Claves conversacionales opcionales que el motor puede añadir al contrato
#: (``reply`` e ``intent``). El contrato exige las 7 claves; estas extras no
#: son obligatorias, pero si aparecen el copiloto de ``iam`` las aprovecha.
_CHAT_REPLY_KEYS = ("reply", "chat_reply", "ai_reply", "answer")
_CHAT_INTENT_KEYS = ("intent", "chat_intent", "detected_intent")

#: Claves opcionales con la respuesta hablada (TTS) del motor; se expone como
#: ``spoken_reply`` para que los endpoints la prefieran sobre su fallback.
_SPOKEN_REPLY_KEYS = ("spoken_reply", "voice_reply", "spoken_text")

DECISION_ALLOW = "ALLOW"
DECISION_REQUIRE_MFA = "REQUIRE_MFA"
DECISION_BLOCK_AND_REVOKE = "BLOCK_AND_REVOKE"
_VALID_DECISIONS = (DECISION_ALLOW, DECISION_REQUIRE_MFA, DECISION_BLOCK_AND_REVOKE)

# Timeout de cada llamada LLM del grafo. Es el mismo límite que fijan
# ``hermes_engine/nodes.py`` y ``hermes_engine/auditors/chat_copilot.py``
# (``ChatOpenAI(timeout=12.0, max_retries=0)``) y el presupuesto total del
# motor se deriva de él.
LLM_TIMEOUT_SECONDS = 12.0

# Trabajo determinista que el motor puede acumular alrededor de las llamadas
# LLM en una sola evaluación: Semgrep (límite de 30 s), persistencia y alertas.
_ENGINE_DETERMINISTIC_BUDGET_SECONDS = 33.0

# Timeout máximo del motor real. Debe seguir siendo MAYOR que el timeout de
# una llamada LLM: si coincidieran, ``wait_for`` cancelaría al motor justo
# cuando su llamada LLM agota los 12 s y se perdería su propio respaldo
# (más estricto que el de ``iam`` para LOGIN, y con los hallazgos reales de
# las auditorías). ``HERMES_EVAL_TIMEOUT`` permite ajustarlo por entorno.
_EVAL_TIMEOUT_SECONDS = float(
    os.getenv(
        "HERMES_EVAL_TIMEOUT",
        str(LLM_TIMEOUT_SECONDS + _ENGINE_DETERMINISTIC_BUDGET_SECONDS),
    )
)

# ---------------------------------------------------------------------------
# Respaldo determinista de la auditoría de código (sin LLM).
# ---------------------------------------------------------------------------
#: Eventos de auditoría de código/JWT/URL del contrato.
_CODE_AUDIT_EVENTS = frozenset({EVENT_CODE_AUDIT, EVENT_AUDIT_CODE})
#: Claves que transportan el contenido a auditar, en el mismo orden que
#: ``code_audit_node`` en ``hermes_engine/nodes.py``.
_CODE_CONTENT_KEYS = (
    "code_snippet", "code", "snippet", "source_code", "token", "jwt", "url", "contenido",
)
#: Riesgo que impone un hallazgo según su severidad (espejo de
#: ``AUDIT_SEVERITY_RISK`` en ``hermes_engine/auditors/chat_copilot.py``).
_FINDING_SEVERITY_RISK = {"CRITICAL": 100.0, "HIGH": 80.0, "MEDIUM": 50.0, "LOW": 20.0}
_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
#: Máximo de hallazgos enumerados en ``ai_diagnosis``.
_MAX_LISTED_FINDINGS = 10
_JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*)"
    r"(?![A-Za-z0-9_-])"
)
_FENCED_BLOCK_RE = re.compile(r"```[ \t]*[A-Za-z0-9_+.-]*[ \t]*\r?\n?(.*?)```", re.DOTALL)
_CODE_SYNTAX_RE = re.compile(
    r"(?i)\b(?:import|from|def|class|const|let|var|function|export|return|"
    r"eval|exec|subprocess|cursor|jwt)\b"
)

# Import perezoso con caché: None = aún no probado, False = no disponible,
# callable = función cargada. Requiere reiniciar el proceso para reintentar
# tras un fallo de import (evita reintentos y spam de log por request).
_engine_fn: Any = None
_engine_unavailable = False


def _load_engine() -> Any:
    """Devuelve ``evaluate_iam_event`` o ``None``. Import perezoso, sin excepciones."""
    global _engine_fn, _engine_unavailable
    if _engine_fn is not None:
        return _engine_fn
    if _engine_unavailable:
        return None
    try:
        module = importlib.import_module("hermes_engine.graph")
    except ImportError as exc:
        _engine_unavailable = True
        logger.warning(
            "hermes_engine.graph no está disponible (%s); "
            "se usará el fallback heurístico de iam. Reinicia el proceso "
            "para reintentar la carga del motor.",
            exc,
        )
        return None
    fn = getattr(module, "evaluate_iam_event", None)
    if not callable(fn):
        _engine_unavailable = True
        logger.warning(
            "hermes_engine.graph no exporta evaluate_iam_event; "
            "se usará el fallback heurístico de iam."
        )
        return None
    _engine_fn = fn
    logger.info("Motor Hermes cargado: hermes_engine.graph.evaluate_iam_event")
    return fn


def _normalize_result(raw: Any) -> dict[str, Any] | None:
    """Valida y normaliza la salida del motor. ``None`` si no cumple el contrato."""
    if not isinstance(raw, dict):
        return None
    decision = raw.get("decision")
    if decision not in _VALID_DECISIONS:
        return None
    try:
        risk = float(raw.get("risk_score", 0.0))
    except (TypeError, ValueError):
        risk = 0.0
    attack_type = raw.get("attack_type")
    remediation = raw.get("remediation")
    return {
        "decision": decision,
        "risk_score": min(max(risk, 0.0), 100.0),
        "attack_detected": bool(raw.get("attack_detected", False)),
        "attack_type": str(attack_type) if attack_type else None,
        "ai_diagnosis": str(raw.get("ai_diagnosis") or ""),
        "remediation": str(remediation) if remediation is not None else None,
        "alert_dispatched": bool(raw.get("alert_dispatched", False)),
    }


def _extract_extra_text(raw: Any, keys: tuple[str, ...]) -> str | None:
    """Extrae una clave opcional del resultado crudo del motor."""
    if not isinstance(raw, dict):
        return None
    for key in keys:
        value = raw.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def severity_from_risk(risk_score: float) -> str:
    """Mapea risk_score a severidad. Umbrales idénticos a hermes_engine/nodes.py."""
    if risk_score >= 90.0:
        return SecurityFinding.Severity.CRITICAL
    if risk_score >= 70.0:
        return SecurityFinding.Severity.HIGH
    if risk_score >= 35.0:
        return SecurityFinding.Severity.MEDIUM
    return SecurityFinding.Severity.LOW


def _looks_like_cli(user_agent: str) -> bool:
    ua = (user_agent or "").lower()
    return any(
        marker in ua
        for marker in (
            "curl/",
            "wget/",
            "python-requests",
            "python-httpx",
            "aiohttp/",
            "powershell/",
            "hermes-cli",
        )
    )


def _code_audit_content(payload: Mapping[str, Any]) -> str:
    """Contenido que el motor auditaría para ``AUDIT_CODE`` (cadena vacía si no hay).

    Sigue el orden de claves de ``code_audit_node``. Un mensaje conversacional
    (el chat envía el texto completo) puede traer el artefacto dentro: se
    extrae el JWT o el bloque de código vallado solo cuando el texto no es ya
    código, para no recortar un archivo legítimo que cite un token.
    """
    for key in _CODE_CONTENT_KEYS:
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            content = value.strip()
            break
    else:
        content = str(payload.get("message") or "").strip()
    if not content:
        return ""
    lowered = content.lower()
    if (
        content.startswith(("http://", "https://", "eyJ"))
        or lowered.startswith("bearer ")
    ):
        return content

    if not _CODE_SYNTAX_RE.search(content):
        token = _JWT_RE.search(content)
        if token:
            return token.group(1)
    blocks = [
        body.strip() for body in _FENCED_BLOCK_RE.findall(content) if body.strip()
    ]
    if blocks:
        prose = _FENCED_BLOCK_RE.sub(" ", content)
        if not _CODE_SYNTAX_RE.search(prose):
            return "\n\n".join(blocks)
    return content


def _code_audit_contract(
    findings: list[dict[str, Any]],
    remediation: str | None,
) -> dict[str, Any]:
    """Contrato de 7 claves a partir de hallazgos de ``audit_code``."""
    origin = "Análisis determinista de código (Semgrep y reglas locales, sin LLM): "
    if not findings:
        return {
            "decision": DECISION_ALLOW,
            "risk_score": 0.0,
            "attack_detected": False,
            "attack_type": None,
            "ai_diagnosis": origin + "no se detectaron vulnerabilidades en el contenido auditado.",
            "remediation": None,
            "alert_dispatched": False,
        }
    ranked = sorted(
        findings,
        key=lambda item: (
            _SEVERITY_ORDER.get(item.get("severity"), len(_SEVERITY_ORDER)),
            item.get("line") or 0,
        ),
    )
    risk = max(
        _FINDING_SEVERITY_RISK.get(item.get("severity"), 20.0) for item in ranked
    )
    decision = (
        DECISION_BLOCK_AND_REVOKE if risk >= 70.0
        else DECISION_REQUIRE_MFA if risk >= 35.0
        else DECISION_ALLOW
    )
    summary = []
    for item in ranked[:_MAX_LISTED_FINDINGS]:
        line = f" (línea {item['line']})" if item.get("line") else ""
        summary.append(
            f"[{item.get('severity')}] {item.get('attack_type')}: "
            f"{item.get('message')}{line}"
        )
    if len(ranked) > _MAX_LISTED_FINDINGS:
        summary.append(f"y {len(ranked) - _MAX_LISTED_FINDINGS} hallazgos adicionales")
    return {
        "decision": decision,
        "risk_score": risk,
        "attack_detected": True,
        "attack_type": str(ranked[0].get("attack_type") or "CODE_AUDIT"),
        "ai_diagnosis": origin + "; ".join(summary),
        "remediation": remediation,
        "alert_dispatched": False,
    }


async def _deterministic_code_audit(
    payload: Mapping[str, Any],
) -> dict[str, Any] | None:
    """Auditoría de código sin LLM para cuando el motor no entregó un resultado.

    Reutiliza el análisis determinista del motor —``audit_code`` y
    ``build_code_remediation`` de ``hermes_engine.auditors.code_jwt``— con el
    import perezoso habitual, de modo que un timeout del LLM remoto (o un motor
    caído) devuelva las vulnerabilidades reales y su código parcheado en lugar
    del fallback genérico. Devuelve ``None`` si no hay contenido que auditar o
    el módulo no está disponible.
    """
    content = _code_audit_content(payload)
    if not content:
        return None
    try:
        from hermes_engine.auditors.code_jwt import (
            audit_code,
            build_code_remediation,
        )
    except Exception:
        logger.warning(
            "hermes_engine.auditors.code_jwt no está disponible; AUDIT_CODE no "
            "puede ejecutar el análisis determinista.",
            exc_info=True,
        )
        return None
    try:
        findings = list(await audit_code(content))
    except Exception:
        # Semgrep es un binario externo: se reintenta con las reglas locales.
        logger.warning(
            "audit_code falló con Semgrep; se reintenta solo con reglas locales.",
            exc_info=True,
        )
        try:
            findings = list(await audit_code(content, use_semgrep=False))
        except Exception:
            logger.exception("El análisis determinista de código falló por completo.")
            return None
    remediation = build_code_remediation(findings) if findings else None
    return _code_audit_contract(findings, remediation)


async def _fallback_evaluate(event_type: str, payload: dict[str, Any]) -> dict[str, Any]:
    """
    Heurística determinista (sin LLM, sin red) que respeta el contrato.

    La política espeja la del propio motor (``hermes_engine/nodes.py``):
    identidad desconocida -> bloqueo; credenciales inválidas o anomalía ->
    MFA obligatoria; fuerza bruta sostenida -> bloqueo; todo acceso al
    honeypot -> bloqueo y hallazgo. ``AUDIT_CODE`` / ``CODE_AUDIT`` ejecutan
    además el análisis determinista de código del motor (ver
    ``_deterministic_code_audit``).
    """
    p = payload or {}
    event = (event_type or "").strip().upper()

    if event == EVENT_HONEYPOT:
        if p.get("canary_used"):
            return {
                "decision": DECISION_BLOCK_AND_REVOKE,
                "risk_score": 100.0,
                "attack_detected": True,
                "attack_type": "HONEYPOT_TOKEN_USED",
                "ai_diagnosis": (
                    "Uso del honeytoken raíz canario contra el señuelo "
                    "/honeypot/admin-keys (fallback heurístico)."
                ),
                "remediation": (
                    "Bloquear la IP de origen, revocar sus sesiones y rotar "
                    "las credenciales expuestas."
                ),
                "alert_dispatched": False,
            }
        return {
            "decision": DECISION_BLOCK_AND_REVOKE,
            "risk_score": 95.0,
            "attack_detected": True,
            "attack_type": "HONEYPOT_ACCESS",
            "ai_diagnosis": (
                "Sondeo del endpoint señuelo /honeypot/admin-keys; todo "
                "acceso al honeypot se considera hostil (fallback heurístico)."
            ),
            "remediation": "Bloquear la IP de origen y preservar la telemetría.",
            "alert_dispatched": False,
        }

    if event == EVENT_LOGIN:
        failures = int(p.get("recent_failures") or 0)
        risk_base = 55.0 if _looks_like_cli(p.get("user_agent", "")) else 45.0
        # user_id is None => la identidad no existe (el endpoint siempre lo aporta).
        if p.get("user_id") is None:
            return {
                "decision": DECISION_BLOCK_AND_REVOKE,
                "risk_score": 85.0,
                "attack_detected": True,
                "attack_type": "UNKNOWN_USER",
                "ai_diagnosis": (
                    "Intento de login contra una identidad IAM inexistente "
                    "(fallback heurístico)."
                ),
                "remediation": (
                    "Rechazar el acceso e investigar el origen y el "
                    "identificador utilizado."
                ),
                "alert_dispatched": False,
            }
        if not p.get("success"):
            if failures >= 8:
                return {
                    "decision": DECISION_BLOCK_AND_REVOKE,
                    "risk_score": min(60.0 + failures * 4.0, 100.0),
                    "attack_detected": True,
                    "attack_type": "CREDENTIAL_STUFFING",
                    "ai_diagnosis": (
                        f"{failures} fallos de autenticación recientes: "
                        "patrón de fuerza bruta (fallback heurístico)."
                    ),
                    "remediation": (
                        "Bloquear la cuenta/IP de origen y forzar el roteo "
                        "de credenciales."
                    ),
                    "alert_dispatched": False,
                }
            return {
                "decision": DECISION_REQUIRE_MFA,
                "risk_score": risk_base,
                "attack_detected": False,
                "attack_type": None,
                "ai_diagnosis": (
                    "Credenciales inválidas con identidad conocida; se exige "
                    "MFA para el siguiente acceso (fallback heurístico)."
                ),
                "remediation": "Validar un segundo factor y revisar el contexto del login.",
                "alert_dispatched": False,
            }
        return {
            "decision": DECISION_ALLOW,
            "risk_score": 8.0,
            "attack_detected": False,
            "attack_type": None,
            "ai_diagnosis": (
                "Login de una identidad conocida dentro del patrón esperado "
                "(fallback heurístico)."
            ),
            "remediation": None,
            "alert_dispatched": False,
        }

    if event in _CODE_AUDIT_EVENTS:
        # La auditoría de código nunca degrada al aviso genérico: las reglas
        # deterministas del motor no dependen del LLM.
        deterministic = await _deterministic_code_audit(payload)
        if deterministic is not None:
            return deterministic

    # Eventos de auditoría aún sin flujo: misma política que el motor real.
    return {
        "decision": DECISION_REQUIRE_MFA,
        "risk_score": 50.0,
        "attack_detected": False,
        "attack_type": None,
        "ai_diagnosis": (
            f"El flujo {event} todavía no está implementado (fallback heurístico)."
        ),
        "remediation": "No ejecutar acciones automáticas hasta habilitar el flujo de auditoría.",
        "alert_dispatched": False,
    }


async def _persist_fallback(
    event_type: str,
    payload: dict[str, Any],
    result: dict[str, Any],
) -> None:
    """
    Persiste telemetría/hallazgos cuando el motor NO se invocó.

    Espeja ``hermes_engine/nodes.py::persist_result_node`` (severidad,
    condición de hallazgo, actualización de ``risk_score`` y revocación vía
    ``is_active=False`` en BLOCK_AND_REVOKE). Sin notificaciones: si el motor
    no está, su notifier tampoco. Nunca lanza: un fallo de persistencia no
    debe tumbar la respuesta HTTP (p. ej. BD sin migrar durante bootstrap).
    """
    try:
        user = None
        if payload.get("user_id") is not None:
            user = await User.objects.filter(pk=payload["user_id"]).afirst()
        elif payload.get("username"):
            user = await User.objects.filter(username=payload["username"]).afirst()

        telemetry = await TelemetryLog.objects.acreate(
            user=user,
            event_type=event_type,
            payload=dict(payload),
            source_ip=payload.get("source_ip"),
            user_agent=str(payload.get("user_agent") or ""),
            risk_score=result["risk_score"],
            decision=result["decision"],
            attack_detected=result["attack_detected"],
        )

        ai_diagnosis = result["ai_diagnosis"]
        geolocation = payload.get("geolocation")
        if isinstance(geolocation, dict) and geolocation:
            ai_diagnosis = (
                f"{ai_diagnosis} Origen: {geolocation.get('city', 'Unknown')}, "
                f"{geolocation.get('country', 'Unknown')} "
                f"({geolocation.get('isp', 'Unknown')})."
            ).strip()

        if result["attack_detected"] or result["decision"] != DECISION_ALLOW:
            await SecurityFinding.objects.acreate(
                user=user,
                telemetry_log=telemetry,
                event_type=event_type,
                attack_type=(result["attack_type"] or "BEHAVIORAL_ANOMALY")[:100],
                severity=severity_from_risk(result["risk_score"]),
                risk_score=result["risk_score"],
                ai_diagnosis=ai_diagnosis,
                remediation=result["remediation"],
                source_ip=payload.get("source_ip"),
                alert_dispatched=False,
            )

        if user is not None:
            updates: dict[str, Any] = {"risk_score": result["risk_score"]}
            if result["decision"] == DECISION_BLOCK_AND_REVOKE and user.is_active:
                # Sin modelo ActiveSession: desactivar el usuario revoca su acceso.
                updates["is_active"] = False
            await User.objects.filter(pk=user.pk).aupdate(**updates)
    except Exception:
        logger.exception(
            "No se pudo persistir el resultado del fallback (event_type=%s).",
            event_type,
        )


async def evaluate_iam_event_safe(
    event_type: str,
    payload: dict[str, Any],
    *,
    persist_fallback: bool = True,
) -> dict[str, Any]:
    """
    Wrapper del contrato ``evaluate_iam_event``. NUNCA lanza excepciones.

    Devuelve las 7 claves del contrato + ``engine_invoked`` +
    ``persisted_by_engine`` + ``spoken_reply`` (claves internas, ver
    docstring del módulo). ``persist_fallback=False`` permite que un
    endpoint persista el fallback con una política propia sin duplicar
    registros.
    """
    fn = _load_engine()
    if fn is not None:
        try:
            raw = await asyncio.wait_for(
                fn(event_type, payload),
                timeout=_EVAL_TIMEOUT_SECONDS,
            )
        except asyncio.TimeoutError:
            logger.error(
                "evaluate_iam_event excedió %.0fs (event_type=%s); se usa el fallback.",
                _EVAL_TIMEOUT_SECONDS,
                event_type,
            )
            raw = None
        except Exception:
            logger.exception(
                "evaluate_iam_event falló (event_type=%s); se usa el fallback.",
                event_type,
            )
            raw = None
        result = _normalize_result(raw)
        if result is not None:
            return {
                **result,
                "spoken_reply": _extract_extra_text(raw, _SPOKEN_REPLY_KEYS),
                "engine_invoked": True,
                "persisted_by_engine": True,
            }
        logger.warning(
            "El motor devolvió un resultado que no cumple el contrato "
            "(event_type=%s); se usa el fallback sin re-persistir.",
            event_type,
        )
        degraded = await _fallback_evaluate(event_type, payload)
        return {
            **degraded,
            "spoken_reply": None,
            "engine_invoked": True,
            "persisted_by_engine": False,
        }

    # Motor no disponible: fallback con persistencia propia opcional.
    result = await _fallback_evaluate(event_type, payload)
    if persist_fallback:
        await _persist_fallback(event_type, payload, result)
    return {
        **result,
        "spoken_reply": None,
        "engine_invoked": False,
        "persisted_by_engine": False,
    }


async def evaluate_chat_copilot(payload: dict[str, Any]) -> dict[str, Any]:
    """
    Evaluación del copiloto de chat (``CHAT_COPILOT``). NUNCA lanza excepciones.

    Como ``evaluate_iam_event_safe`` pero SIN persistir jamás desde ``iam``:
    la telemetría/hallazgos del evento de chat son decisión exclusiva del
    motor; ``iam`` registra telemetría únicamente cuando el copiloto ejecuta
    una auditoría (CODE_AUDIT / CLOUD_AUDIT / LINUX_AUDIT), con la misma
    política de correlación que los endpoints dedicados.

    Además de las 7 claves del contrato (+ ``engine_invoked`` y
    ``persisted_by_engine``), extrae las claves conversacionales opcionales
    que el motor puede añadir al resultado y las expone como:

    - ``chat_reply``:  respuesta natural del LLM (``None`` si no la aporta);
    - ``chat_intent``: intención detectada por el motor (``None`` ídem);
    - ``spoken_reply``: respuesta hablada (TTS) del motor (``None`` ídem).

    Si el motor no está disponible, falla o devuelve un resultado que no
    cumple el contrato, se degrada al fallback heurístico con las tres
    claves en ``None``.
    """
    fn = _load_engine()
    if fn is not None:
        try:
            raw = await asyncio.wait_for(
                fn(EVENT_CHAT_COPILOT, payload),
                timeout=_EVAL_TIMEOUT_SECONDS,
            )
        except asyncio.TimeoutError:
            logger.error(
                "evaluate_iam_event excedió %.0fs (event_type=%s); se usa el fallback.",
                _EVAL_TIMEOUT_SECONDS,
                EVENT_CHAT_COPILOT,
            )
            raw = None
        except Exception:
            logger.exception(
                "evaluate_iam_event falló (event_type=%s); se usa el fallback.",
                EVENT_CHAT_COPILOT,
            )
            raw = None
        result = _normalize_result(raw)
        if result is not None:
            return {
                **result,
                "chat_reply": _extract_extra_text(raw, _CHAT_REPLY_KEYS),
                "chat_intent": _extract_extra_text(raw, _CHAT_INTENT_KEYS),
                "spoken_reply": _extract_extra_text(raw, _SPOKEN_REPLY_KEYS),
                "engine_invoked": True,
                "persisted_by_engine": True,
            }
        logger.warning(
            "El motor devolvió un resultado que no cumple el contrato "
            "(event_type=%s); se usa el fallback sin persistir.",
            EVENT_CHAT_COPILOT,
        )

    # Motor no disponible: _load_engine ya registró el fallo de import la
    # primera vez; aquí no se repite el aviso por cada request.

    degraded = await _fallback_evaluate(EVENT_CHAT_COPILOT, payload)
    return {
        **degraded,
        "chat_reply": None,
        "chat_intent": None,
        "spoken_reply": None,
        "engine_invoked": fn is not None,
        "persisted_by_engine": False,
    }


def build_user_embedding(payload: dict[str, Any]) -> list[float] | None:
    """
    Construye el embedding de comportamiento de 8 dimensiones para
    ``User.behavior_embedding`` reutilizando la codificación del motor
    (``hermes_engine.behavior.build_behavior_vector``) con el mismo subconjunto
    de índices que ``hermes_engine/nodes.py::_model_behavior_vector``:
    octetos IPv4 (0-3), red local (4), Linux (5) y hora cíclica (8, 9).

    Import perezoso: si ``hermes_engine`` no está disponible (o el payload es
    inválido), devuelve ``None`` y el llamador simplemente no siembra el
    baseline.
    """
    try:
        from hermes_engine.behavior import build_behavior_vector
    except ImportError:
        logger.warning(
            "hermes_engine.behavior no disponible: no se siembra el baseline "
            "de comportamiento."
        )
        return None
    try:
        full = build_behavior_vector(payload)
        selected = [full[index] for index in (0, 1, 2, 3, 4, 5, 8, 9)]
        norm = math.sqrt(math.fsum(component * component for component in selected))
        if norm == 0.0:
            return None
        return [component / norm for component in selected]
    except (ValueError, TypeError, IndexError):
        logger.warning(
            "Payload inválido para el embedding de comportamiento; no se "
            "siembra el baseline.",
            exc_info=True,
        )
        return None


__all__ = [
    "EVENT_AD_AUDIT",
    "EVENT_API_AUDIT",
    "EVENT_AUDIT_CODE",
    "EVENT_AWS_AUDIT",
    "EVENT_CHAT_COPILOT",
    "EVENT_CLOUD_AUDIT",
    "EVENT_CODE_AUDIT",
    "EVENT_HONEYPOT",
    "EVENT_LINUX_AUDIT",
    "EVENT_LOGIN",
    "LLM_TIMEOUT_SECONDS",
    "build_user_embedding",
    "evaluate_chat_copilot",
    "evaluate_iam_event_safe",
    "severity_from_risk",
]
