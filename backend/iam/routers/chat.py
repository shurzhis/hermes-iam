"""
POST /api/iam/chat (alias /chat) — copiloto conversacional de Hermes-IAM.

Flujo (100% asíncrono, ORM async):

1. Resuelve la identidad opcionalmente: ``Authorization: Bearer <JWT>``.
   Sin cabecera -> chat anónimo; con cabecera inválida -> 401 (un token
   roto no es lo mismo que ausencia de token).
2. Invoca SIEMPRE ``evaluate_iam_event("CHAT_COPILOT", payload)`` (vía
   ``evaluate_chat_copilot``). El mensaje crudo viaja al motor de forma
   efímera; el motor sanitiza su propia telemetría y ``iam`` nunca
   persiste ese payload.
3. Divide la responsabilidad según quién atiende el turno:
   - MOTOR REAL: cuando ``hermes_engine`` implementa CHAT_COPILOT
     (resultado válido, sin el marcador «flujo no implementado»), el motor
     clasifica, ejecuta el plan de auditoría y persiste telemetría y
     hallazgos por sí mismo (``persist_result_node``). ``iam`` NO repite
     la auditoría: expone la respuesta/evaluación del motor tal cual.
   - MODO DEGRADADO (motor ausente, caído o sin CHAT_COPILOT todavía):
     el copiloto local de ``iam`` clasifica la intención con heurística
     determinista y ejecuta la auditoría con la misma política que los
     endpoints dedicados, registrando ``TelemetryLog``/``SecurityFinding``
     con correlación por ``audit_id`` y sin duplicar lo que el motor ya
     persistió.
4. Responde ``{"reply", "intent", "evaluation", "spoken_reply"}``:
    ``evaluation`` es el contrato de 7 claves de la auditoría ejecutada (o
    del análisis del motor sobre el turno) y ``null`` en conversación simple
    degradada; ``spoken_reply`` es la versión hablada (TTS) del turno.

Seguridad del canal (regla dura): NINGUNA contraseña ni token se guarda en
BD. Toda copia persistida por ``iam`` (telemetría, hallazgos) pasa antes
por ``_redact_sensitive_text``; la telemetría que el motor haya persistido
para una auditoría de ``iam`` se sobrescribe con la copia saneada; y los
literales sensibles del mensaje se eliminan también de cualquier eco del
motor en la respuesta.
"""

from __future__ import annotations

import logging
import re
from uuid import uuid4

import jwt
from django.http import HttpRequest
from django.utils import timezone
from ninja import Router
from ninja.errors import HttpError

from iam.engine_client import (
    EVENT_CLOUD_AUDIT,
    EVENT_LINUX_AUDIT,
    evaluate_chat_copilot,
    evaluate_iam_event_safe,
    severity_from_risk,
)
from iam.models import SecurityFinding, TelemetryLog, User
from iam.schemas import ChatEvaluationOut, ChatIn, ChatOut
from iam.security import decode_access_token
from iam.spoken import clean_spoken_text, spoken_fallback
from iam.utils import get_client_ip, is_ip_banned

logger = logging.getLogger(__name__)

router = Router()

# ---------------------------------------------------------------------------
# Intenciones soportadas por el copiloto.
# ---------------------------------------------------------------------------
INTENT_CHAT = "chat"
INTENT_AUDIT_CODE = "audit_code"
INTENT_AUDIT_CLOUD = "audit_cloud"
INTENT_AUDIT_LINUX = "audit_linux"
_KNOWN_INTENTS = frozenset(
    {INTENT_CHAT, INTENT_AUDIT_CODE, INTENT_AUDIT_CLOUD, INTENT_AUDIT_LINUX}
)

# El motor acepta el alias AUDIT_CODE y lo normaliza a CODE_AUDIT; en los
# modelos se conserva el nombre canónico del contrato (ver audit_code.py).
_REQUEST_CODE_EVENT = "AUDIT_CODE"
_STORED_CODE_EVENT = TelemetryLog.EventType.CODE_AUDIT

_REDACTED = "[REDACTED]"

# ---------------------------------------------------------------------------
# Redacción de material sensible (contraseñas, tokens, claves de nube).
# Solo se redactan LITERALES: cadenas entrecomilladas o tokens opacos; las
# expresiones de código (p. ej. ``token = jwt.encode(claims, ...)``) se
# conservan íntegras para que la remediación siga siendo aplicable.
# ---------------------------------------------------------------------------
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")
_URL_RE = re.compile(r"\bhttps?://[^\s<>\"']+", re.IGNORECASE)
_BEARER_RE = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")
_AWS_ACCESS_KEY_ID_RE = re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b")
_AWS_SESSION_VALUE_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{80,}={0,2}(?![A-Za-z0-9+/=])")
_AWS_SECRET_VALUE_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{40}={0,2}(?![A-Za-z0-9+/=])")
#: Valor "opaco" asignado a una clave sensible: credenciales literales en
#: cualquier estilo (JSON/YAML/env) pero nunca llamadas ni índices de código.
_OPAQUE_VALUE_RE = re.compile(r"[A-Za-z0-9+/=_.\-~]{6,}")
_SENSITIVE_ASSIGNMENT_RE = re.compile(
    r"""
    (?P<prefix>
        ["']?[A-Za-z0-9_]*(?:aws_access_key_id|aws_secret_access_key|
        aws_session_token|aws_security_token|aws_secret_key|access_key_id|
        secret_access_key|session_token|security_token|session_key|
        secret_key|passphrase|private_key|password|authorization|
        api_key|token|secret)[A-Za-z0-9_]*["']?\s*[:=]\s*
    )
    (?P<value>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;}]+)
    """,
    re.IGNORECASE | re.VERBOSE,
)

#: Diagnósticos que indican que el motor aún no implementa CHAT_COPILOT.
_PLACEHOLDER_MARKERS = (
    "no está implementado",
    "no esta implementado",
    "not implemented",
)

#: Etiquetas por tipo de auditoría (para el texto de la respuesta).
_AUDIT_LABELS = {
    INTENT_AUDIT_CODE: "código",
    INTENT_AUDIT_CLOUD: "postura multi-nube",
    INTENT_AUDIT_LINUX: "identidades Linux",
}


# ---------------------------------------------------------------------------
# Utilidades de redacción.
# ---------------------------------------------------------------------------
def _redact_sensitive_text(
    value: str | None, extra_literals: tuple[str, ...] = ()
) -> str | None:
    """Redacta literales de secretos sin alterar el resto del texto.

    ``extra_literals`` son los literales sensibles detectados en el mensaje
    del usuario: también se eliminan de cualquier texto que produzca el
    motor citando la entrada (misma filosofía que audit_linux/audit_cloud,
    que redactan el secreto conocido de los textos generados).
    """
    if value is None:
        return None

    def _replace_assignment(match: re.Match[str]) -> str:
        assigned = match.group("value")
        quoted = assigned[:1] in {'"', "'"}
        if not quoted and (
            assigned.lower() in {"bearer", "basic"}
            or _OPAQUE_VALUE_RE.fullmatch(assigned) is None
        ):
            # Esquema de cabecera o expresión de código, no un literal:
            # se conserva íntegro (lo redacta _BEARER_RE o nadie).
            return match.group(0)
        quote = assigned[0] if quoted else ""
        return f"{match.group('prefix')}{quote}{_REDACTED}{quote}"

    redacted = _SENSITIVE_ASSIGNMENT_RE.sub(_replace_assignment, value)
    redacted = _BEARER_RE.sub(
        lambda match: f"{match.group(1)} {_REDACTED}", redacted
    )
    for pattern in (
        _JWT_RE,
        _AWS_ACCESS_KEY_ID_RE,
        _AWS_SESSION_VALUE_RE,
        _AWS_SECRET_VALUE_RE,
    ):
        redacted = pattern.sub(_REDACTED, redacted)
    # Los literales largos primero evitan reemplazos parciales solapados.
    for literal in sorted(set(extra_literals), key=len, reverse=True):
        if literal in redacted:
            redacted = redacted.replace(literal, _REDACTED)
    return redacted


def _sensitive_literals(message: str) -> tuple[str, ...]:
    """Literales sensibles del mensaje (entrecomillados, opacos, JWT, claves).

    Se usan para redactar de la respuesta y de la persistencia cualquier
    eco del motor que cite material del usuario. Los literales de menos de
    6 caracteres se ignoran: redactarlos dañaría texto benigno.
    """
    literals: list[str] = []
    for match in _SENSITIVE_ASSIGNMENT_RE.finditer(message):
        value = match.group("value")
        quoted = value[:1] in {'"', "'"}
        if quoted:
            inner = value[1:-1] if len(value) >= 2 else value
            literals.append(inner)
        elif value.lower() not in {"bearer", "basic"} and (
            _OPAQUE_VALUE_RE.fullmatch(value) is not None
        ):
            literals.append(value)
    for pattern in (
        _JWT_RE,
        _BEARER_RE,
        _AWS_ACCESS_KEY_ID_RE,
        _AWS_SESSION_VALUE_RE,
        _AWS_SECRET_VALUE_RE,
    ):
        literals.extend(match.group(0) for match in pattern.finditer(message))
    return tuple(literal for literal in set(literals) if len(literal) >= 6)


async def _redact_stored_findings(
    telemetry: TelemetryLog, literals: tuple[str, ...] = ()
) -> None:
    """Sanea hallazgos persistidos por el motor durante la auditoría."""
    async for finding in SecurityFinding.objects.filter(telemetry_log=telemetry):
        updates: dict[str, str | None] = {}
        for field_name in ("attack_type", "ai_diagnosis", "remediation"):
            stored = getattr(finding, field_name)
            clean = _redact_sensitive_text(stored, literals)
            if clean != stored:
                updates[field_name] = (
                    clean[:100] if field_name == "attack_type" and clean else clean
                )
        if updates:
            await SecurityFinding.objects.filter(pk=finding.pk).aupdate(**updates)


# ---------------------------------------------------------------------------
# Clasificación heurística de la intención (local, determinista).
# ---------------------------------------------------------------------------
def _normalize_text(message: str) -> str:
    """Minúsculas sin acentos para que coincidan «código» y «codigo»."""
    lowered = message.lower()
    for accented, plain in (("á", "a"), ("é", "e"), ("í", "i"), ("ó", "o"), ("ú", "u")):
        lowered = lowered.replace(accented, plain)
    return lowered


_CLOUD_WORDS = (
    "aws",
    "amazon",
    "azure",
    "gcp",
    "google cloud",
    "nube",
    "cloud",
    "multi-cloud",
    "multinube",
)
_LINUX_WORDS = (
    "linux",
    "sshd",
    "ssh",
    "sudo",
    "suid",
    "/etc/shadow",
    "openssh",
)
_CODE_WORDS = (
    "codigo",
    "snippet",
    "semgrep",
    "jwt",
    "token",
    "script",
    "vulnerab",
    "inyeccion",
    "funcion",
)
_CODE_MARKERS = (
    "def ",
    "class ",
    "import ",
    "async def",
    "<?php",
    "#include",
    "select ",
    "eval(",
    "exec(",
    "<script",
    "console.log(",
    "```",
)


_SOC_STATUS_PHRASES = (
    "resumen del panel",
    "estado del panel",
    "resumen de seguridad",
    "estado de seguridad",
    "ips bloqueadas",
    "ips baneadas",
    "ip bloqueada",
    "ip baneada",
    "ultimas vulnerabilidades",
    "vulnerabilidades detectadas",
    "ultimos hallazgos",
    "telemetria",
    "radar",
    "alertas",
    "honeytoken",
)


def _is_soc_status_query(normalized: str) -> bool:
    if any(m in normalized for m in _CODE_MARKERS):
        return False
    return any(phrase in normalized for phrase in _SOC_STATUS_PHRASES)


def _detect_intent(message: str) -> str:
    """Intención del mensaje. Heurística local; el motor puede refinarla."""
    normalized = _normalize_text(message)
    # Un JWT pegado es un artefacto de auditoría inequívoco.
    if _JWT_RE.search(message):
        return INTENT_AUDIT_CODE
    if _is_soc_status_query(normalized):
        return INTENT_CHAT
    if any(word in normalized for word in _CLOUD_WORDS):
        return INTENT_AUDIT_CLOUD
    if any(word in normalized for word in _LINUX_WORDS):
        return INTENT_AUDIT_LINUX
    if _URL_RE.search(message):
        return INTENT_AUDIT_CODE
    if any(marker in normalized for marker in _CODE_MARKERS) or any(
        word in normalized for word in _CODE_WORDS
    ):
        return INTENT_AUDIT_CODE
    return INTENT_CHAT


def _detect_provider(message: str) -> str:
    """Proveedor único mencionado en el mensaje; de lo contrario, ALL."""
    normalized = _normalize_text(message)
    found: list[str] = []
    if "aws" in normalized or "amazon" in normalized:
        found.append("AWS")
    if "azure" in normalized:
        found.append("AZURE")
    if "gcp" in normalized or "google cloud" in normalized:
        found.append("GCP")
    return found[0] if len(found) == 1 else "ALL"


def _classify_code_content(message: str) -> tuple[str, str]:
    """(input_type, content_key) del contenido auditable dentro del mensaje.

    ``token`` activa la auditoría JWT del motor (y su redacción por clave al
    persistir); ``url`` la auditoría dinámica; ``code_snippet`` Semgrep.
    """
    if _JWT_RE.search(message):
        return "jwt", "token"
    if _URL_RE.search(message):
        return "url", "url"
    return "code", "code_snippet"


# ---------------------------------------------------------------------------
# Auth opcional: sin cabecera -> anónimo; token inválido -> 401.
# ---------------------------------------------------------------------------
async def _optional_user(request: HttpRequest) -> User | None:
    raw_header = request.headers.get("Authorization", "")
    if not raw_header.strip():
        return None
    scheme, _, token = raw_header.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise HttpError(401, "Cabecera Authorization mal formada (se espera Bearer).")
    try:
        claims = decode_access_token(token.strip())
    except jwt.ExpiredSignatureError:
        raise HttpError(401, "Token expirado.")
    except jwt.PyJWTError:
        raise HttpError(401, "Token inválido o expirado.")
    user = await User.objects.filter(pk=claims.get("sub"), is_active=True).afirst()
    if user is None:
        raise HttpError(401, "Usuario inexistente o inactivo.")
    return user


# ---------------------------------------------------------------------------
# Auditorías ejecutables desde el chat (espejan los endpoints dedicados).
# ---------------------------------------------------------------------------
async def _link_identity(telemetry: TelemetryLog, user: User | None) -> None:
    """Vincula la identidad autenticada a la telemetría y sus hallazgos."""
    if user is None:
        return
    await TelemetryLog.objects.filter(pk=telemetry.pk).aupdate(user=user)
    await SecurityFinding.objects.filter(telemetry_log=telemetry).aupdate(user=user)


async def _persist_audit(
    *,
    stored_event: str,
    engine_event: str,
    engine_payload: dict,
    stored_payload: dict,
    result: dict,
    user: User | None,
    source_ip: str | None,
    user_agent: str,
    finding_on_attack_only: bool,
    literals: tuple[str, ...] = (),
) -> None:
    """
    Persistencia compartida de las auditorías del chat.

    Correlación por ``audit_id`` (patrón de audit_cloud/audit_linux): si el
    motor ya persistió, se sobrescribe su payload con la copia saneada y se
    redactan sus hallazgos; si no, se crea la telemetría aquí. Nunca lanza.
    """
    try:
        telemetry = await TelemetryLog.objects.filter(
            event_type=stored_event,
            payload__audit_id=engine_payload["audit_id"],
        ).afirst()
        if telemetry is None:
            telemetry = await TelemetryLog.objects.acreate(
                user=user,
                event_type=stored_event,
                payload=stored_payload,
                source_ip=source_ip,
                user_agent=user_agent,
                risk_score=result["risk_score"],
                decision=result["decision"],
                attack_detected=result["attack_detected"],
            )
        else:
            # No se confía en que una implementación externa haya redactado.
            await TelemetryLog.objects.filter(pk=telemetry.pk).aupdate(
                payload=stored_payload, user=user
            )

        finding = await SecurityFinding.objects.filter(telemetry_log=telemetry).afirst()
        should_create = result["attack_detected"] or (
            not finding_on_attack_only and result["decision"] != "ALLOW"
        )
        if finding is None and should_create:
            await SecurityFinding.objects.acreate(
                user=user,
                telemetry_log=telemetry,
                event_type=stored_event,
                attack_type=(
                    _redact_sensitive_text(result["attack_type"], literals)
                    or stored_event
                )[:100],
                severity=severity_from_risk(result["risk_score"]),
                risk_score=result["risk_score"],
                ai_diagnosis=_redact_sensitive_text(result["ai_diagnosis"], literals)
                or "",
                remediation=_redact_sensitive_text(result["remediation"], literals),
                source_ip=source_ip,
                alert_dispatched=result["alert_dispatched"],
            )
        elif finding is not None:
            await _redact_stored_findings(telemetry, literals)
        await _link_identity(telemetry, user)
    except Exception:
        logger.exception(
            "No se pudo persistir la auditoría del chat (event=%s).", engine_event
        )


async def _run_code_audit(
    message: str,
    user: User | None,
    source_ip: str | None,
    user_agent: str,
    literals: tuple[str, ...] = (),
) -> dict:
    """Audita el propio mensaje como JWT, URL o código (evento CODE_AUDIT)."""
    input_type, content_key = _classify_code_content(message)
    audit_id = uuid4().hex
    engine_payload = {
        "audit_id": audit_id,
        "input_type": input_type,
        # Contenido CRUDO hacia el motor (efímero): la auditoría real lo
        # necesita. La copia persistida siempre se redacta abajo.
        content_key: message.strip(),
        "source_ip": source_ip,
        "user_agent": user_agent,
        "timestamp": timezone.now().isoformat(),
    }
    result = await evaluate_iam_event_safe(
        _REQUEST_CODE_EVENT, dict(engine_payload), persist_fallback=False
    )
    stored_payload = dict(engine_payload)
    stored_payload[content_key] = _redact_sensitive_text(
        engine_payload[content_key], literals
    )
    await _persist_audit(
        stored_event=_STORED_CODE_EVENT,
        engine_event=_REQUEST_CODE_EVENT,
        engine_payload=engine_payload,
        stored_payload=stored_payload,
        result=result,
        user=user,
        source_ip=source_ip,
        user_agent=user_agent,
        finding_on_attack_only=True,
        literals=literals,
    )
    return result


async def _run_cloud_audit(
    message: str,
    simulated: bool,
    user: User | None,
    source_ip: str | None,
    user_agent: str,
    literals: tuple[str, ...] = (),
) -> dict:
    """Audita la postura multi-nube (evento CLOUD_AUDIT), sin perfiles ni creds."""
    audit_id = uuid4().hex
    payload = {
        "audit_id": audit_id,
        "provider": _detect_provider(message),
        # Un chat jamás acepta perfiles ni credenciales: se usa el entorno.
        "profile": None,
        "simulated": simulated,
        "source_ip": source_ip,
        "user_agent": user_agent,
        "timestamp": timezone.now().isoformat(),
    }
    result = await evaluate_iam_event_safe(
        EVENT_CLOUD_AUDIT, dict(payload), persist_fallback=False
    )
    await _persist_audit(
        stored_event=EVENT_CLOUD_AUDIT,
        engine_event=EVENT_CLOUD_AUDIT,
        engine_payload=payload,
        stored_payload=dict(payload),
        result=result,
        user=user,
        source_ip=source_ip,
        user_agent=user_agent,
        finding_on_attack_only=True,
        literals=literals,
    )
    return result


async def _run_linux_audit(
    user: User | None,
    source_ip: str | None,
    user_agent: str,
    literals: tuple[str, ...] = (),
) -> dict:
    """Auditoría Linux SIMULADA (evento LINUX_AUDIT): sin credenciales nunca."""
    audit_id = uuid4().hex
    payload = {
        "audit_id": audit_id,
        # Solo simulado desde el chat: el snapshot por defecto del motor no
        # requiere host, usuario ni contraseña.
        "simulated": True,
        "source_ip": source_ip,
        "user_agent": user_agent,
        "timestamp": timezone.now().isoformat(),
    }
    result = await evaluate_iam_event_safe(
        EVENT_LINUX_AUDIT, dict(payload), persist_fallback=False
    )
    await _persist_audit(
        stored_event=EVENT_LINUX_AUDIT,
        engine_event=EVENT_LINUX_AUDIT,
        engine_payload=payload,
        stored_payload=dict(payload),
        result=result,
        user=user,
        source_ip=source_ip,
        user_agent=user_agent,
        finding_on_attack_only=False,
        literals=literals,
    )
    return result


# ---------------------------------------------------------------------------
# Composición de la respuesta.
# ---------------------------------------------------------------------------
def _is_placeholder_diagnosis(diagnosis: str) -> bool:
    """True si el diagnóstico indica que el flujo aún no está implementado."""
    lowered = (diagnosis or "").lower()
    return any(marker in lowered for marker in _PLACEHOLDER_MARKERS)


def _evaluation_dict(result: dict, literals: tuple[str, ...] = ()) -> dict:
    """Contrato de 7 claves con los textos saneados, listo para la respuesta."""
    return {
        "decision": result["decision"],
        "risk_score": result["risk_score"],
        "attack_detected": result["attack_detected"],
        "attack_type": _redact_sensitive_text(result["attack_type"], literals),
        "ai_diagnosis": _redact_sensitive_text(result["ai_diagnosis"], literals) or "",
        "remediation": _redact_sensitive_text(result["remediation"], literals),
        "alert_dispatched": result["alert_dispatched"],
    }


def _audit_reply(
    audit_label: str, result: dict, literals: tuple[str, ...] = ()
) -> str:
    """Resumen conversacional de una auditoría ejecutada desde el chat."""
    evaluation = _evaluation_dict(result, literals)
    lines = [
        f"He ejecutado la auditoría de {audit_label} que pediste en el chat.",
        f"Diagnóstico: {evaluation['ai_diagnosis']}",
        f"Decisión del motor: {evaluation['decision']} "
        f"(riesgo {evaluation['risk_score']:.1f}/100).",
    ]
    if evaluation["remediation"]:
        lines.append(f"Remediación:\n{evaluation['remediation']}")
    lines.append(
        "La telemetría y los hallazgos quedaron registrados (GET /telemetry)."
    )
    return "\n".join(lines)


def _linux_real_guidance_reply() -> str:
    """El chat no admite credenciales: guía hacia el endpoint dedicado."""
    return (
        "La auditoría real de identidades Linux requiere credenciales SSH y, "
        "por seguridad, el chat jamás acepta contraseñas. Usa "
        "POST /api/iam/audit-linux con host, port, username y password (con "
        "simulated=false); para una demostración segura repite tu mensaje "
        'con "simulated": true y ejecutaré la auditoría Linux simulada.'
    )


def _capabilities_reply() -> str:
    """Respuesta determinista cuando no hay motor ni auditoría que ejecutar."""
    return (
        "Soy Hermes, el copiloto de seguridad de Hermes-IAM. Puedo ayudarte "
        "con:\n"
        "- Auditoría de código, JWT o URL: pega el fragmento o escribe "
        "«audita este código: ...».\n"
        "- Auditoría multi-nube (AWS/Azure/GCP): pide «audita la postura de "
        "AWS» o de todos los proveedores.\n"
        "- Auditoría Linux simulada: pide «audita el servidor linux».\n"
        "También puedes iniciar sesión en POST /login y consultar la "
        "telemetría en GET /telemetry con tu Bearer token. Nunca envíes "
        "contraseñas ni tokens reales por este chat."
    )


def _compose_reply(
    intent: str,
    chat_result: dict,
    audit_result: dict | None,
    simulated: bool,
    engine_owns_turn: bool,
    literals: tuple[str, ...] = (),
) -> str:
    """Prioridad: auditoría ejecutada > respuesta del motor > copiloto local."""
    if audit_result is not None:
        return _audit_reply(_AUDIT_LABELS.get(intent, "seguridad"), audit_result, literals)
    engine_reply = chat_result.get("chat_reply")
    if engine_reply:
        return _redact_sensitive_text(engine_reply, literals)
    if engine_owns_turn:
        return _redact_sensitive_text(chat_result["ai_diagnosis"], literals)
    if intent == INTENT_AUDIT_LINUX and not simulated:
        return _linux_real_guidance_reply()
    return _capabilities_reply()


# ---------------------------------------------------------------------------
# Endpoint.
# ---------------------------------------------------------------------------
@router.post(
    "/chat",
    response=ChatOut,
    include_in_schema=False,
)
@router.post(
    "/api/iam/chat",
    response=ChatOut,
    summary="Copiloto conversacional de seguridad",
    description=(
        "Recibe {message, simulated=true} con Bearer JWT opcional. Invoca "
        "SIEMPRE evaluate_iam_event('CHAT_COPILOT'): cuando el motor "
        "implementa el copiloto, él clasifica, ejecuta el plan de auditoría "
        "y registra telemetría/hallazgos; en modo degradado, iam ejecuta la "
        "auditoría detectada (código/JWT/URL, multi-nube o Linux simulado) "
        "con la misma política que los endpoints dedicados. Responde "
        "{reply, intent, evaluation}: el contrato de 7 claves de la "
        "evaluación del turno o null en conversación simple. Ninguna "
        "contraseña ni token se persiste jamás."
    ),
)
async def chat_copilot(request: HttpRequest, data: ChatIn) -> ChatOut:
    source_ip = get_client_ip(request)
    if await is_ip_banned(source_ip):
        raise HttpError(403, "Acceso bloqueado: la IP está en la lista de bloqueo.")
    user_agent = request.headers.get("User-Agent", "")
    user = await _optional_user(request)
    message = data.message.strip()
    # Literales sensibles del mensaje: se eliminan también de cualquier eco
    # del motor (respuesta, evaluación, telemetría y hallazgos).
    literals = _sensitive_literals(message)

    # 1) Evaluación del turno por el motor (CHAT_COPILOT). El mensaje crudo
    #    viaja al motor de forma efímera; iam nunca persiste este payload.
    intent = _detect_intent(message)
    chat_payload = {
        "message": message,
        "intent": intent,
        "simulated": data.simulated,
        "user_id": user.pk if user else None,
        "username": user.username if user else None,
        "source_ip": source_ip,
        "user_agent": user_agent,
        "timestamp": timezone.now().isoformat(),
    }
    chat_result = await evaluate_chat_copilot(chat_payload)

    # 2) La intención del motor (si la aporta) refina la heurística local.
    engine_intent = chat_result.get("chat_intent")
    if engine_intent in _KNOWN_INTENTS:
        intent = engine_intent

    # 3) Responsabilidad del turno. Con el motor real implementado
    #    (resultado válido y sin el marcador «no implementado»), el motor
    #    ya clasificó, ejecutó el plan y persistió su telemetría/hallazgos:
    #    ``iam`` NO repite la auditoría. En modo degradado, el copiloto
    #    local ejecuta con la misma política que los endpoints dedicados.
    engine_owns_turn = (
        chat_result["engine_invoked"]
        and not _is_placeholder_diagnosis(chat_result["ai_diagnosis"])
    )
    audit_result: dict | None = None
    if not engine_owns_turn:
        if intent == INTENT_AUDIT_CODE:
            audit_result = await _run_code_audit(
                message, user, source_ip, user_agent, literals
            )
        elif intent == INTENT_AUDIT_CLOUD:
            audit_result = await _run_cloud_audit(
                message, data.simulated, user, source_ip, user_agent, literals
            )
        elif intent == INTENT_AUDIT_LINUX and data.simulated:
            audit_result = await _run_linux_audit(user, source_ip, user_agent, literals)

    # 4) Evaluación expuesta: la auditoría manda; sin auditoría, el análisis
    #    CHAT_COPILOT del motor (que ya ejecutó su propio plan).
    if audit_result is not None:
        evaluation = _evaluation_dict(audit_result, literals)
    elif engine_owns_turn:
        evaluation = _evaluation_dict(chat_result, literals)
    else:
        evaluation = None

    # 5) Respuesta {reply, intent, evaluation, spoken_reply}: la versión
    #    hablada prioriza la del motor (redactada con los literales del
    #    mensaje), luego la del auditor ejecutado y, por último, el propio
    #    ``reply`` condensado. El fallback habla solo de textos saneados
    #    (``evaluation`` ya pasó por el redactor).
    reply = _compose_reply(
        intent, chat_result, audit_result, data.simulated, engine_owns_turn, literals
    )
    spoken_reply = _redact_sensitive_text(chat_result.get("spoken_reply"), literals)
    if not spoken_reply and audit_result is not None:
        spoken_reply = _redact_sensitive_text(
            audit_result.get("spoken_reply"), literals
        )
    spoken_reply = (
        spoken_reply
        or clean_spoken_text(reply)
        or spoken_fallback(
            evaluation if evaluation is not None else chat_result,
            label="Evaluación del turno",
        )
    )
    return ChatOut(
        reply=reply,
        intent=intent,
        evaluation=ChatEvaluationOut(**evaluation) if evaluation is not None else None,
        spoken_reply=spoken_reply,
    )


__all__ = ["router"]
