"""POST /audit-ad (alias /api/iam/audit-ad) — auditoría de Active Directory.

Flujo (100% asíncrono, ORM async):

1. Recibe host/puerto (LDAPS por defecto), usuario de bind y contraseña
   contra el controlador de dominio, con ``simulated`` por defecto (el
   snapshot del dominio no emite tráfico).
2. Invoca ``evaluate_iam_event("AD_AUDIT", payload)`` con la contraseña en
   la copia EFÍMERA hacia el motor (la auditoría real la necesita; hoy el
   grafo responde con el placeholder del contrato si aún no implementa el
   flujo y el endpoint persiste por correlación, sin duplicar).
3. Persistencia con correlación por ``audit_id`` (patrón audit_linux /
   audit_api): un único ``TelemetryLog`` + ``SecurityFinding`` por
   auditoría, sobrescribiendo cualquier telemetría que el motor haya
   guardado con la copia limpia de ``iam``.

Seguridad del canal (regla dura): NI contraseñas NI hashes se guardan en
BD. La copia persistida jamás lleva la contraseña, y todo texto que el
motor pueda citar (diagnóstico, remediación, attack_type, hallazgos
persistidos por él) pasa antes por ``_redact_secret_text``: elimina el
literal de la contraseña, las asignaciones sensibles (``ntlm=…``,
``password: …``, ``kerberos_key=…``) y los hashes de credenciales de
dominio (NT/LM de 32 hex y claves largas de 64 hex).
"""

from __future__ import annotations

import re
from uuid import uuid4

from django.http import HttpRequest
from django.utils import timezone
from ninja import Router

from iam.engine_client import (
    DECISION_ALLOW,
    EVENT_AD_AUDIT,
    evaluate_iam_event_safe,
    severity_from_risk,
)
from iam.models import SecurityFinding, TelemetryLog
from iam.schemas import AuditAdIn, AuditAdOut
from iam.spoken import spoken_fallback
from iam.utils import client_ip

router = Router()

# Evento canónico del contrato (el grafo lo normaliza cuando implemente el
# flujo); en los modelos se usa la choice canónica AD_AUDIT.
REQUEST_EVENT_TYPE = EVENT_AD_AUDIT
STORED_EVENT_TYPE = TelemetryLog.EventType.AD_AUDIT

_REDACTED = "[REDACTED]"

#: Hashes de credenciales de dominio: NT/LM (32 hex) y claves largas
#: (Kerberos/AES, 64 hex). El lookaround evita cortar hex más largo y las
#: colisiones parciales; la sobre-redacción (p. ej. un UUID sin guiones)
#: es el lado seguro del recorte.
_NTLM_HASH_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{32}(?![0-9a-fA-F])")
_LONG_SECRET_HEX_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")

#: Asignaciones con material de credenciales (JSON/YAML/env/CLI), con los
#: tokens propios de AD (ntlm, kerberos, asrep, krbtgt...).
_SENSITIVE_ASSIGNMENT_RE = re.compile(
    r"""
    (?P<prefix>
        ["']?[A-Za-z0-9_]*(?:ntlm|nthash|lmhash|hash|kerberos|krbtgt|
        asrep|ticket|password|passwd|passphrase|secret|token|
        authorization|api_key|private_key)[A-Za-z0-9_]*["']?\s*[:=]\s*
    )
    (?P<value>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;}]+)
    """,
    re.IGNORECASE | re.VERBOSE,
)


def _replace_sensitive_assignment(match: re.Match[str]) -> str:
    value = match.group("value")
    quote = value[0] if value[:1] in {'"', "'"} else ""
    return f"{match.group('prefix')}{quote}{_REDACTED}{quote}"


def _redact_secret_text(value: str | None, secret: str) -> str | None:
    """Redacta la contraseña, asignaciones sensibles y hashes NT/LM.

    ``secret`` es la contraseña cruda del bind: se elimina primero y
    literalmente para que ninguna otra regla pueda recomponerla.
    """
    if value is None:
        return None
    redacted = value.replace(secret, _REDACTED) if secret else value
    redacted = _SENSITIVE_ASSIGNMENT_RE.sub(_replace_sensitive_assignment, redacted)
    for pattern in (_NTLM_HASH_RE, _LONG_SECRET_HEX_RE):
        redacted = pattern.sub(_REDACTED, redacted)
    return redacted


async def _redact_stored_findings(telemetry: TelemetryLog, password: str) -> None:
    """Sanea hallazgos que el motor real haya persistido durante la evaluación."""
    async for finding in SecurityFinding.objects.filter(telemetry_log=telemetry):
        updates: dict[str, str | None] = {}
        for field_name in ("attack_type", "ai_diagnosis", "remediation"):
            stored = getattr(finding, field_name)
            redacted = _redact_secret_text(stored, password)
            if redacted != stored:
                updates[field_name] = (
                    redacted[:100] if field_name == "attack_type" and redacted else redacted
                )
        if updates:
            await SecurityFinding.objects.filter(pk=finding.pk).aupdate(**updates)


@router.post(
    "/api/iam/audit-ad",
    response=AuditAdOut,
    include_in_schema=False,
)
@router.post(
    "/audit-ad",
    response=AuditAdOut,
    summary="Auditar un dominio de Active Directory",
    description=(
        "Evalúa host, puerto LDAP (636 LDAPS por defecto), usuario de bind y "
        "modo de ejecución mediante evaluate_iam_event('AD_AUDIT', payload). "
        "La contraseña se usa solo durante la evaluación (copia efímera) y "
        "ni ella ni ningún hash NTLM/LM citado por el motor se incluyen "
        "jamás en la telemetría o los hallazgos."
    ),
)
async def audit_ad(request: HttpRequest, data: AuditAdIn) -> AuditAdOut:
    source_ip = client_ip(request)
    user_agent = request.headers.get("User-Agent", "")
    password = data.password.get_secret_value()
    audit_id = uuid4().hex

    # Este diccionario es seguro para TelemetryLog: jamás lleva la
    # contraseña ni material de hashes. La credencial se añade únicamente a
    # la copia efímera enviada al motor, nunca a este payload.
    payload = {
        "audit_id": audit_id,
        "host": data.host,
        "port": data.port,
        "username": data.username,
        "simulated": data.simulated,
        "source_ip": source_ip,
        "user_agent": user_agent,
        "timestamp": timezone.now().isoformat(),
    }
    engine_payload = {**payload, "password": password}

    result = await evaluate_iam_event_safe(
        REQUEST_EVENT_TYPE,
        engine_payload,
        persist_fallback=False,
    )
    del engine_payload

    attack_type = _redact_secret_text(result["attack_type"], password)
    ai_diagnosis = _redact_secret_text(result["ai_diagnosis"], password) or ""
    remediation = _redact_secret_text(result["remediation"], password)

    # Correlación por audit_id: si el motor ya persistió (cuando su grafo
    # implemente AD_AUDIT), se sobrescribe su payload con la copia limpia;
    # si no, se crea aquí. Nunca se confía en que una implementación
    # externa haya redactado (el placeholder de hoy no persiste nada).
    telemetry = await TelemetryLog.objects.filter(
        event_type=STORED_EVENT_TYPE,
        payload__audit_id=audit_id,
    ).afirst()
    if telemetry is None:
        telemetry = await TelemetryLog.objects.acreate(
            event_type=STORED_EVENT_TYPE,
            payload=payload,
            source_ip=source_ip,
            user_agent=user_agent,
            risk_score=result["risk_score"],
            decision=result["decision"],
            attack_detected=result["attack_detected"],
        )
    else:
        await TelemetryLog.objects.filter(pk=telemetry.pk).aupdate(payload=payload)

    # Hallazgo con la misma política que el motor real (persist_result_node):
    # ataque detectado o decisión distinta de ALLOW.
    finding = await SecurityFinding.objects.filter(telemetry_log=telemetry).afirst()
    if finding is None and (
        result["attack_detected"] or result["decision"] != DECISION_ALLOW
    ):
        await SecurityFinding.objects.acreate(
            telemetry_log=telemetry,
            event_type=STORED_EVENT_TYPE,
            attack_type=(attack_type or "AD_AUDIT")[:100],
            severity=severity_from_risk(result["risk_score"]),
            risk_score=result["risk_score"],
            ai_diagnosis=ai_diagnosis,
            remediation=remediation,
            source_ip=source_ip,
            alert_dispatched=result["alert_dispatched"],
        )
    elif finding is not None:
        await _redact_stored_findings(telemetry, password)

    # Respuesta: contrato del motor (textos saneados) + voz limpia. La
    # clave hablada del motor pasa por el redactor y el fallback solo
    # habla de textos ya redactados.
    return AuditAdOut(
        decision=result["decision"],
        risk_score=result["risk_score"],
        attack_detected=result["attack_detected"],
        attack_type=attack_type,
        ai_diagnosis=ai_diagnosis,
        remediation=remediation,
        alert_dispatched=result["alert_dispatched"],
        spoken_reply=_redact_secret_text(result.get("spoken_reply"), password)
        or spoken_fallback(
            result,
            label="Auditoría de Active Directory",
            attack_type=attack_type,
            ai_diagnosis=ai_diagnosis,
        ),
    )


__all__ = ["router"]
