"""POST /api/iam/audit-cloud — auditoría asíncrona de postura multi-nube."""

from __future__ import annotations

import re
from uuid import uuid4

from django.http import HttpRequest
from django.utils import timezone
from ninja import Router
from ninja.errors import HttpError

from iam.engine_client import (
    EVENT_CLOUD_AUDIT,
    evaluate_iam_event_safe,
    severity_from_risk,
)
from iam.models import SecurityFinding, TelemetryLog
from iam.schemas import AuditCloudIn, AuditCloudOut
from iam.spoken import spoken_fallback
from iam.utils import client_ip

router = Router()

_REDACTED = "[REDACTED]"
_PROFILE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}")
_AWS_ACCESS_KEY_ID_RE = re.compile(
    r"\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b"
)
_AWS_SECRET_VALUE_RE = re.compile(
    r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{40}={0,2}(?![A-Za-z0-9+/=])"
)
_AWS_SESSION_VALUE_RE = re.compile(
    r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{80,}={0,2}(?![A-Za-z0-9+/=])"
)
_SENSITIVE_ASSIGNMENT_RE = re.compile(
    r"""
    (?P<prefix>
        ["']?\b(?:aws_access_key_id|aws_secret_access_key|aws_session_token|
        aws_security_token|aws_secret_key|access_key_id|secret_access_key|
        session_token|security_token|session_key|secret_key|password|
        authorization|api_key)\b["']?\s*[:=]\s*
    )
    (?P<value>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;}]+)
    """,
    re.IGNORECASE | re.VERBOSE,
)


def _sanitize_profile(profile: str | None) -> str | None:
    """Normaliza un perfil AWS sin admitir inyección CLI ni credenciales."""
    if profile is None:
        return None
    normalized = profile.strip()
    if not normalized:
        return None
    if (
        _PROFILE_RE.fullmatch(normalized) is None
        or _AWS_ACCESS_KEY_ID_RE.fullmatch(normalized)
        or _AWS_SECRET_VALUE_RE.fullmatch(normalized)
        or _AWS_SESSION_VALUE_RE.fullmatch(normalized)
    ):
        raise HttpError(
            422,
            "profile contiene caracteres no válidos o material de credenciales.",
        )
    return normalized


def _replace_sensitive_assignment(match: re.Match[str]) -> str:
    value = match.group("value")
    quote = value[0] if value[0] in {'"', "'"} else ""
    return f"{match.group('prefix')}{quote}{_REDACTED}{quote}"


def _redact_sensitive_text(value: str | None) -> str | None:
    """Redacta claves AWS y tokens sin alterar los saltos de línea restantes."""
    if value is None:
        return None
    redacted = _SENSITIVE_ASSIGNMENT_RE.sub(_replace_sensitive_assignment, value)
    for pattern in (
        _AWS_ACCESS_KEY_ID_RE,
        _AWS_SESSION_VALUE_RE,
        _AWS_SECRET_VALUE_RE,
    ):
        redacted = pattern.sub(_REDACTED, redacted)
    return redacted


async def _redact_stored_findings(telemetry: TelemetryLog) -> None:
    """Sanea también los hallazgos persistidos directamente por el motor AWS."""
    async for finding in SecurityFinding.objects.filter(telemetry_log=telemetry):
        updates: dict[str, str | None] = {}
        for field_name in ("attack_type", "ai_diagnosis", "remediation", "source_ip"):
            value = getattr(finding, field_name)
            redacted = _redact_sensitive_text(value)
            if redacted != value:
                updates[field_name] = (
                    redacted[:100]
                    if field_name == "attack_type" and redacted is not None
                    else redacted
                )
        if updates:
            await SecurityFinding.objects.filter(pk=finding.pk).aupdate(**updates)


@router.post(
    "/api/iam/audit-cloud",
    response=AuditCloudOut,
    summary="Auditar postura IAM multi-nube",
    description=(
        "Evalúa AWS, Azure, GCP o todos los proveedores mediante "
        "evaluate_iam_event('CLOUD_AUDIT', payload) y registra la telemetría."
    ),
)
async def audit_cloud(request: HttpRequest, data: AuditCloudIn) -> AuditCloudOut:
    source_ip = _redact_sensitive_text(client_ip(request))
    user_agent = _redact_sensitive_text(request.headers.get("User-Agent", "")) or ""
    profile = _sanitize_profile(data.profile)
    audit_id = uuid4().hex
    payload = {
        "audit_id": audit_id,
        "provider": data.provider,
        "profile": profile,
        "simulated": data.simulated,
        "source_ip": source_ip,
        "user_agent": user_agent,
        "timestamp": timezone.now().isoformat(),
    }

    result = await evaluate_iam_event_safe(
        EVENT_CLOUD_AUDIT,
        dict(payload),
        persist_fallback=False,
    )
    attack_type = _redact_sensitive_text(result["attack_type"])
    ai_diagnosis = _redact_sensitive_text(result["ai_diagnosis"]) or ""
    remediation = _redact_sensitive_text(result["remediation"])

    # El motor puede persistir durante la evaluación; el fallback no lo hace.
    # La correlación garantiza un único TelemetryLog en ambos recorridos.
    telemetry = await TelemetryLog.objects.filter(
        event_type=EVENT_CLOUD_AUDIT,
        payload__audit_id=audit_id,
    ).afirst()
    if telemetry is None:
        telemetry = await TelemetryLog.objects.acreate(
            event_type=EVENT_CLOUD_AUDIT,
            payload=payload,
            source_ip=source_ip,
            user_agent=user_agent,
            risk_score=result["risk_score"],
            decision=result["decision"],
            attack_detected=result["attack_detected"],
        )
    else:
        # Sustituye cualquier extensión del motor por el payload blanco y saneado.
        await TelemetryLog.objects.filter(pk=telemetry.pk).aupdate(
            payload=payload,
            source_ip=source_ip,
            user_agent=user_agent,
        )

    finding = await SecurityFinding.objects.filter(telemetry_log=telemetry).afirst()
    if finding is None and result["attack_detected"]:
        await SecurityFinding.objects.acreate(
            telemetry_log=telemetry,
            event_type=EVENT_CLOUD_AUDIT,
            attack_type=(attack_type or "CLOUD_AUDIT")[:100],
            severity=severity_from_risk(result["risk_score"]),
            risk_score=result["risk_score"],
            ai_diagnosis=ai_diagnosis,
            remediation=remediation,
            source_ip=source_ip,
            alert_dispatched=result["alert_dispatched"],
        )
    elif finding is not None:
        await _redact_stored_findings(telemetry)

    return AuditCloudOut(
        decision=result["decision"],
        risk_score=result["risk_score"],
        attack_detected=result["attack_detected"],
        attack_type=attack_type,
        ai_diagnosis=ai_diagnosis,
        remediation=remediation,
        alert_dispatched=result["alert_dispatched"],
        # La voz del motor pasa por el redactor; el fallback solo habla de
        # textos ya saneados.
        spoken_reply=_redact_sensitive_text(result.get("spoken_reply"))
        or spoken_fallback(
            result,
            label="Auditoría multi-nube",
            attack_type=attack_type,
            ai_diagnosis=ai_diagnosis,
        ),
    )


__all__ = ["router"]
