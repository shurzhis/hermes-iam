"""POST /api/iam/audit-linux — evaluación asíncrona de identidades Linux."""

from __future__ import annotations

from uuid import uuid4

from django.http import HttpRequest
from django.utils import timezone
from ninja import Router

from iam.engine_client import (
    DECISION_ALLOW,
    EVENT_LINUX_AUDIT,
    evaluate_iam_event_safe,
    severity_from_risk,
)
from iam.models import SecurityFinding, TelemetryLog
from iam.schemas import AuditLinuxIn, AuditLinuxOut
from iam.spoken import spoken_fallback
from iam.utils import client_ip

router = Router()

_REDACTED = "[REDACTED]"


def _redact_password(value: str | None, password: str) -> str | None:
    """Elimina el secreto de textos generados por el motor antes de persistirlos."""
    if value is None:
        return None
    return value.replace(password, _REDACTED)


async def _redact_stored_findings(telemetry: TelemetryLog, password: str) -> None:
    """También sanea hallazgos que el motor real haya persistido durante la evaluación."""
    async for finding in SecurityFinding.objects.filter(telemetry_log=telemetry):
        updates: dict[str, str | None] = {}
        for field_name in ("attack_type", "ai_diagnosis", "remediation"):
            value = getattr(finding, field_name)
            if value is not None and password in value:
                redacted = _redact_password(value, password)
                updates[field_name] = (
                    redacted[:100] if field_name == "attack_type" else redacted
                )
        if updates:
            await SecurityFinding.objects.filter(pk=finding.pk).aupdate(**updates)


@router.post(
    "/api/iam/audit-linux",
    response=AuditLinuxOut,
    summary="Auditar una identidad Linux",
    description=(
        "Evalúa host, credenciales y modo de ejecución mediante "
        "evaluate_iam_event('LINUX_AUDIT', payload). La contraseña se usa "
        "solo durante la evaluación y nunca se incluye en la persistencia."
    ),
)
async def audit_linux(request: HttpRequest, data: AuditLinuxIn) -> AuditLinuxOut:
    source_ip = client_ip(request)
    user_agent = request.headers.get("User-Agent", "")
    password = data.password.get_secret_value()
    audit_id = uuid4().hex

    # Este diccionario es seguro para TelemetryLog. La credencial se añade
    # únicamente a la copia efímera enviada al motor, nunca a este payload.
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
        EVENT_LINUX_AUDIT,
        engine_payload,
        persist_fallback=False,
    )
    del engine_payload

    attack_type = _redact_password(result["attack_type"], password)
    ai_diagnosis = _redact_password(result["ai_diagnosis"], password) or ""
    remediation = _redact_password(result["remediation"], password)

    # Un motor con soporte LINUX_AUDIT puede persistir dentro del grafo; el
    # fallback y los eventos aún no soportados no lo hacen. El audit_id permite
    # garantizar persistencia en ambos casos sin duplicar registros.
    telemetry = await TelemetryLog.objects.filter(
        event_type=EVENT_LINUX_AUDIT,
        payload__audit_id=audit_id,
    ).afirst()
    if telemetry is None:
        telemetry = await TelemetryLog.objects.acreate(
            event_type=EVENT_LINUX_AUDIT,
            payload=payload,
            source_ip=source_ip,
            user_agent=user_agent,
            risk_score=result["risk_score"],
            decision=result["decision"],
            attack_detected=result["attack_detected"],
        )
    else:
        # No se confía en que una implementación externa haya redactado bien.
        await TelemetryLog.objects.filter(pk=telemetry.pk).aupdate(payload=payload)

    finding = await SecurityFinding.objects.filter(telemetry_log=telemetry).afirst()
    if finding is None and (
        result["attack_detected"] or result["decision"] != DECISION_ALLOW
    ):
        await SecurityFinding.objects.acreate(
            telemetry_log=telemetry,
            event_type=EVENT_LINUX_AUDIT,
            attack_type=(attack_type or "BEHAVIORAL_ANOMALY")[:100],
            severity=severity_from_risk(result["risk_score"]),
            risk_score=result["risk_score"],
            ai_diagnosis=ai_diagnosis,
            remediation=remediation,
            source_ip=source_ip,
            alert_dispatched=result["alert_dispatched"],
        )
    elif finding is not None:
        await _redact_stored_findings(telemetry, password)

    return AuditLinuxOut(
        decision=result["decision"],
        risk_score=result["risk_score"],
        attack_detected=result["attack_detected"],
        attack_type=attack_type,
        ai_diagnosis=ai_diagnosis,
        remediation=remediation,
        alert_dispatched=result["alert_dispatched"],
        # La voz del motor pasa por el redactor de la contraseña; el
        # fallback solo habla de textos ya saneados.
        spoken_reply=_redact_password(result.get("spoken_reply"), password)
        or spoken_fallback(
            result,
            label="Auditoría de identidad Linux",
            attack_type=attack_type,
            ai_diagnosis=ai_diagnosis,
        ),
    )


__all__ = ["router"]
