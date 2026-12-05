"""POST /api/iam/audit-cloud — auditoría asíncrona de postura multi-nube."""

from __future__ import annotations

from uuid import uuid4

from django.http import HttpRequest
from django.utils import timezone
from ninja import Router

from iam.engine_client import (
    EVENT_CLOUD_AUDIT,
    evaluate_iam_event_safe,
    severity_from_risk,
)
from iam.models import SecurityFinding, TelemetryLog
from iam.schemas import AuditCloudIn, AuditCloudOut
from iam.utils import client_ip

router = Router()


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
    source_ip = client_ip(request)
    user_agent = request.headers.get("User-Agent", "")
    audit_id = uuid4().hex
    payload = {
        "audit_id": audit_id,
        "provider": data.provider,
        "profile": data.profile,
        "simulated": data.simulated,
        "source_ip": source_ip,
        "user_agent": user_agent,
        "timestamp": timezone.now().isoformat(),
    }

    result = await evaluate_iam_event_safe(
        EVENT_CLOUD_AUDIT,
        payload,
        persist_fallback=False,
    )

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

    if result["attack_detected"]:
        finding = await SecurityFinding.objects.filter(
            telemetry_log=telemetry
        ).afirst()
        if finding is None:
            await SecurityFinding.objects.acreate(
                telemetry_log=telemetry,
                event_type=EVENT_CLOUD_AUDIT,
                attack_type=(result["attack_type"] or "CLOUD_AUDIT")[:100],
                severity=severity_from_risk(result["risk_score"]),
                risk_score=result["risk_score"],
                ai_diagnosis=result["ai_diagnosis"],
                remediation=result["remediation"],
                source_ip=source_ip,
                alert_dispatched=result["alert_dispatched"],
            )

    return AuditCloudOut(
        decision=result["decision"],
        risk_score=result["risk_score"],
        attack_detected=result["attack_detected"],
        attack_type=result["attack_type"],
        ai_diagnosis=result["ai_diagnosis"],
        remediation=result["remediation"],
        alert_dispatched=result["alert_dispatched"],
    )


__all__ = ["router"]
