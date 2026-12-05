"""
GET /telemetry (alias /api/iam/telemetry) — eventos IAM para Purple Team.

Protegido con ``HermesAuth`` (JWT Bearer HS256). Devuelve los registros más
recientes primero con filtros opcionales por tipo de evento, decisión y
detección de ataque. Todo el acceso al ORM es asíncrono (``acount`` +
``async for``).
"""

from __future__ import annotations

from typing import Literal

from django.db.models import OuterRef, Subquery
from django.http import HttpRequest
from ninja import Query, Router

from iam.models import SecurityFinding, TelemetryLog
from iam.schemas import TelemetryListOut, TelemetryOut
from iam.security import HermesAuth

router = Router(auth=HermesAuth())

EventFilter = Literal[
    "LOGIN",
    "HONEYPOT",
    "CODE_AUDIT",
    "API_AUDIT",
    "AWS_AUDIT",
    "CLOUD_AUDIT",
    "LINUX_AUDIT",
    "AD_AUDIT",
]
DecisionFilter = Literal["ALLOW", "REQUIRE_MFA", "BLOCK_AND_REVOKE"]


@router.get(
    "/api/iam/telemetry",
    response=TelemetryListOut,
    include_in_schema=False,
)
@router.get(
    "/telemetry",
    response=TelemetryListOut,
    summary="Telemetría de eventos evaluados",
    description=(
        "Requiere Authorization: Bearer <JWT de /login>. Devuelve los "
        "eventos más recientes con sus decisiones y riesgo."
    ),
)
async def list_telemetry(
    request: HttpRequest,
    limit: int = Query(50, ge=1, le=500, description="Máximo de registros (1-500)"),
    event_type: EventFilter | None = Query(None, description="Filtra por tipo de evento"),
    decision: DecisionFilter | None = Query(None, description="Filtra por decisión del motor"),
    attack_detected: bool | None = Query(None, description="Solo ataques detectados"),
) -> TelemetryListOut:
    latest_remediation = (
        SecurityFinding.objects.filter(telemetry_log=OuterRef("pk"))
        .order_by("-timestamp", "-pk")
        .values("remediation")[:1]
    )
    queryset = TelemetryLog.objects.select_related("user").annotate(
        remediation=Subquery(latest_remediation)
    )
    if event_type is not None:
        queryset = queryset.filter(event_type=event_type)
    if decision is not None:
        queryset = queryset.filter(decision=decision)
    if attack_detected is not None:
        queryset = queryset.filter(attack_detected=attack_detected)

    count = await queryset.acount()

    items: list[TelemetryOut] = []
    async for log in queryset[:limit]:
        items.append(
            TelemetryOut(
                id=log.pk,
                event_type=log.event_type,
                decision=log.decision,
                risk_score=log.risk_score,
                attack_detected=log.attack_detected,
                source_ip=log.source_ip,
                user_agent=log.user_agent,
                payload=log.payload,
                timestamp=log.timestamp,
                username=log.user.username if log.user else None,
                remediation=log.remediation,
            )
        )

    return TelemetryListOut(count=count, items=items)


__all__ = ["router"]
