"""POST /api/iam/audit-code — auditoría de código, JWT y URLs."""

from __future__ import annotations

from django.http import HttpRequest
from ninja import Router

from iam.engine_client import evaluate_iam_event_safe, severity_from_risk
from iam.models import SecurityFinding, TelemetryLog
from iam.schemas import AuditCodeIn, AuditCodeOut
from iam.spoken import spoken_fallback
from iam.utils import client_ip

router = Router()

# El motor acepta este alias y lo normaliza a CODE_AUDIT. En los modelos se
# conserva el nombre canónico del contrato para no introducir una choice nueva.
REQUEST_EVENT_TYPE = "AUDIT_CODE"
STORED_EVENT_TYPE = TelemetryLog.EventType.CODE_AUDIT


def _select_audit_input(data: AuditCodeIn) -> tuple[str | None, str, str]:
    """Adapta los cuatro campos al contrato de entrada del motor."""
    if data.code is not None and data.code.strip():
        return "code", "code_snippet", data.code
    if data.jwt is not None and data.jwt.strip():
        # ``token`` activa la auditoría JWT y el motor lo redacta al persistir.
        return "jwt", "token", data.jwt.strip()
    if data.url is not None and data.url.strip():
        return "url", "url", data.url.strip()
    if data.contenido is not None and data.contenido.strip():
        return "contenido", "code_snippet", data.contenido
    return None, "code_snippet", ""


@router.post(
    "/api/iam/audit-code",
    response=AuditCodeOut,
    summary="Auditar código, JWT o URL",
    description=(
        "Evalúa el primer campo no vacío (code, jwt, url, contenido) mediante "
        "evaluate_iam_event('AUDIT_CODE', payload) y registra la telemetría."
    ),
)
async def audit_code(request: HttpRequest, data: AuditCodeIn) -> AuditCodeOut:
    input_type, content_key, content = _select_audit_input(data)
    source_ip = client_ip(request)
    user_agent = request.headers.get("User-Agent", "")
    payload = {
        "input_type": input_type,
        content_key: content,
        "source_ip": source_ip,
        "user_agent": user_agent,
    }

    result = await evaluate_iam_event_safe(
        REQUEST_EVENT_TYPE,
        payload,
        persist_fallback=False,
    )

    # El motor real persiste en su propio grafo. Solo persistimos aquí cuando
    # no se invocó o no completó, evitando duplicar TelemetryLog/SecurityFinding.
    if not result["persisted_by_engine"]:
        telemetry_log = await TelemetryLog.objects.acreate(
            event_type=STORED_EVENT_TYPE,
            payload=payload,
            source_ip=source_ip,
            user_agent=user_agent,
            risk_score=result["risk_score"],
            decision=result["decision"],
            attack_detected=result["attack_detected"],
        )
        if result["attack_detected"]:
            await SecurityFinding.objects.acreate(
                telemetry_log=telemetry_log,
                event_type=STORED_EVENT_TYPE,
                attack_type=(result["attack_type"] or "CODE_AUDIT")[:100],
                severity=severity_from_risk(result["risk_score"]),
                risk_score=result["risk_score"],
                ai_diagnosis=result["ai_diagnosis"],
                remediation=result["remediation"],
                source_ip=source_ip,
                alert_dispatched=result["alert_dispatched"],
            )

    return AuditCodeOut(
        decision=result["decision"],
        risk_score=result["risk_score"],
        attack_detected=result["attack_detected"],
        attack_type=result["attack_type"],
        ai_diagnosis=result["ai_diagnosis"],
        remediation=result["remediation"],
        alert_dispatched=result["alert_dispatched"],
        spoken_reply=result.get("spoken_reply")
        or spoken_fallback(result, label="Auditoría de código"),
    )


__all__ = ["router"]
