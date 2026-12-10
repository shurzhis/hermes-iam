"""POST /api/iam/audit-linux — evaluación asíncrona de identidades Linux."""

from __future__ import annotations

import logging
from uuid import uuid4

from django.core.cache import cache
from django.http import HttpRequest
from django.utils import timezone
from ninja import Router
from ninja.errors import HttpError

from iam.engine_client import (
    DECISION_ALLOW,
    EVENT_LINUX_AUDIT,
    evaluate_iam_event_safe,
    severity_from_risk,
)
from iam.models import SecurityFinding, TelemetryLog
from iam.schemas import AuditLinuxIn, AuditLinuxOut, AuditLinuxPatchIn
from iam.security import HermesAuth
from iam.spoken import spoken_fallback
from iam.utils import client_ip

router = Router()

logger = logging.getLogger(__name__)

_REDACTED = "[REDACTED]"

#: Aprobaciones HITL efímeras: la contraseña solo vive en caché durante 300 s
#: y jamás se persiste en PostgreSQL ni en TelemetryLog.
_HITL_CACHE_PREFIX = "hitl_ssh"
_HITL_TTL_SECONDS = 300
_HITL_PROMPT = (
    "¿Deseas que Hermes aplique este parche directamente por SSH y deje el "
    "comprobante de listo en el servidor?"
)


async def apply_linux_patch_ssh(
    host: str,
    port: int,
    username: str,
    password: str,
    patch_script: str,
    audit_id: str | None = None,
    operator: str | None = None,
) -> dict:
    """Carga perezosa del aplicador de parches SSH del motor."""
    from hermes_engine.auditors.linux_ssh import (
        apply_linux_patch_ssh as _apply_linux_patch_ssh,
    )

    return await _apply_linux_patch_ssh(
        host, port, username, password, patch_script, audit_id=audit_id, operator=operator
    )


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

    # HITL: solo una auditoría real con hallazgos y remediación habilita el
    # parche. La credencial queda en caché efímera (TTL 300 s, un solo uso),
    # nunca en PostgreSQL ni en TelemetryLog.
    hitl_required = False
    approval_id: str | None = None
    hitl_prompt: str | None = None
    has_findings = bool(
        finding is not None
        or result["attack_detected"]
        or result["decision"] != DECISION_ALLOW
    )
    if not data.simulated and remediation and has_findings:
        approval_id = str(uuid4())
        cache.set(
            f"{_HITL_CACHE_PREFIX}:{approval_id}",
            {
                "host": data.host,
                "port": data.port,
                "username": data.username,
                "password": password,
                "patch_script": remediation, "audit_id": audit_id,
            },
            timeout=_HITL_TTL_SECONDS,
        )
        hitl_required = True
        hitl_prompt = _HITL_PROMPT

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
        hitl_required=hitl_required,
        approval_id=approval_id,
        hitl_prompt=hitl_prompt,
    )


@router.post(
    "/api/iam/audit-linux/apply-patch",
    auth=HermesAuth(),
    summary="Aplicar parche de hardening SSH aprobado (HITL)",
    description=(
        "Consume la aprobación efímera emitida por POST /api/iam/audit-linux. "
        "Si approved=false cancela sin tocar el servidor; si approved=true "
        "aplica el parche por SSH, lo valida con sshd -t, recarga el demonio "
        "y deja /tmp/hermes_hardening_ready.txt con estado LISTO."
    ),
)
async def apply_linux_patch(
    request: HttpRequest,
    data: AuditLinuxPatchIn,
) -> dict:
    """Confirma o cancela un parche SSH aprobado por un humano."""
    cache_key = f"{_HITL_CACHE_PREFIX}:{data.approval_id}"
    pending = cache.get(cache_key)
    if pending is None:
        raise HttpError(404, "Aprobación HITL no encontrada o expirada.")

    # Un solo uso: la aprobación se consume incluso cuando se cancela.
    cache.delete(cache_key)

    if not data.approved:
        return {
            "status": "CANCELLED",
            "spoken_reply": "Parche cancelado. No se modificó el servidor.",
        }

    try:
        result = await apply_linux_patch_ssh(
            pending["host"],
            pending["port"],
            pending["username"],
            pending["password"],
            pending["patch_script"], audit_id=pending.get("audit_id"), operator=getattr(request.auth, "username", "maxi"),
        )
    except Exception:
        logger.exception("Fallo inesperado aplicando el parche HITL.")
        raise HttpError(
            502, "No se pudo aplicar el parche de hardening SSH."
        ) from None
    if not result.get("applied"):
        raise HttpError(
            502,
            str(
                result.get("error")
                or "No se pudo aplicar el parche de hardening SSH."
            ),
        )

    # La contraseña jamás entra en el payload persistido.
    await TelemetryLog.objects.acreate(
        event_type="PATCH_APPLIED",
        payload={
            "approval_id": data.approval_id,
            "host": pending["host"],
            "port": pending["port"],
            "username": pending["username"],
            "receipt_path": result.get("receipt_path"),
            "status": "APPLIED",
        },
        source_ip=client_ip(request),
        user_agent=request.headers.get("User-Agent", ""),
        risk_score=0.0,
        decision=TelemetryLog.Decision.ALLOW,
        attack_detected=False,
    )

    receipt_path = result.get("receipt_path")
    return {
        "status": "APPLIED",
        "receipt_path": receipt_path,
        "receipt_content": result.get("receipt_content"),
        "spoken_reply": (
            "Parche aplicado y validado con sshd -t. "
            f"El comprobante de listo quedó en {receipt_path}."
        ),
    }


__all__ = ["router"]
