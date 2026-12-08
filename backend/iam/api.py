"""
API pública de Hermes-IAM (django-ninja, endpoints asíncronos).

Montada en la raíz de ``core.urls``. Endpoints:

- POST /login               — auth con evaluación de riesgo IA (JWT HS256).
- GET  /honeypot/admin-keys — señuelo; siempre 403 y persiste hallazgos.
- GET  /telemetry           — telemetría (también /api/iam/telemetry; Bearer).
- POST /audit-api           — sondeo real de endpoints HTTP (también
                              /api/iam/audit-api; evaluate_iam_event
                              "API_AUDIT").
- POST /audit-ad            — auditoría de Active Directory (también
                              /api/iam/audit-ad; evaluate_iam_event
                              "AD_AUDIT"; sin contraseñas ni hashes en BD).
- POST /api/iam/audit-code  — auditoría de código, JWT y URLs.
- POST /api/iam/audit-cloud — auditoría de postura multi-nube.
- POST /api/iam/audit-linux — auditoría de identidades Linux.
- POST /api/iam/chat        — copiloto conversacional (alias /chat) que
                              evalúa el turno con CHAT_COPILOT y ejecuta
                              auditorías según la intención del mensaje.
- POST /voice/transcribe    — voz a texto con Groq Whisper (también
                              /api/iam/voice/transcribe; audio efímero).
- POST /threat-intel/sync    — indexa las últimas 30 vulnerabilidades
                              explotadas del catálogo CISA KEV en la base
                              de conocimiento pgvector (idempotente).
- POST /remediate            — ejecuta una remediación confirmada vía
                              ``hermes_engine.remediator.apply_remediation``
                              y persiste el resultado en telemetría.
- POST /api/iam/report/pdf   — reporte descargable (PDF) de la última
                              auditoría o de los datos enviados (alias
                              /report/pdf).
- GET  /api/iam/report/pdf/latest — reporte descargable de la última
                              auditoría registrada (alias /report/pdf/latest).


Las respuestas de chat, las auditorías y el señuelo exponen siempre
``spoken_reply``: la versión hablada (TTS) del resultado — la del motor si
la aporta o un fallback limpio determinista (``iam.spoken``) — pensada
para la consola de voz Purple Team.


La evaluación de riesgo se delega a ``hermes_engine.graph.evaluate_iam_event``
(contrato de 7 claves, CONTRACTS.md) a través de ``iam.engine_client``, que
importa el motor de forma perezosa y degrada a un fallback heurístico si no
está disponible: el arranque del servidor nunca se bloquea.
"""

import asyncio
import hashlib
import inspect
import logging
from collections.abc import Mapping
from typing import Any

from django.http import HttpResponse
from ninja import File, NinjaAPI, Schema, UploadedFile
from ninja.errors import HttpError

from iam.models import SecurityFinding, TelemetryLog
from iam.notifier import coords_for_location, notify_developer
from iam.pdf_report import (
    DEFAULT_REPORT_OBJECTIVE,
    PDF_REPORT_FILENAME,
    TEXT_REPORT_FILENAME,
    generate_pdf_report,
    render_text_report,
)
from iam.phishing import (
    RISK_CLEAN,
    RISK_PHISHING,
    RISK_SUSPICIOUS,
    analyze_email_phishing,
    check_hash_virustotal,
    scan_gmail_inbox,
)
from iam.routers import audit_ad as audit_ad_router
from iam.routers import audit_api as audit_api_router
from iam.routers import audit_cloud as audit_cloud_router
from iam.routers import audit_code as audit_code_router
from iam.routers import audit_linux as audit_linux_router
from iam.routers import auth as auth_router
from iam.routers import chat as chat_router
from iam.routers import honeypot as honeypot_router
from iam.routers import security as security_router
from iam.routers import telemetry as telemetry_router
from iam.routers import threat_intel as threat_intel_router
from iam.routers import voice as voice_router
from iam.schemas import RemediationIn, RemediationOut
from iam.utils import get_client_ip


def apply_remediation(target_type: str, params: dict):
    """Importa perezosamente ``hermes_engine.remediator.apply_remediation``.

    El motor puede no estar disponible al arrancar: el import diferido evita
    bloquear el servidor y, además, permite sustituir esta función en pruebas.
    """
    from hermes_engine.remediator import apply_remediation as _apply_remediation

    return _apply_remediation(target_type, params)


PDF_FILENAME = PDF_REPORT_FILENAME

logger = logging.getLogger(__name__)


class ReportPdfIn(Schema):
    """Cuerpo opcional de POST /api/iam/report/pdf.

    Permite generar el informe a partir de los datos de un hallazgo (sea o no
    persistido): objetivo, ``risk_score`` sobre 100, decisión, diagnóstico IA,
    remediación y referencias OWASP/CISA KEV opcionales. Todos los campos
    tienen valor por defecto: sin cuerpo (o solo con valores por defecto) el
    informe se genera con la última auditoría registrada.
    """

    objective: str = DEFAULT_REPORT_OBJECTIVE
    risk_score: float = 0.0
    decision: str = "ALLOW"
    ai_diagnosis: str = ""
    remediation: str | None = None
    owasp_references: list[str] | None = None
    cisa_kev_references: list[str] | None = None


def _pdf_http_response(pdf_bytes: bytes) -> HttpResponse:
    """Envuelve el PDF en una respuesta de descarga con nombre fijo."""
    response = HttpResponse(pdf_bytes, content_type="application/pdf")
    response["Content-Disposition"] = f'attachment; filename="{PDF_FILENAME}"'
    return response


def _text_http_response(text: str) -> HttpResponse:
    """Respuesta de descarga del informe renderizado en texto plano (UTF-8)."""
    response = HttpResponse(text, content_type="text/plain; charset=utf-8")
    response["Content-Disposition"] = f'attachment; filename="{TEXT_REPORT_FILENAME}"'
    return response


#: Eventos que se consideran auditorías al buscar "la última auditoría" (todo
#: salvo LOGIN y HONEYPOT, que son evaluaciones de acceso, no auditorías).
_REPORT_AUDIT_EVENT_TYPES = (
    TelemetryLog.EventType.CODE_AUDIT,
    TelemetryLog.EventType.API_AUDIT,
    TelemetryLog.EventType.AWS_AUDIT,
    TelemetryLog.EventType.CLOUD_AUDIT,
    TelemetryLog.EventType.LINUX_AUDIT,
    TelemetryLog.EventType.AD_AUDIT,
    TelemetryLog.EventType.PHISHING,
    "URL_AUDIT",
)

_EMPTY_REPORT: dict[str, Any] = {
    "objective": "Sin auditorías registradas",
    "risk_score": 0.0,
    "decision": "SIN_DATOS",
    "ai_diagnosis": (
        "Aún no hay auditorías ni hallazgos registrados en Hermes-IAM. Ejecuta "
        "una auditoría (por ejemplo POST /api/iam/audit-code o POST /api/iam/chat) "
        "y vuelve a descargar el reporte."
    ),
    "remediation": None,
}


def _report_data_from_payload(payload: ReportPdfIn) -> dict[str, Any]:
    """Datos del informe a partir del cuerpo enviado por el cliente."""
    return {
        "objective": payload.objective,
        "risk_score": payload.risk_score,
        "decision": payload.decision,
        "ai_diagnosis": payload.ai_diagnosis,
        "remediation": payload.remediation,
        "owasp_references": payload.owasp_references,
        "cisa_kev_references": payload.cisa_kev_references,
    }


def _payload_has_report_data(payload: ReportPdfIn) -> bool:
    """Indica si el cliente aportó algún dato propio (no solo valores por defecto)."""
    return any(
        (
            payload.ai_diagnosis.strip(),
            (payload.remediation or "").strip(),
            payload.risk_score != 0.0,
            payload.owasp_references,
            payload.cisa_kev_references,
            payload.objective.strip() not in ("", DEFAULT_REPORT_OBJECTIVE),
        )
    )


async def _latest_report_data() -> dict[str, Any]:
    """Datos del informe de la última auditoría registrada. Nunca falla ni devuelve 404.

    Prioridad: el ``SecurityFinding`` más reciente (con la decisión de su
    telemetría); si no hay hallazgos, la telemetría más reciente de una
    auditoría; en su defecto, cualquier telemetría; y si la base está vacía,
    un informe que lo indica. El payload de telemetría nunca se incluye: puede
    contener el contenido auditado.
    """
    finding = (
        await SecurityFinding.objects.select_related("telemetry_log")
        .order_by("-timestamp", "-pk")
        .afirst()
    )
    if finding is not None:
        decision = finding.severity
        if finding.telemetry_log is not None:
            decision = finding.telemetry_log.decision
        return {
            "objective": (
                f"Hallazgo {finding.attack_type or 'sin clasificar'} "
                f"({finding.event_type})"
            ),
            "risk_score": finding.risk_score,
            "decision": decision,
            "ai_diagnosis": finding.ai_diagnosis,
            "remediation": finding.remediation,
            "generated_at": finding.timestamp,
        }

    telemetry = (
        await TelemetryLog.objects.filter(event_type__in=_REPORT_AUDIT_EVENT_TYPES)
        .order_by("-timestamp", "-pk")
        .afirst()
    )
    if telemetry is None:
        telemetry = await TelemetryLog.objects.order_by("-timestamp", "-pk").afirst()
    if telemetry is not None:
        return {
            "objective": f"Auditoría {telemetry.event_type}",
            "risk_score": telemetry.risk_score,
            "decision": telemetry.decision,
            "ai_diagnosis": (
                f"Última auditoría registrada ({telemetry.event_type}) con decisión "
                f"{telemetry.decision} y riesgo {float(telemetry.risk_score):.1f}/100. "
                "El evento no generó un hallazgo de seguridad asociado."
            ),
            "remediation": None,
            "generated_at": telemetry.timestamp,
        }
    return dict(_EMPTY_REPORT)


def _report_response(report: Mapping[str, Any]) -> HttpResponse:
    """Devuelve el informe como adjunto: PDF válido o, si ``fpdf2`` falla, texto."""
    try:
        return _pdf_http_response(generate_pdf_report(**report))
    except Exception:
        logger.exception(
            "No se pudo generar el PDF del reporte; se devuelve renderizado en texto plano."
        )
    return _text_http_response(render_text_report(**report))


api = NinjaAPI(
    title="Hermes IAM API",
    version="0.1.0",
    description=(
        "Identidades, señuelos y telemetría Purple Team con decisiones de "
        "riesgo generadas por el motor Hermes (evaluate_iam_event)."
    ),
)

# Routers montados en la raíz: /login, /honeypot/admin-keys, /telemetry,
# /audit-api y /audit-ad (alias /api/iam/*), /api/iam/audit-code,
# /api/iam/audit-linux, /api/iam/audit-cloud, el copiloto /api/iam/chat
# (alias /chat), /voice/transcribe (alias /api/iam/voice/transcribe) y
# /threat-intel/sync.
api.add_router("", auth_router.router)
api.add_router("", honeypot_router.router)
api.add_router("", security_router.router)
api.add_router("", telemetry_router.router)
api.add_router("", audit_api_router.router)
api.add_router("", audit_ad_router.router)
api.add_router("", audit_code_router.router)
api.add_router("", audit_linux_router.router)
api.add_router("", audit_cloud_router.router)
api.add_router("", chat_router.router)
api.add_router("", voice_router.router)
api.add_router("", threat_intel_router.router)


# ---------------------------------------------------------------------------
# Phishing (MITRE ATT&CK T1566 / T1204)
# ---------------------------------------------------------------------------

MITRE_PHISHING = "T1566"
MITRE_USER_EXECUTION = "T1204"

#: Umbrales del dictamen de phishing (alineados con iam.phishing).
PHISHING_SUSPICIOUS_THRESHOLD = 40
PHISHING_HIGH_THRESHOLD = 75


class PhishingAnalyzeIn(Schema):
    """Cuerpo de POST /security/phishing/analyze."""

    sender: str
    subject: str
    body: str
    reply_to: str = ""


def _verdict_from_risk(risk_score: int) -> str:
    """Traduce una puntuación de riesgo a un dictamen legible."""
    if risk_score >= PHISHING_HIGH_THRESHOLD:
        return RISK_PHISHING
    if risk_score >= PHISHING_SUSPICIOUS_THRESHOLD:
        return RISK_SUSPICIOUS
    return RISK_CLEAN


def _phishing_severity(risk_score: int) -> str:
    """Mapea el riesgo de phishing a la severidad de ``SecurityFinding``."""
    if risk_score >= PHISHING_HIGH_THRESHOLD:
        return SecurityFinding.Severity.CRITICAL
    if risk_score >= PHISHING_SUSPICIOUS_THRESHOLD:
        return SecurityFinding.Severity.HIGH
    return SecurityFinding.Severity.LOW


def _phishing_decision(risk_score: int) -> str:
    """Mapea el riesgo de phishing a la decisión de ``TelemetryLog``."""
    if risk_score >= PHISHING_HIGH_THRESHOLD:
        return TelemetryLog.Decision.BLOCK_AND_REVOKE
    if risk_score >= PHISHING_SUSPICIOUS_THRESHOLD:
        return TelemetryLog.Decision.REQUIRE_MFA
    return TelemetryLog.Decision.ALLOW


def _phishing_spoken_reply(
    context: str, verdict: str, risk_score: int, findings_count: int
) -> str:
    """Construye la respuesta hablada determinista para la consola de voz."""
    if risk_score <= 0 or verdict == RISK_CLEAN:
        return f"{context}: sin riesgo detectado."
    return (
        f"{context}: dictamen {verdict} con riesgo {risk_score} sobre 100 "
        f"y {findings_count} hallazgo(s). No abra enlaces ni adjuntos."
    )


async def _record_phishing(
    request,
    *,
    event_type: str,
    attack_type: str,
    risk_score: int,
    ai_diagnosis: str,
    remediation: str | None,
    payload: dict,
):
    """Persiste la telemetría del análisis y el hallazgo si hay riesgo."""
    source_ip = get_client_ip(request)
    telemetry = await TelemetryLog.objects.acreate(
        event_type=event_type,
        payload=payload,
        source_ip=source_ip,
        user_agent=request.META.get("HTTP_USER_AGENT", "")[:512],
        risk_score=float(risk_score),
        decision=_phishing_decision(risk_score),
        attack_detected=risk_score >= PHISHING_SUSPICIOUS_THRESHOLD,
    )

    finding = None
    if risk_score >= PHISHING_SUSPICIOUS_THRESHOLD:
        finding = await SecurityFinding.objects.acreate(
            telemetry_log=telemetry,
            event_type=event_type,
            attack_type=attack_type,
            severity=_phishing_severity(risk_score),
            risk_score=float(risk_score),
            ai_diagnosis=ai_diagnosis,
            remediation=remediation,
            source_ip=source_ip,
            alert_dispatched=True,
        )
    return telemetry, finding


@api.post("/remediate", response=RemediationOut, tags=["remediation"])
async def remediate(request, payload: RemediationIn) -> RemediationOut:
    """Ejecuta una remediación solo si ``confirm`` es ``True``.

    La acción se delega a ``apply_remediation`` (import perezoso para no
    bloquear el arranque si el motor no está disponible). El resultado se
    persiste en ``TelemetryLog`` y se devuelve tal cual al cliente.
    """
    if payload.confirm is not True:
        raise HttpError(
            400,
            "confirm debe ser true para ejecutar una remediación.",
        )

    result = apply_remediation(payload.target_type, payload.params)
    if inspect.isawaitable(result):
        result = await result

    if isinstance(result, dict):
        data = result
    else:
        data = {
            "status": str(getattr(result, "status", "ok")),
            "command_executed": str(getattr(result, "command_executed", "")),
            "details": str(getattr(result, "details", "")),
            "spoken_reply": str(
                getattr(result, "spoken_reply", "")
                or getattr(result, "details", "")
                or "Remediación ejecutada."
            ),
        }

    remediation = RemediationOut(**data)

    await TelemetryLog.objects.acreate(
        event_type="REMEDIATION",
        payload={
            "target_type": payload.target_type,
            "params": payload.params,
            "finding_id": payload.finding_id,
            "status": remediation.status,
            "command_executed": remediation.command_executed,
            "details": remediation.details,
        },
        user_agent=request.META.get("HTTP_USER_AGENT", "")[:512],
        decision=TelemetryLog.Decision.ALLOW,
        attack_detected=False,
    )

    return remediation


@api.post("/report/pdf", tags=["reporting"], include_in_schema=False)
@api.post(
    "/api/iam/report/pdf",
    tags=["reporting"],
    summary="Reporte descargable de la última auditoría",
    description=(
        "Devuelve el informe PDF como adjunto (Content-Disposition: attachment; "
        "filename=hermes-iam-report.pdf). Sin cuerpo, o con uno vacío, usa la "
        "última auditoría registrada; con cuerpo, usa los datos aportados "
        "(objetivo, risk_score, decisión, diagnóstico, remediación y referencias). "
        "Si el PDF no puede generarse, se devuelve el mismo informe en texto plano."
    ),
)
async def report_pdf(request, payload: ReportPdfIn | None = None) -> HttpResponse:
    """Genera y descarga el informe PDF.

    El cuerpo es opcional porque el frontend invoca este endpoint sin él: en
    ese caso (o si solo trae valores por defecto) el informe describe la última
    auditoría registrada, igual que ``GET /api/iam/report/pdf/latest``.
    """
    if payload is not None and _payload_has_report_data(payload):
        report = _report_data_from_payload(payload)
    else:
        report = await _latest_report_data()
    return _report_response(report)


@api.get("/report/pdf/latest", tags=["reporting"], include_in_schema=False)
@api.get(
    "/api/iam/report/pdf/latest",
    tags=["reporting"],
    summary="Reporte descargable de la última auditoría registrada",
    description=(
        "Devuelve como adjunto el informe de la auditoría más reciente: el "
        "último hallazgo de seguridad o, si no hay ninguno, el último evento de "
        "auditoría. Nunca responde 404: sin registros, el informe lo indica."
    ),
)
async def report_pdf_latest(request) -> HttpResponse:
    """Genera y descarga el informe PDF de la última auditoría registrada."""
    return _report_response(await _latest_report_data())


@api.post("/security/phishing/scan-gmail", tags=["phishing"])
async def phishing_scan_gmail(request) -> dict:
    """Escanea la bandeja de Gmail por IMAP y persiste los hallazgos.

    Ejecuta ``scan_gmail_inbox`` en un hilo para no bloquear el bucle async,
    registra telemetría por cada correo analizado y crea un
    ``SecurityFinding`` (MITRE T1566) cuando el dictamen es ``SOSPECHOSO`` o
    ``PHISHING``. Si el análisis no notificó todavía, envía la alerta de
    phishing por Gmail y marca ``notified`` en el resultado.
    """
    results = await asyncio.to_thread(scan_gmail_inbox)

    risky = 0
    max_risk = 0
    any_notified = False
    for analysis in results:
        risk_score = int(analysis.get("risk_score") or 0)
        verdict = str(
            analysis.get("verdict") or _verdict_from_risk(risk_score)
        )
        is_risky = (
            verdict in (RISK_SUSPICIOUS, RISK_PHISHING)
            or risk_score >= PHISHING_SUSPICIOUS_THRESHOLD
        )
        max_risk = max(max_risk, risk_score)
        if is_risky:
            risky += 1

        urls = analysis.get("urls") or [
            finding.get("indicator", "")
            for finding in (analysis.get("findings") or [])
            if finding.get("type") == "url"
        ]

        notified = bool(analysis.get("notified"))
        if is_risky and not notified:
            subject = str(analysis.get("subject") or "sin asunto")
            alert_subject = (
                f"[Hermes-IAM] Posible phishing detectado: {subject}"
            )[:180]
            alert_message = (
                f"Remitente: {analysis.get('sender') or '-'}\n"
                f"Asunto: {subject}\n"
                f"URLs detectadas: "
                f"{', '.join(urls) if urls else 'ninguna'}\n"
                f"Puntaje: {risk_score}/100 ({verdict})"
            )
            try:
                notify_developer(alert_subject, alert_message)
                notified = True
            except Exception:  # notify_developer no debería lanzar.
                notified = False

        classification = str(
            analysis.get("classification")
            or ("MALO" if is_risky else "BUENO")
        )
        analysis["notified"] = notified
        analysis["classification"] = classification
        any_notified = any_notified or notified

        await _record_phishing(
            request,
            event_type=TelemetryLog.EventType.PHISHING,
            attack_type=f"{MITRE_PHISHING}_phishing_email",
            risk_score=risk_score,
            ai_diagnosis=(
                f"Análisis de correo {analysis.get('message_uid', '')}: "
                f"{verdict} ({risk_score}/100), clasificación "
                f"{classification}."
            ),
            remediation=(
                "No abrir enlaces ni adjuntos; verificar remitente y "
                "reportar el correo al equipo de seguridad."
                if is_risky
                else None
            ),
            payload={
                "message_uid": analysis.get("message_uid", ""),
                "sender": analysis.get("sender", ""),
                "reply_to": analysis.get("reply_to", ""),
                "subject": analysis.get("subject", ""),
                "verdict": verdict,
                "classification": classification,
                "risk_score": risk_score,
                "urls": urls,
                "notified": notified,
                "findings": analysis.get("findings", []),
            },
        )

    spoken_reply = _phishing_spoken_reply(
        f"Bandeja de Gmail, {len(results)} correo(s) analizado(s)",
        _verdict_from_risk(max_risk),
        max_risk,
        risky,
    )
    return {
        "results": results,
        "notified": any_notified,
        "spoken_reply": spoken_reply,
    }


@api.post("/security/phishing/analyze", tags=["phishing"])
async def phishing_analyze(request, payload: PhishingAnalyzeIn) -> dict:
    """Analiza un correo y persiste telemetría/hallazgo (MITRE T1566)."""
    result = await asyncio.to_thread(
        analyze_email_phishing,
        payload.sender,
        payload.subject,
        payload.body,
        reply_to=payload.reply_to,
    )

    risk_score = int(result.get("risk_score") or 0)
    verdict = str(result.get("verdict") or RISK_CLEAN)
    findings = result.get("findings") or []

    await _record_phishing(
        request,
        event_type=TelemetryLog.EventType.PHISHING,
        attack_type=f"{MITRE_PHISHING}_phishing_email",
        risk_score=risk_score,
        ai_diagnosis=(
            f"Correo de {payload.sender or 'remitente desconocido'}: "
            f"{verdict} ({risk_score}/100)."
        ),
        remediation=(
            "No abrir enlaces ni adjuntos; verificar remitente y reportar "
            "el correo al equipo de seguridad."
            if risk_score > 0
            else None
        ),
        payload={
            "sender": payload.sender,
            "reply_to": payload.reply_to,
            "subject": payload.subject,
            "verdict": verdict,
            "risk_score": risk_score,
            "findings": findings,
            "notified": result.get("notified", False),
        },
    )

    result["spoken_reply"] = _phishing_spoken_reply(
        f"Correo de {payload.sender or 'remitente desconocido'}",
        verdict,
        risk_score,
        len(findings),
    )
    return result


@api.post("/security/phishing/scan-file", tags=["phishing"])
async def phishing_scan_file(
    request, file: UploadedFile = File(...)
) -> dict:
    """Hashea un archivo en memoria y lo evalúa en VirusTotal.

    Calcula el SHA-256 sin tocar disco, aplica ``check_hash_virustotal`` y,
    si hay riesgo, alerta con ``notify_developer``. Persiste la telemetría y
    el hallazgo correspondiente (MITRE T1204).
    """
    data = file.read()
    digest = hashlib.sha256(data).hexdigest()
    filename = file.name or "adjunto"

    dictamen = await asyncio.to_thread(check_hash_virustotal, digest, filename)
    risk_score = int(dictamen.get("risk_score") or 0)
    verdict = str(dictamen.get("verdict") or RISK_CLEAN)
    has_risk = risk_score > 0
    reasons = dictamen.get("reasons") or []

    notified: dict = {"telegram": False, "gmail": False, "logged": False}
    if has_risk:
        alert_subject = f"[PHISHING] {verdict} - {filename}"[:150]
        alert_message = (
            f"Archivo: {filename}\n"
            f"SHA-256: {digest}\n"
            f"Dictamen: {verdict} (risk_score={risk_score}/100)\n"
            f"Motivos: {'; '.join(reasons) or 'sin detalle'}"
        )
        try:
            notification = notify_developer(alert_subject, alert_message)
            if isinstance(notification, dict):
                notified = notification
        except Exception:  # notify_developer no debería lanzar.
            pass

    await _record_phishing(
        request,
        event_type=TelemetryLog.EventType.PHISHING,
        attack_type=f"{MITRE_USER_EXECUTION}_user_execution",
        risk_score=risk_score,
        ai_diagnosis=f"Archivo {filename}: {verdict} ({risk_score}/100).",
        remediation=(
            "No ejecutar el archivo; aislar el equipo y reportar el hash."
            if has_risk
            else None
        ),
        payload={
            "filename": filename,
            "sha256": digest,
            "size": len(data),
            "verdict": verdict,
            "risk_score": risk_score,
            "reasons": reasons,
            "source": dictamen.get("source", ""),
            "notified": notified,
        },
    )

    return {
        "filename": filename,
        "sha256": digest,
        "size": len(data),
        "dictamen": dictamen,
        "notified": notified,
        "spoken_reply": _phishing_spoken_reply(
            f"Archivo {filename}", verdict, risk_score, len(reasons)
        ),
    }


__all__ = ["api", "coords_for_location", "get_client_ip"]
