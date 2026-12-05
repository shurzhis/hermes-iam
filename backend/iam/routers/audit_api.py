"""POST /audit-api (alias /api/iam/audit-api) — auditoría de endpoints HTTP.

Flujo (100% asíncrono, ORM async):

1. Sondeo REAL del destino solicitado: ``method``, ``headers`` y ``body``
   viajan tal cual (más el alias ``token`` convertido en
   ``Authorization: Bearer ...``), con timeout de 5 s y sin seguir
   redirecciones. Antes de emitir tráfico se valida el destino y se bloquea
   la IP de metadata de nube (169.254.169.254), igual que ``hermes_engine``.
   El sondeo produce observaciones deterministas (``status_code`` +
   ``probe_findings``: CORS inseguro, cabeceras ausentes, redirecciones y
   errores verbosos).
2. Evaluación del evento con ``evaluate_iam_event("API_AUDIT", payload)``:
   el motor recibe la URL y el contexto de la petición, NUNCA los
   ``headers``, el ``body`` ni el ``token`` crudos (su auditor ya ejecuta
   su propia batería de sondeos y ``iam`` sobrescribe después cualquier
   telemetría que haya persistido).
3. Persistencia con correlación por ``audit_id`` (patrón audit_cloud /
   audit_linux): un único ``TelemetryLog`` + ``SecurityFinding`` por
   auditoría, sin duplicar lo que el motor ya registró.

Seguridad del canal (regla dura): NINGÚN token se guarda en BD. La copia
persistida se redacta por nombre de cabecera sensible y por literales
(JWT, Bearer, claves AWS, asignaciones ``token=...``) — incluida la URL
(por si la query string lleva credenciales) — y los textos que devuelve el
motor se sanean por si citasen la entrada.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
import socket
from urllib.parse import urlsplit, urlunsplit
from uuid import uuid4

import httpx
from django.http import HttpRequest
from django.utils import timezone
from ninja import Router

from iam.engine_client import (
    DECISION_ALLOW,
    EVENT_API_AUDIT,
    evaluate_iam_event_safe,
    severity_from_risk,
)
from iam.models import SecurityFinding, TelemetryLog
from iam.schemas import AuditApiIn, AuditApiOut
from iam.spoken import spoken_fallback
from iam.utils import client_ip

logger = logging.getLogger(__name__)

router = Router()

# El grafo soporta "API_AUDIT" de forma nativa (hermes_engine/graph.py);
# en los modelos se usa la choice canónica del contrato.
STORED_EVENT_TYPE = TelemetryLog.EventType.API_AUDIT

_REDACTED = "[REDACTED]"
_PROBE_TIMEOUT_SECONDS = 5.0
_MAX_FINDINGS = 8
_MAX_SNIPPET_CHARS = 4096
_METADATA_ADDRESS = ipaddress.ip_address("169.254.169.254")
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})

#: Marcas de errores 5xx que exponen interioridades (trazas, rutas, drivers).
_VERBOSE_ERROR_MARKERS = (
    "traceback (most recent call last)",
    "stack trace",
    "exception in thread",
    'file "',
    "django.",
    "psycopg2",
    "sqlalchemy",
)

#: Nombres de cabecera cuyo valor JAMÁS se persiste (subcadena, minúsculas).
_SENSITIVE_HEADER_MARKERS = (
    "authorization",
    "cookie",
    "api-key",
    "apikey",
    "token",
    "secret",
    "password",
    "passwd",
    "private",
    "session",
    "csrf",
    "xsrf",
)

# ---------------------------------------------------------------------------
# Redacción de literales (misma familia que chat.py / audit_cloud.py).
# Solo se redactan LITERALES: cadenas entrecomilladas o tokens opacos; las
# expresiones de código se conservan íntegras.
# ---------------------------------------------------------------------------
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")
_BEARER_RE = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")
_AWS_ACCESS_KEY_ID_RE = re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b")
_AWS_SESSION_VALUE_RE = re.compile(
    r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{80,}={0,2}(?![A-Za-z0-9+/=])"
)
_AWS_SECRET_VALUE_RE = re.compile(
    r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{40}={0,2}(?![A-Za-z0-9+/=])"
)
#: Valor "opaco" asignado a una clave sensible: credenciales literales en
#: cualquier estilo (JSON/YAML/env/query-string) pero nunca código.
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


def _redact_sensitive_text(value: str | None) -> str | None:
    """Redacta literales de secretos (JWT, Bearer, claves, asignaciones)."""
    if value is None:
        return None

    def _replace_assignment(match: re.Match[str]) -> str:
        assigned = match.group("value")
        quoted = assigned[:1] in {'"', "'"}
        if not quoted and (
            assigned.lower() in {"bearer", "basic"}
            or _OPAQUE_VALUE_RE.fullmatch(assigned) is None
        ):
            # Esquema de cabecera o expresión de código, no un literal.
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
    return redacted


def _redact_headers(headers: dict[str, str] | None) -> dict[str, str] | None:
    """Copia persistible: valor redactado por NOMBRE sensible o por literales."""
    if headers is None:
        return None
    stored: dict[str, str] = {}
    for name, value in headers.items():
        if any(marker in name.lower() for marker in _SENSITIVE_HEADER_MARKERS):
            stored[name] = _REDACTED
        else:
            stored[name] = _redact_sensitive_text(value) or ""
    return stored


async def _redact_stored_findings(telemetry: TelemetryLog) -> None:
    """Sanea hallazgos que el motor real haya persistido durante la evaluación."""
    async for finding in SecurityFinding.objects.filter(telemetry_log=telemetry):
        updates: dict[str, str | None] = {}
        for field_name in ("attack_type", "ai_diagnosis", "remediation"):
            stored = getattr(finding, field_name)
            clean = _redact_sensitive_text(stored)
            if clean != stored:
                updates[field_name] = (
                    clean[:100] if field_name == "attack_type" and clean else clean
                )
        if updates:
            await SecurityFinding.objects.filter(pk=finding.pk).aupdate(**updates)


# ---------------------------------------------------------------------------
# Sondeo determinista del destino.
# ---------------------------------------------------------------------------
def _clean_ip(value: str | None) -> str | None:
    """Normaliza la IP de origen; ``None`` si viene spoofeada con basura."""
    if not value:
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def _build_probe_headers(data: AuditApiIn) -> dict[str, str] | None:
    """Cabeceras del sondeo: ``headers`` tal cual + ``token`` como Bearer.

    Si ``headers`` ya trae ``Authorization``, la cabecera explícita gana.
    """
    headers: dict[str, str] = dict(data.headers or {})
    token = data.token.get_secret_value().strip() if data.token is not None else ""
    if token and not any(name.lower() == "authorization" for name in headers):
        headers["Authorization"] = f"Bearer {token}"
    return headers or None


async def _resolve_probe_target(url: str) -> tuple[str | None, str | None]:
    """Valida el destino antes de emitir tráfico.

    Devuelve ``(target, motivo)``: el motivo es ``None`` cuando el sondeo
    puede continuar. Bloquea la IP de metadata de nube (169.254.169.254)
    tanto literal como resuelta por DNS, igual que ``hermes_engine``.
    """
    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        return None, "La URL del destino no se pudo interpretar; el sondeo no se emitió."

    try:
        direct_address = ipaddress.ip_address(hostname.strip("[]"))
    except ValueError:
        direct_address = None
    if direct_address is not None:
        addresses = [direct_address]
    else:
        try:
            resolved = await asyncio.to_thread(
                socket.getaddrinfo, hostname, port, type=socket.SOCK_STREAM
            )
        except (socket.gaierror, OSError):
            return (
                None,
                "No se pudo resolver el hostname del destino; el sondeo no se emitió.",
            )
        addresses = []
        for item in resolved:
            try:
                addresses.append(ipaddress.ip_address(str(item[4][0])))
            except (ValueError, IndexError):
                continue
    if any(
        address == _METADATA_ADDRESS
        or getattr(address, "ipv4_mapped", None) == _METADATA_ADDRESS
        for address in addresses
    ):
        return (
            None,
            "Destino bloqueado: apunta a la IP de metadata de nube "
            "169.254.169.254; el sondeo no se emitió.",
        )
    return (
        urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", parsed.query, "")),
        None,
    )


def _response_findings(response: httpx.Response, scheme: str) -> list[str]:
    """Observaciones deterministas de la respuesta (sin material sensible)."""
    findings: list[str] = []
    status = response.status_code

    if status in _REDIRECT_STATUSES and "location" in response.headers:
        findings.append(
            f"Redirección HTTP {status} sin seguir (follow_redirects=False): "
            "verifica que el destino no exponga un flujo de autenticación abierto."
        )

    allow_origin = response.headers.get("access-control-allow-origin", "").strip()
    allow_credentials = response.headers.get(
        "access-control-allow-credentials", ""
    ).lower()
    if allow_origin == "*" and allow_credentials == "true":
        findings.append(
            "CORS inseguro: Access-Control-Allow-Origin: * combinado con "
            "Access-Control-Allow-Credentials: true."
        )

    missing: list[str] = []
    if scheme == "https" and "strict-transport-security" not in response.headers:
        missing.append("Strict-Transport-Security")
    for header_key, header_label in (
        ("x-content-type-options", "X-Content-Type-Options"),
        ("content-security-policy", "Content-Security-Policy"),
        ("cache-control", "Cache-Control"),
    ):
        if header_key not in response.headers:
            missing.append(header_label)
    if missing:
        findings.append(
            "Faltan cabeceras de seguridad en la respuesta: " + ", ".join(missing) + "."
        )

    if status >= 500:
        snippet = (response.text or "")[:_MAX_SNIPPET_CHARS].lower()
        if any(marker in snippet for marker in _VERBOSE_ERROR_MARKERS):
            findings.append(
                f"Error HTTP {status} verboso: el cuerpo expone trazas o "
                "detalles internos del servidor."
            )
    return findings[:_MAX_FINDINGS]


async def _probe_target(
    url: str,
    method: str,
    headers: dict[str, str] | None,
    body: str | None,
) -> tuple[int | None, list[str]]:
    """Sondeo real con ``method``/``headers``/``body`` tal cual (5 s máximo).

    Devuelve ``(status_code, findings)``; ``status_code`` es ``None`` cuando
    el destino quedó insondado (bloqueado o inaccesible).
    """
    target, blocked_reason = await _resolve_probe_target(url)
    if target is None:
        return None, [blocked_reason] if blocked_reason else []
    try:
        async with httpx.AsyncClient(
            timeout=_PROBE_TIMEOUT_SECONDS, follow_redirects=False
        ) as client:
            response = await client.request(
                method, target, headers=headers, content=body
            )
    except (httpx.HTTPError, OSError, ValueError):
        return None, [
            "El destino no respondió dentro del timeout de 5 s; el sondeo "
            "quedó incompleto."
        ]
    return (
        response.status_code,
        _response_findings(response, urlsplit(url).scheme),
    )


# ---------------------------------------------------------------------------
# Endpoint.
# ---------------------------------------------------------------------------
@router.post(
    "/api/iam/audit-api",
    response=AuditApiOut,
    include_in_schema=False,
)
@router.post(
    "/audit-api",
    response=AuditApiOut,
    summary="Auditar un endpoint HTTP en vivo",
    description=(
        "Sondea {url, method, headers?, token?, body?} contra el destino "
        "indicado (timeout 5 s, sin seguir redirecciones) y evalúa el "
        "resultado con evaluate_iam_event('API_AUDIT', payload). Los "
        "headers, el body y el token viajan SOLO al destino auditado: la "
        "copia persistida se redacta por nombre de cabecera sensible y por "
        "literales, y el motor únicamente recibe la URL y el contexto. "
        "Responde el contrato de 7 claves más status_code y probe_findings."
    ),
)
async def audit_api(request: HttpRequest, data: AuditApiIn) -> AuditApiOut:
    source_ip = _clean_ip(client_ip(request))
    user_agent = _redact_sensitive_text(request.headers.get("User-Agent", "")) or ""
    audit_id = uuid4().hex
    timestamp = timezone.now().isoformat()
    probe_headers = _build_probe_headers(data)

    # 1) Sondeo determinista: headers/body/token viajan tal cual al destino.
    status_code, raw_findings = await _probe_target(
        data.url, data.method, probe_headers, data.body
    )
    probe_findings: list[str] = []
    for finding in raw_findings:
        clean = _redact_sensitive_text(finding)
        if clean:
            probe_findings.append(clean)

    # 2) Motor (API_AUDIT): recibe la URL y el contexto, NUNCA los headers,
    #    el body ni el token crudos (su auditor ejecuta su propia batería
    #    de sondeos y abajo se sobrescribe su telemetría con la copia saneada).
    engine_payload = {
        "audit_id": audit_id,
        "url": data.url,
        "method": data.method,
        "source_ip": source_ip,
        "user_agent": user_agent,
        "timestamp": timestamp,
    }
    result = await evaluate_iam_event_safe(
        EVENT_API_AUDIT, dict(engine_payload), persist_fallback=False
    )

    # 3) Copia persistible: todo redactado (URL incluida, por su query string).
    stored_payload = {
        **engine_payload,
        "url": _redact_sensitive_text(data.url),
        "headers": _redact_headers(probe_headers),
        "body": _redact_sensitive_text(data.body),
        "probe": {
            "status_code": status_code,
            "findings": probe_findings,
        },
    }
    attack_type = _redact_sensitive_text(result["attack_type"])
    ai_diagnosis = _redact_sensitive_text(result["ai_diagnosis"]) or ""
    remediation = _redact_sensitive_text(result["remediation"])

    # 4) Persistencia con correlación por audit_id: si el motor ya registró,
    #    se sobrescribe su payload con la copia saneada; si no, se crea aquí.
    #    El hallazgo se crea con la misma política que el motor real
    #    (persist_result_node): ataque detectado o decisión distinta de ALLOW.
    telemetry = await TelemetryLog.objects.filter(
        event_type=STORED_EVENT_TYPE,
        payload__audit_id=audit_id,
    ).afirst()
    if telemetry is None:
        telemetry = await TelemetryLog.objects.acreate(
            event_type=STORED_EVENT_TYPE,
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
            payload=stored_payload,
            source_ip=source_ip,
            user_agent=user_agent,
        )

    finding = await SecurityFinding.objects.filter(telemetry_log=telemetry).afirst()
    if finding is None and (
        result["attack_detected"] or result["decision"] != DECISION_ALLOW
    ):
        await SecurityFinding.objects.acreate(
            telemetry_log=telemetry,
            event_type=STORED_EVENT_TYPE,
            attack_type=(attack_type or "API_AUDIT")[:100],
            severity=severity_from_risk(result["risk_score"]),
            risk_score=result["risk_score"],
            ai_diagnosis=ai_diagnosis,
            remediation=remediation,
            source_ip=source_ip,
            alert_dispatched=result["alert_dispatched"],
        )
    elif finding is not None:
        await _redact_stored_findings(telemetry)

    # 5) Respuesta: contrato del motor + observaciones del sondeo. La voz
    #    del motor (si la aporta) pasa por el redactor y el fallback habla
    #    únicamente de textos ya saneados.
    return AuditApiOut(
        decision=result["decision"],
        risk_score=result["risk_score"],
        attack_detected=result["attack_detected"],
        attack_type=attack_type,
        ai_diagnosis=ai_diagnosis,
        remediation=remediation,
        alert_dispatched=result["alert_dispatched"],
        status_code=status_code,
        probe_findings=probe_findings,
        spoken_reply=_redact_sensitive_text(result.get("spoken_reply"))
        or spoken_fallback(
            result,
            label="Auditoría de endpoint",
            attack_type=attack_type,
            ai_diagnosis=ai_diagnosis,
        ),
    )


__all__ = ["router"]
