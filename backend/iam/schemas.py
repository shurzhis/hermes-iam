"""Esquemas Pydantic v2 (django-ninja) de la API de ``iam``."""

from datetime import datetime
from typing import Any, Literal
from urllib.parse import urlsplit

from ninja import Field, Schema
from pydantic import SecretStr, field_validator


class ChallengeOut(Schema):
    """Respuesta del reto Proof-of-Work previo a POST /login.

    ``challenge_token`` identifica el reto emitido y ``difficulty`` es el
    número de bits de dificultad que el cliente debe resolver antes de
    presentar la solución en ``LoginIn``.
    """

    challenge_token: str
    difficulty: int


class LoginIn(Schema):
    """Cuerpo de POST /login. La contraseña nunca se persiste ni se loguea.

    ``challenge_token`` y ``challenge_solution`` son opcionales para el
    Proof-of-Work: los llamados internos que no presentan reto siguen
    funcionando sin romperse.
    """

    username: str = Field(..., min_length=1, max_length=150)
    password: str = Field(..., min_length=1, max_length=128)
    challenge_token: str | None = None
    challenge_solution: str | int | None = None

    @field_validator("challenge_solution", mode="before")
    @classmethod
    def _coerce_challenge_solution(cls, value: Any) -> Any:
        if isinstance(value, bool):
            return value
        if isinstance(value, int):
            return str(value)
        return value


class LoginOut(Schema):
    """Respuesta de POST /login con acceso concedido (200)."""

    access_token: str | None = None
    token_type: str = "bearer"
    expires_in: int | None = None  # segundos
    decision: str
    risk_score: float
    mfa_required: bool = False
    detail: str | None = None


class MFAVerifyIn(Schema):
    """Cuerpo de POST /mfa/verify con el segundo factor emitido en /login."""

    username: str = Field(..., min_length=1, max_length=150)
    code: str = Field(..., min_length=1, max_length=16)


class AuditCodeIn(Schema):
    """Contenido a auditar; se usa el primer campo no vacío en este orden."""

    code: str | None = Field(None, description="Fragmento de código para Semgrep")
    jwt: str | None = Field(None, description="JWT para auditoría de cabecera y claims")
    url: str | None = Field(None, description="URL HTTP(S) para auditoría dinámica")
    contenido: str | None = Field(None, description="Contenido genérico alternativo")


class AuditCodeOut(Schema):
    """Resultado del contrato ``evaluate_iam_event``."""

    decision: str
    risk_score: float
    attack_detected: bool
    attack_type: str | None = None
    ai_diagnosis: str
    remediation: str | None = None
    alert_dispatched: bool
    spoken_reply: str = Field(
        ...,
        description=(
            "Respuesta hablada (TTS): la del motor si la aporta o un "
            "fallback limpio determinista construido aquí."
        ),
    )


class AuditApiIn(Schema):
    """Cuerpo de POST /audit-api (alias /api/iam/audit-api).

    ``headers`` y ``body`` viajan al destino auditado tal cual (el probe es
    real), pero jamás se persisten: la copia almacenada se redacta por
    nombre de cabecera sensible y por literales antes de tocar la BD.

    ``token`` es el alias de conveniencia propuesto por el frontend
    (``{method, url, token?}``): se convierte en ``Authorization: Bearer …``
    para el sondeo y NO llega al motor ni a la persistencia cruda. Si
    ``headers`` ya incluye ``Authorization``, esa cabecera explícita gana.
    """

    url: str = Field(
        ...,
        min_length=8,
        max_length=2048,
        description="URL http(s) absoluta del endpoint a auditar",
    )
    method: str = Field(
        "GET",
        max_length=16,
        description=(
            "Verbo HTTP del probe: GET, POST, PUT, PATCH, DELETE, HEAD u "
            "OPTIONS (se normaliza a mayúsculas)."
        ),
    )
    headers: dict[str, str] | None = Field(
        None,
        description="Cabeceras de la petición (p. ej. Authorization); máx. 30.",
    )
    token: SecretStr | None = Field(
        None,
        max_length=8192,
        description=(
            "Bearer OPCIONAL para el sondeo del destino (alias de headers."
            "Authorization). Nunca se persiste ni viaja al motor."
        ),
    )
    body: str | None = Field(
        None,
        max_length=65536,
        description="Cuerpo de la petición (texto crudo, no JSON obligatorio).",
    )

    @field_validator("url")
    @classmethod
    def _validate_http_url(cls, value: str) -> str:
        url = value.strip()
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("url debe ser una URL http(s) absoluta con host.")
        if parsed.username or parsed.password:
            raise ValueError("url no puede llevar credenciales embebidas.")
        return url

    @field_validator("method")
    @classmethod
    def _validate_method(cls, value: str) -> str:
        method = value.strip().upper()
        if method not in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}:
            raise ValueError("method debe ser un verbo HTTP estándar.")
        return method

    @field_validator("headers")
    @classmethod
    def _validate_headers(cls, value: dict[str, str] | None) -> dict[str, str] | None:
        if value is None:
            return None
        if len(value) > 30:
            raise ValueError("se admiten como máximo 30 cabeceras.")
        for name, header_value in value.items():
            if not name or len(name) > 128 or any(ch in name for ch in ":\r\n \t"):
                raise ValueError(f"nombre de cabecera inválido: {name!r}.")
            if len(header_value) > 8192 or any(ch in header_value for ch in "\r\n"):
                raise ValueError(f"valor de cabecera inválido para {name!r}.")
        return value


class AuditApiOut(Schema):
    """Contrato ``evaluate_iam_event`` + observaciones deterministas del probe.

    Las 7 claves provienen de ``evaluate_iam_event("API_AUDIT", ...)`` con
    los textos saneados (ningún token de la petición se repite en la
    respuesta); ``status_code`` y ``probe_findings`` son las observaciones
    del sondeo ejecutado por ``iam`` contra el destino solicitado.
    """

    decision: str
    risk_score: float
    attack_detected: bool
    attack_type: str | None = None
    ai_diagnosis: str
    remediation: str | None = None
    alert_dispatched: bool
    status_code: int | None = Field(
        None,
        ge=100,
        le=599,
        description=(
            "HTTP status observado en el destino; null si no se sondeó "
            "(destino interno o inaccesible)."
        ),
    )
    probe_findings: list[str] = Field(
        default_factory=list,
        description=(
            "Observaciones del probe ejecutado por iam (CORS, cabeceras de "
            "seguridad, redirecciones, errores verbosos)."
        ),
    )
    spoken_reply: str = Field(
        ...,
        description=(
            "Respuesta hablada (TTS): la del motor si la aporta o un "
            "fallback limpio determinista construido aquí."
        ),
    )


class AuditAdIn(Schema):
    """Cuerpo de POST /audit-ad (alias /api/iam/audit-ad).

    Credenciales de bind LDAP contra el controlador de dominio. La
    contraseña viaja SOLO a la evaluación (copia efímera): jamás se
    persiste, y ni ella ni ningún hash NTLM/LM que el motor llegue a citar
    se guardan en telemetría ni hallazgos.
    """

    host: str = Field(
        ...,
        min_length=1,
        max_length=253,
        description="Hostname o IP del controlador de dominio (DC).",
    )
    port: int = Field(
        636,
        ge=1,
        le=65535,
        description="Puerto LDAP: 636 (LDAPS, por defecto) o 389 (LDAP plano).",
    )
    username: str = Field(
        ...,
        min_length=1,
        max_length=150,
        description="Usuario de bind (p. ej. 'auditor@corp.local' o 'CORP\\\\auditor').",
    )
    password: SecretStr = Field(
        ...,
        min_length=1,
        max_length=1024,
        description="Contraseña del bind; nunca se persiste.",
    )
    simulated: bool = Field(
        True,
        description=(
            "true (por defecto) audita el snapshot simulado del dominio sin "
            "emitir tráfico; false intenta el bind real contra el DC."
        ),
    )


class AuditAdOut(Schema):
    """Resultado del contrato ``evaluate_iam_event`` para ``AD_AUDIT``."""

    decision: str
    risk_score: float
    attack_detected: bool
    attack_type: str | None = None
    ai_diagnosis: str
    remediation: str | None = None
    alert_dispatched: bool
    spoken_reply: str = Field(
        ...,
        description=(
            "Respuesta hablada (TTS): la del motor si la aporta o un "
            "fallback limpio determinista construido aquí."
        ),
    )


class AuditLinuxIn(Schema):
    """Credenciales y alcance de POST /api/iam/audit-linux."""

    host: str = Field(..., min_length=1, max_length=253)
    port: int = Field(22, ge=1, le=65535)
    username: str = Field(..., min_length=1, max_length=150)
    password: SecretStr = Field(..., min_length=1, max_length=1024)
    simulated: bool = True


class AuditLinuxOut(Schema):
    """Resultado del contrato ``evaluate_iam_event`` para ``LINUX_AUDIT``.

    Tras una auditoría real con hallazgos, ``hitl_required`` indica que el
    parche de hardening SSH espera aprobación humana. ``approval_id`` es el
    identificador efímero de un solo uso y ``hitl_prompt`` la pregunta que
    debe confirmar el operador antes de ejecutar el cambio.
    """

    decision: str
    risk_score: float
    attack_detected: bool
    attack_type: str | None = None
    ai_diagnosis: str
    remediation: str | None = None
    alert_dispatched: bool
    spoken_reply: str = Field(
        ...,
        description=(
            "Respuesta hablada (TTS): la del motor si la aporta o un "
            "fallback limpio determinista construido aquí."
        ),
    )
    hitl_required: bool = False
    approval_id: str | None = None
    hitl_prompt: str | None = None


class AuditLinuxPatchIn(Schema):
    """Cuerpo de POST /api/iam/audit-linux/apply-patch.

    ``approval_id`` referencia la aprobación efímera guardada en caché por la
    auditoría real (TTL 300 s, un solo uso). ``approved=False`` cancela sin
    tocar el servidor.
    """

    approval_id: str = Field(..., min_length=1, max_length=128)
    approved: bool


class AuditCloudIn(Schema):
    """Alcance de POST /api/iam/audit-cloud."""

    provider: Literal["ALL", "AWS", "AZURE", "GCP"]
    profile: str | None = Field(None, max_length=128)
    simulated: bool = True


class AuditCloudOut(Schema):
    """Resultado del contrato ``evaluate_iam_event`` para ``CLOUD_AUDIT``."""

    decision: str
    risk_score: float
    attack_detected: bool
    attack_type: str | None = None
    ai_diagnosis: str
    remediation: str | None = None
    alert_dispatched: bool
    spoken_reply: str = Field(
        ...,
        description=(
            "Respuesta hablada (TTS): la del motor si la aporta o un "
            "fallback limpio determinista construido aquí."
        ),
    )


class RemediationIn(Schema):
    """Cuerpo de POST /remediate.

    ``confirm`` debe ser ``True`` para ejecutar la remediación: cualquier
    otro valor se rechaza con HTTP 400 para evitar acciones destructivas
    accidentales. ``params`` transporta los argumentos concretos del
    ``target_type`` y ``finding_id`` permite vincular la acción a un
    hallazgo existente.
    """

    target_type: str
    params: dict
    confirm: bool = False
    finding_id: int | None = None


class RemediationOut(Schema):
    """Resultado de POST /remediate tras ejecutar ``apply_remediation``."""

    status: str
    command_executed: str
    details: str
    spoken_reply: str


class TelemetryOut(Schema):
    """Un registro de telemetría tal como lo consume el dashboard."""

    id: int
    event_type: str
    decision: str
    risk_score: float
    attack_detected: bool
    source_ip: str | None = None
    user_agent: str
    payload: dict[str, Any]
    timestamp: datetime
    username: str | None = None
    remediation: str | None = Field(
        default=None,
        description=(
            "Remediación íntegra del hallazgo más reciente; conserva saltos "
            "de línea, espacios y bloques Markdown sin doble serialización."
        ),
    )


class TelemetryListOut(Schema):
    """Respuesta de GET /telemetry y su alias /api/iam/telemetry."""

    count: int
    items: list[TelemetryOut]


class ChatIn(Schema):
    """Cuerpo de POST /api/iam/chat (alias /chat).

    El chat NO es un canal seguro para secretos: cualquier contraseña o
    token incluido en ``message`` se redacta antes de persistir telemetría
    o hallazgos, y el mensaje crudo solo viaja (efímero) al motor.
    """

    message: str = Field(..., min_length=1, max_length=8000)
    simulated: bool = True


class ChatEvaluationOut(Schema):
    """Contrato ``evaluate_iam_event`` de la evaluación asociada al turno."""

    decision: str
    risk_score: float
    attack_detected: bool
    attack_type: str | None = None
    ai_diagnosis: str
    remediation: str | None = None
    alert_dispatched: bool


class ChatOut(Schema):
    """Respuesta del copiloto conversacional.

    ``evaluation`` solo aparece cuando el turno produjo una evaluación con
    contenido (una auditoría ejecutada desde el chat o el análisis del motor
    sobre el mensaje); es ``null`` en conversación simple. ``spoken_reply``
    es la versión hablada (TTS) del turno: la del motor si la aporta, la
    del auditor ejecutado, o la del propio ``reply`` condensada.
    """

    reply: str
    intent: str
    evaluation: ChatEvaluationOut | None = None
    spoken_reply: str = Field(
        ...,
        description=(
            "Respuesta hablada (TTS) del turno: la del motor si la aporta "
            "o un fallback limpio determinista."
        ),
    )


class BannedIPOut(Schema):
    """IP bloqueada tal como la expone GET /security/banned-ips."""

    ip_address: str
    country: str
    city: str
    isp: str
    lat: float = 0.0
    lon: float = 0.0
    reason: str
    risk_score: float
    banned_at: datetime
    is_active: bool


class VoiceTranscribeOut(Schema):
    """Respuesta de POST /voice/transcribe (alias /api/iam/voice/transcribe).

    El audio viaja en memoria hacia Groq Whisper y jamás se guarda; solo se
    devuelve el texto transcrito.
    """

    text: str = Field(..., description="Transcripción del audio (language=es).")


class ThreatIntelSyncOut(Schema):
    """Respuesta de POST /threat-intel/sync (CISA KEV + NIST NVD → pgvector).

    ``cves`` y las claves ``created``/``updated``/``skipped`` describen la
    pasada de CISA KEV (compatibilidad histórica). ``kev_synced`` y
    ``nvd_synced`` separan los registros indexados por fuente; ``nvd_cves``
    lista los CVEs críticos de NIST NVD. La sincronización es idempotente
    (``aupdate_or_create`` por CVE).
    """

    synced: int = Field(..., ge=0, description="Vulnerabilidades CISA KEV indexadas.")
    created: int = Field(..., ge=0, description="Fragmentos KEV creados en esta pasada.")
    updated: int = Field(..., ge=0, description="Fragmentos KEV actualizados (idempotencia).")
    skipped: int = Field(0, ge=0, description="Entradas KEV descartadas por CVE inválido.")
    source: str = Field(..., description="URL pública del feed CISA KEV sincronizado.")
    catalog_version: str | None = None
    date_released: str | None = None
    cves: list[str] = Field(
        default_factory=list,
        description="CVEs KEV indexados (las últimas N por dateAdded).",
    )
    kev_synced: int = Field(
        0, ge=0, description="Registros CISA KEV creados o actualizados."
    )
    nvd_synced: int = Field(
        0, ge=0, description="Registros NIST NVD creados o actualizados."
    )
    nvd_created: int = Field(
        0, ge=0, description="CVEs críticos de NVD creados en esta pasada."
    )
    nvd_updated: int = Field(
        0, ge=0, description="CVEs críticos de NVD actualizados (idempotencia)."
    )
    nvd_skipped: int = Field(
        0, ge=0, description="Entradas de NVD descartadas por CVE inválido."
    )
    nvd_source: str | None = Field(
        None, description="Endpoint de NIST NVD API v2.0 consultado."
    )
    nvd_cves: list[str] = Field(
        default_factory=list,
        description="CVEs críticos recientes indexados desde NIST NVD.",
    )
    nvd_error: str | None = Field(
        None,
        description=(
            "Motivo por el que NVD se omitió (rate-limit/timeout); null si "
            "la consulta fue correcta. CISA KEV se sincroniza igualmente."
        ),
    )


__all__ = [
    "AuditAdIn",
    "AuditAdOut",
    "AuditApiIn",
    "AuditApiOut",
    "AuditCloudIn",
    "AuditCloudOut",
    "AuditCodeIn",
    "AuditCodeOut",
    "AuditLinuxIn",
    "AuditLinuxOut",
    "AuditLinuxPatchIn",
    "BannedIPOut",
    "ChallengeOut",
    "ChatEvaluationOut",
    "ChatIn",
    "ChatOut",
    "LoginIn",
    "LoginOut",
    "MFAVerifyIn",
    "RemediationIn",
    "RemediationOut",
    "TelemetryListOut",
    "TelemetryOut",
    "ThreatIntelSyncOut",
    "VoiceTranscribeOut",
]
