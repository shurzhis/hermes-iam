"""Esquemas Pydantic v2 (django-ninja) de la API de ``iam``."""

from datetime import datetime
from typing import Any, Literal

from ninja import Field, Schema
from pydantic import SecretStr


class LoginIn(Schema):
    """Cuerpo de POST /login. La contraseña nunca se persiste ni se loguea."""

    username: str = Field(..., min_length=1, max_length=150)
    password: str = Field(..., min_length=1, max_length=128)


class LoginOut(Schema):
    """Respuesta de POST /login con acceso concedido (200)."""

    access_token: str | None = None
    token_type: str = "bearer"
    expires_in: int | None = None  # segundos
    decision: str
    risk_score: float
    mfa_required: bool = False
    detail: str | None = None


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


class AuditLinuxIn(Schema):
    """Credenciales y alcance de POST /api/iam/audit-linux."""

    host: str = Field(..., min_length=1, max_length=253)
    port: int = Field(22, ge=1, le=65535)
    username: str = Field(..., min_length=1, max_length=150)
    password: SecretStr = Field(..., min_length=1, max_length=1024)
    simulated: bool = True


class AuditLinuxOut(Schema):
    """Resultado del contrato ``evaluate_iam_event`` para ``LINUX_AUDIT``."""

    decision: str
    risk_score: float
    attack_detected: bool
    attack_type: str | None = None
    ai_diagnosis: str
    remediation: str | None = None
    alert_dispatched: bool


class AuditCloudIn(Schema):
    """Alcance de POST /api/iam/audit-cloud."""

    provider: Literal["ALL", "AWS", "AZURE", "GCP"]
    profile: str | None = Field(None, min_length=1, max_length=128)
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


__all__ = [
    "AuditCloudIn",
    "AuditCloudOut",
    "AuditCodeIn",
    "AuditCodeOut",
    "AuditLinuxIn",
    "AuditLinuxOut",
    "LoginIn",
    "LoginOut",
    "TelemetryListOut",
    "TelemetryOut",
]
