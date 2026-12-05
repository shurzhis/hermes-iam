"""Esquemas Pydantic v2 (django-ninja) de la API de ``iam``."""

from datetime import datetime
from typing import Any

from ninja import Field, Schema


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


class TelemetryListOut(Schema):
    """Respuesta de GET /telemetry."""

    count: int
    items: list[TelemetryOut]


__all__ = [
    "LoginIn",
    "LoginOut",
    "TelemetryListOut",
    "TelemetryOut",
]
