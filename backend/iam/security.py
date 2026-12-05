"""
Seguridad de la API: emisión/validación de JWT (PyJWT, HS256) y auth bearer.

Política de token (skill purple-team-semgrep-jwt):
- ``algorithms=["HS256"]`` explícito (rechaza ``alg: none`` y confusiones de
  algoritmo);
- ``exp`` a 15 minutos, ``iat`` y ``jti`` (UUIDv4 único por token);
- secreto desde ``JWT_SECRET_KEY`` (fallback: SECRET_KEY de Django).
"""

from __future__ import annotations

import logging
import os
import uuid
from datetime import timedelta
from typing import Any

import jwt
from django.conf import settings
from django.http import HttpRequest
from ninja.errors import HttpError
from ninja.security import HttpBearer

from iam.models import User

logger = logging.getLogger(__name__)

TOKEN_TTL_SECONDS = 15 * 60
TOKEN_TYPE = "bearer"
_JWT_ALGORITHMS = ["HS256"]


def _jwt_secret() -> str:
    secret = os.getenv("JWT_SECRET_KEY") or settings.SECRET_KEY
    if len(secret) < 32:
        logger.warning(
            "JWT_SECRET_KEY mide menos de 32 caracteres; usa un secreto "
            "largo y aleatorio antes de salir del entorno de desarrollo."
        )
    return secret


def create_access_token(user: User) -> str:
    """Emite un JWT HS256 con sub, username, mfa_enabled, iat, exp y jti."""
    from django.utils import timezone

    now = timezone.now()
    claims: dict[str, Any] = {
        "sub": str(user.pk),
        "username": user.username,
        "mfa_enabled": bool(user.mfa_enabled),
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=TOKEN_TTL_SECONDS)).timestamp()),
        "jti": str(uuid.uuid4()),
    }
    return jwt.encode(claims, _jwt_secret(), algorithm="HS256")


def decode_access_token(token: str) -> dict[str, Any]:
    """Decodifica y valida firma/expiración. Lanza ``jwt.PyJWTError`` si falla."""
    return jwt.decode(token, _jwt_secret(), algorithms=_JWT_ALGORITHMS)


class HermesAuth(HttpBearer):
    """Auth Bearer asíncrono para los endpoints protegidos de ``iam``."""

    async def authenticate(self, request: HttpRequest, token: str) -> User | None:
        try:
            claims = decode_access_token(token)
        except jwt.ExpiredSignatureError:
            raise HttpError(401, "Token expirado.")
        except jwt.PyJWTError:
            raise HttpError(401, "Token inválido o expirado.")

        user_id = claims.get("sub")
        if user_id is None:
            raise HttpError(401, "Token inválido o expirado.")

        user = await User.objects.filter(pk=user_id, is_active=True).afirst()
        if user is None:
            raise HttpError(401, "Usuario inexistente o inactivo.")
        return user


__all__ = [
    "HermesAuth",
    "TOKEN_TTL_SECONDS",
    "TOKEN_TYPE",
    "create_access_token",
    "decode_access_token",
]
