"""
POST /login — autenticación con evaluación de riesgo del motor Hermes.

Flujo (100% asíncrono, ORM async):
1. Resuelve el usuario (``afirst``) y valida la contraseña (``acheck_password``).
2. La primera autenticación válida siembra el baseline de comportamiento
   (``User.behavior_embedding``, 8 dims, pgvector) para que el motor pueda
   comparar con distancia coseno en logins posteriores.
3. Delega la decisión en ``evaluate_iam_event("LOGIN", payload)`` (contrato
   de 7 claves). El motor real persiste telemetría/hallazgos por sí mismo;
   si el motor no está disponible, el fallback del ``engine_client`` persiste
   en su lugar. Este endpoint NO persiste: nunca duplica registros.
4. Traduce la decisión a HTTP:
   - credenciales inválidas -> 401 (o 403 si el motor decidió bloqueo);
   - ``REQUIRE_MFA``        -> 202 sin token (pendiente endpoint de MFA);
   - ``BLOCK_AND_REVOKE``   -> 403 (el motor ya revocó vía ``is_active=False``);
   - ``ALLOW``              -> 200 con JWT HS256 (exp 15 min, jti UUIDv4).
"""

from __future__ import annotations

import logging

from django.http import HttpRequest, JsonResponse
from django.utils import timezone
from django.utils.timezone import timedelta
from django.db.models import Q
from ninja import Router
from ninja.errors import HttpError

from iam.engine_client import (
    DECISION_ALLOW,
    DECISION_BLOCK_AND_REVOKE,
    DECISION_REQUIRE_MFA,
    EVENT_LOGIN,
    build_user_embedding,
    evaluate_iam_event_safe,
)
from iam.models import TelemetryLog, User
from iam.schemas import LoginIn, LoginOut
from iam.security import TOKEN_TTL_SECONDS, TOKEN_TYPE, create_access_token
from iam.utils import client_ip

logger = logging.getLogger(__name__)

router = Router()

#: Ventana y umbral para el contexto de fallos recientes que se pasa al motor.
LOGIN_FAILURE_WINDOW = timedelta(minutes=15)


async def _recent_login_failures(username: str, source_ip: str | None) -> int:
    """Cuenta logins fallidos recientes por usuario o IP (JSONB sobre telemetría)."""
    cutoff = timezone.now() - LOGIN_FAILURE_WINDOW
    query = Q(event_type=EVENT_LOGIN) & Q(payload__success=False) & Q(timestamp__gte=cutoff)
    scope = Q(payload__username=username)
    if source_ip:
        scope |= Q(source_ip=source_ip)
    try:
        return await TelemetryLog.objects.filter(query & scope).acount()
    except Exception:
        logger.warning("No se pudo contar fallos recientes; se asume 0.", exc_info=True)
        return 0


async def _seed_behavior_baseline(user: User, source_ip: str | None, user_agent: str) -> None:
    """
    Siembra ``User.behavior_embedding`` en la primera autenticación válida.

    Solo siembra cuando el baseline es ``None`` (nunca sobrescribe). Así el
    motor puede tomar la ruta rápida (distancia coseno ~ 0 < umbral) para
    logins legítimos posteriores. Fallos de embedding nunca rompen el login.
    """
    if user.behavior_embedding is not None:
        return
    embedding = build_user_embedding(
        {
            "source_ip": source_ip,
            "user_agent": user_agent,
            "timestamp": timezone.now().isoformat(),
        }
    )
    if embedding is None:
        return
    try:
        await User.objects.filter(pk=user.pk).aupdate(behavior_embedding=embedding)
        logger.info("Baseline de comportamiento sembrado para user=%s.", user.pk)
    except Exception:
        logger.warning(
            "No se pudo sembrar el baseline de user=%s.", user.pk, exc_info=True
        )


@router.post(
    "/login",
    response=LoginOut,
    summary="Autenticación con evaluación de riesgo IA",
    description=(
        "Devuelve un JWT si la decisión del motor es ALLOW; 202 si exige MFA; "
        "401 con credenciales inválidas; 403 si el motor bloquea y revoca."
    ),
)
async def login(request: HttpRequest, credentials: LoginIn) -> HttpResponse:
    source_ip = client_ip(request)
    user_agent = request.headers.get("User-Agent", "")

    user = await User.objects.filter(username=credentials.username).afirst()

    if user is not None and not user.is_active:
        # Cuenta ya revocada por un BLOCK_AND_REVOKE previo (política del motor).
        return JsonResponse(
            {"detail": "Cuenta desactivada por política de seguridad."},
            status=403,
        )

    password_ok = bool(user and await user.acheck_password(credentials.password))

    if password_ok:
        await _seed_behavior_baseline(user, source_ip, user_agent)

    payload = {
        "username": credentials.username,
        "user_id": user.pk if user else None,
        # La contraseña NUNCA entra en el payload (queda en el request body only).
        "success": password_ok,
        "mfa_enabled": bool(user and user.mfa_enabled),
        "recent_failures": await _recent_login_failures(credentials.username, source_ip),
        "source_ip": source_ip,
        "user_agent": user_agent,
        "timestamp": timezone.now().isoformat(),
    }
    result = await evaluate_iam_event_safe(EVENT_LOGIN, payload)

    if not password_ok:
        if result["decision"] == DECISION_BLOCK_AND_REVOKE:
            return JsonResponse(
                {
                    "detail": "Acceso bloqueado por política de seguridad.",
                    "decision": result["decision"],
                    "risk_score": result["risk_score"],
                },
                status=403,
            )
        return JsonResponse(
            {
                "detail": "Credenciales inválidas.",
                "decision": result["decision"],
                "risk_score": result["risk_score"],
            },
            status=401,
        )

    if result["decision"] == DECISION_BLOCK_AND_REVOKE:
        return JsonResponse(
            {
                "detail": "Acceso bloqueado y sesión revocada por política de seguridad.",
                "decision": DECISION_BLOCK_AND_REVOKE,
                "risk_score": result["risk_score"],
            },
            status=403,
        )

    if result["decision"] == DECISION_REQUIRE_MFA:
        return JsonResponse(
            {
                "detail": "Se requiere un segundo factor de autenticación (MFA).",
                "decision": DECISION_REQUIRE_MFA,
                "risk_score": result["risk_score"],
                "mfa_required": True,
            },
            status=202,
        )

    token = create_access_token(user)
    return LoginOut(
        access_token=token,
        token_type=TOKEN_TYPE,
        expires_in=TOKEN_TTL_SECONDS,
        decision=DECISION_ALLOW,
        risk_score=result["risk_score"],
        mfa_required=False,
        detail=None,
    )


__all__ = ["router"]
