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

import asyncio
import json
import logging

from django.core.cache import cache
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
from iam.models import BannedIP, SecurityFinding, TelemetryLog, User
from iam.notifier import geolocate_ip, notify_developer
from iam.schemas import LoginIn, LoginOut
from iam.security import TOKEN_TTL_SECONDS, TOKEN_TYPE, create_access_token
from iam.utils import client_ip, get_client_ip, is_ip_banned
from iam.waf import inspect_attack_payload

logger = logging.getLogger(__name__)

router = Router()

#: Ventana de conteo de fallos de POST /login (para throttling y bloqueo).
LOGIN_FAILURE_WINDOW = timedelta(seconds=60)
#: Fallos (incluido el actual) a partir de los cuales se devuelve HTTP 429.
LOGIN_THROTTLE_THRESHOLD = 4
#: Fallos (incluido el actual) a partir de los cuales se bloquea la IP.
LOGIN_BAN_THRESHOLD = 6

#: Ventana (segundos) para contar fallos de POST /login por IP.
LOGIN_BRUTE_FORCE_WINDOW = 60
#: Fallos por IP (incluido el actual) que activan el bloqueo.
LOGIN_BRUTE_FORCE_THRESHOLD = 5

_LOGIN_FAILURES_CACHE_KEY = "iam:login:failures:{ip}"
_LOGIN_BANNED_CACHE_KEY = "iam:login:banned:{ip}"
_LOGIN_ALERT_CACHE_KEY = "iam:login:alert:brute_force:{ip}"


def _login_failures_key(source_ip: str) -> str:
    return _LOGIN_FAILURES_CACHE_KEY.format(ip=source_ip)


def _login_banned_key(source_ip: str) -> str:
    return _LOGIN_BANNED_CACHE_KEY.format(ip=source_ip)


def _login_alert_key(source_ip: str) -> str:
    return _LOGIN_ALERT_CACHE_KEY.format(ip=source_ip)


def _increment_login_failures(source_ip: str) -> int:
    """Incrementa y devuelve el contador de fallos por IP dentro de la ventana."""
    key = _login_failures_key(source_ip)
    if cache.add(key, 1, timeout=LOGIN_BRUTE_FORCE_WINDOW):
        return 1
    try:
        return int(cache.incr(key))
    except ValueError:
        cache.set(key, 1, timeout=LOGIN_BRUTE_FORCE_WINDOW)
        return 1


async def _block_login_ip(source_ip: str, attempts: int) -> JsonResponse:
    """Registra la IP en ``BannedIP``, alerta una vez y devuelve HTTP 429."""
    geo = geolocate_ip(source_ip)
    await BannedIP.objects.aupdate_or_create(
        ip_address=source_ip,
        defaults={
            "country": geo["country"],
            "city": geo["city"],
            "isp": geo["isp"],
            "reason": f"brute_force:{attempts}_failures_{LOGIN_BRUTE_FORCE_WINDOW}s",
            "risk_score": 95.0,
            "is_active": True,
        },
    )
    cache.set(
        _login_banned_key(source_ip), True, timeout=LOGIN_BRUTE_FORCE_WINDOW
    )

    alert_key = _login_alert_key(source_ip)
    if cache.add(alert_key, True, timeout=LOGIN_BRUTE_FORCE_WINDOW):
        await asyncio.to_thread(
            notify_developer,
            "Hermes-IAM: IP bloqueada por fuerza bruta/DoS",
            (
                f"IP {source_ip} bloqueada tras {attempts} intentos fallidos en "
                f"{LOGIN_BRUTE_FORCE_WINDOW} s. "
                f"Geolocalización: {geo['country']}/{geo['city']} ({geo['isp']}). "
                "Decisión: BLOCK_AND_REVOKE."
            ),
        )

    return JsonResponse(
        {
            "detail": "IP bloqueada por fuerza bruta/DoS.",
            "decision": DECISION_BLOCK_AND_REVOKE,
            "risk_score": 95.0,
        },
        status=429,
    )


#: Ventana de conteo de fallos de POST /auth/login-sim.
LOGIN_SIM_FAILURE_WINDOW = timedelta(seconds=60)
#: Fallos (incluido el actual) a partir de los cuales se devuelve HTTP 429.
LOGIN_SIM_THROTTLE_THRESHOLD = 4
#: Fallos (incluido el actual) a partir de los cuales se bloquea la IP.
LOGIN_SIM_BAN_THRESHOLD = 6


async def _waf_block_if_attack(
    request: HttpRequest,
    data: dict,
    *,
    event_type: str,
    channel: str,
) -> JsonResponse | None:
    """
    Inspecciona ``data`` con el WAF y bloquea la IP si detecta un ataque.

    Si hay coincidencia: geolocaliza y banea la IP en ``BannedIP``, registra
    telemetría y un ``SecurityFinding`` crítico (``risk_score=99.0``,
    decisión ``BLOCK_AND_REVOKE``), notifica al desarrollador y devuelve una
    respuesta HTTP 403 con ``spoken_reply``. Si no hay ataque, devuelve
    ``None`` para que el endpoint continúe su flujo normal.
    """
    attack = inspect_attack_payload(data)
    if attack is None:
        return None

    source_ip = get_client_ip(request)
    geo = (
        geolocate_ip(source_ip)
        if source_ip
        else {"country": "Unknown", "city": "Unknown", "isp": "Unknown"}
    )

    if source_ip:
        await BannedIP.objects.aupdate_or_create(
            ip_address=source_ip,
            defaults={
                "country": geo["country"],
                "city": geo["city"],
                "isp": geo["isp"],
                "reason": f"waf:{attack['attack_type']}",
                "risk_score": 99.0,
                "is_active": True,
            },
        )

    telemetry = await TelemetryLog.objects.acreate(
        event_type=event_type,
        payload={
            "channel": channel,
            "attack_type": attack["attack_type"],
            "owasp": attack["owasp"],
            "matched_snippet": attack["matched_snippet"],
            "source_ip": source_ip,
        },
        source_ip=source_ip,
        user_agent=request.META.get("HTTP_USER_AGENT", "")[:512],
        risk_score=99.0,
        decision=TelemetryLog.Decision.BLOCK_AND_REVOKE,
        attack_detected=True,
    )

    notification = await asyncio.to_thread(
        notify_developer,
        f"Hermes-IAM: ataque {attack['attack_type']} bloqueado",
        (
            f"IP {source_ip or 'desconocida'} bloqueada por WAF ({channel}). "
            f"Tipo: {attack['attack_type']} ({attack['owasp']}). "
            f"Fragmento: {attack['matched_snippet']!r}. "
            f"Geolocalización: {geo['country']}/{geo['city']} ({geo['isp']}). "
            "Decisión: BLOCK_AND_REVOKE."
        ),
    )

    await SecurityFinding.objects.acreate(
        telemetry_log=telemetry,
        event_type=event_type,
        attack_type=attack["attack_type"],
        severity=SecurityFinding.Severity.CRITICAL,
        risk_score=99.0,
        ai_diagnosis=(
            f"WAF detectó {attack['attack_type']} ({attack['owasp']}) en "
            f"{channel}: {attack['matched_snippet']!r}."
        ),
        remediation=(
            "Mantener la IP bloqueada, revisar los logs del WAF y rotar "
            "credenciales, tokens o claves potencialmente expuestas."
        ),
        source_ip=source_ip,
        alert_dispatched=bool(
            notification.get("telegram") or notification.get("gmail")
        ),
    )

    return JsonResponse(
        {
            "detail": "Ataque detectado y bloqueado por el WAF.",
            "decision": TelemetryLog.Decision.BLOCK_AND_REVOKE,
            "risk_score": 99.0,
            "attack_type": attack["attack_type"],
            "owasp": attack["owasp"],
            "banned_ip": source_ip,
            "spoken_reply": (
                f"He detectado un ataque {attack['attack_type']}. La IP "
                f"{source_ip or 'desconocida'} fue bloqueada y las sesiones "
                "revocadas."
            ),
        },
        status=403,
    )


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
    # Primer salto de X-Forwarded-For (si existe) o REMOTE_ADDR.
    source_ip = client_ip(request)
    user_agent = request.headers.get("User-Agent", "")

    if source_ip and await is_ip_banned(source_ip):
        return JsonResponse(
            {
                "detail": "Acceso bloqueado: la IP está en la lista de bloqueo.",
                "decision": DECISION_BLOCK_AND_REVOKE,
                "risk_score": 95.0,
            },
            status=403,
        )

    user = await User.objects.filter(username=credentials.username).afirst()

    if user is not None and not user.is_active:
        # Cuenta ya revocada por un BLOCK_AND_REVOKE previo (política del motor).
        return JsonResponse(
            {"detail": "Cuenta desactivada por política de seguridad."},
            status=403,
        )

    password_ok = bool(user and await user.acheck_password(credentials.password))

    if not password_ok:
        # Registra el intento fallido (sin contraseña) para el conteo por IP/usuario.
        await TelemetryLog.objects.acreate(
            event_type=TelemetryLog.EventType.LOGIN,
            payload={
                "username": credentials.username,
                "success": False,
                "source_ip": source_ip,
                "channel": "login",
                "timestamp": timezone.now().isoformat(),
            },
            source_ip=source_ip,
            user_agent=user_agent[:512],
            risk_score=0.0,
            decision=TelemetryLog.Decision.ALLOW,
            attack_detected=False,
        )

        failures = await _recent_login_failures(credentials.username, source_ip)
        window_seconds = int(LOGIN_FAILURE_WINDOW.total_seconds())

        if failures >= LOGIN_BAN_THRESHOLD and source_ip:
            geo = geolocate_ip(source_ip)
            await BannedIP.objects.aupdate_or_create(
                ip_address=source_ip,
                defaults={
                    "country": geo["country"],
                    "city": geo["city"],
                    "isp": geo["isp"],
                    "reason": f"brute_force:{failures}_failures_{window_seconds}s",
                    "risk_score": 95.0,
                    "is_active": True,
                },
            )
            await asyncio.to_thread(
                notify_developer,
                "Hermes-IAM: IP bloqueada por fuerza bruta",
                (
                    f"IP {source_ip} bloqueada tras {failures} intentos fallidos "
                    f"en {window_seconds} s. "
                    f"Geolocalización: {geo['country']}/{geo['city']} "
                    f"({geo['isp']}). Decisión: BLOCK_AND_REVOKE."
                ),
            )
            return JsonResponse(
                {
                    "detail": "Demasiados intentos fallidos: IP bloqueada.",
                    "decision": DECISION_BLOCK_AND_REVOKE,
                    "risk_score": 95.0,
                },
                status=403,
            )

        if failures >= LOGIN_THROTTLE_THRESHOLD:
            return JsonResponse(
                {
                    "detail": "Demasiados intentos fallidos. Inténtalo más tarde.",
                    "decision": DECISION_REQUIRE_MFA,
                    "risk_score": 60.0,
                },
                status=429,
            )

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


@router.post("/auth/login-sim", include_in_schema=False)
async def login_sim(request: HttpRequest, credentials: LoginIn) -> HttpResponse:
    """Login simulado con throttling y bloqueo automático por fuerza bruta.

    Cada intento se registra en ``TelemetryLog`` como fallo (sin guardar la
    contraseña). Se cuentan los fallos de los últimos 60 s por IP de cliente
    o por ``username.lower()`` (nunca se usan cookies):

    - 4-5 fallos -> HTTP 429 (throttling).
    - 6+ fallos, o si la IP tocó ``/honeypot/admin-keys`` -> geolocalización,
      alta/reactivación en ``BannedIP``, ``SecurityFinding`` crítico
      (OWASP A07 / CWE-307), alerta al desarrollador y HTTP 403.

    La verificación de IP bloqueada se aplica antes de procesar el intento.
    """
    blocked = await _waf_block_if_attack(
        request,
        {
            "username": credentials.username,
            "password": credentials.password,
            "HTTP_USER_AGENT": request.META.get("HTTP_USER_AGENT", ""),
        },
        event_type=TelemetryLog.EventType.LOGIN,
        channel="login-sim",
    )
    if blocked is not None:
        return blocked

    source_ip = get_client_ip(request)

    if await is_ip_banned(source_ip):
        return JsonResponse(
            {
                "detail": "Acceso bloqueado: la IP está en la lista de bloqueo.",
                "decision": TelemetryLog.Decision.BLOCK_AND_REVOKE,
                "spoken_reply": (
                    "Tu dirección IP está bloqueada por política de seguridad. "
                    "Acceso denegado."
                ),
            },
            status=403,
        )

    username = credentials.username.strip().lower()
    user_agent = request.headers.get("User-Agent", "")[:512]

    # El intento se registra como fallo; la contraseña jamás toca la BD.
    telemetry = await TelemetryLog.objects.acreate(
        event_type=TelemetryLog.EventType.LOGIN,
        payload={
            "username": username,
            "success": False,
            "source_ip": source_ip,
            "channel": "login-sim",
            "timestamp": timezone.now().isoformat(),
        },
        source_ip=source_ip,
        user_agent=user_agent,
        risk_score=0.0,
        decision=TelemetryLog.Decision.ALLOW,
        attack_detected=False,
    )

    cutoff = timezone.now() - LOGIN_SIM_FAILURE_WINDOW
    failure_query = (
        Q(event_type=TelemetryLog.EventType.LOGIN)
        & Q(payload__success=False)
        & Q(timestamp__gte=cutoff)
    )
    scope = Q(payload__username=username)
    if source_ip:
        scope |= Q(source_ip=source_ip)
    failures = await TelemetryLog.objects.filter(failure_query & scope).acount()

    honeypot_hit = False
    if source_ip:
        honeypot_hit = await TelemetryLog.objects.filter(
            Q(event_type=TelemetryLog.EventType.HONEYPOT)
            & (Q(source_ip=source_ip) | Q(payload__source_ip=source_ip))
        ).aexists()

    if source_ip and (honeypot_hit or failures >= LOGIN_SIM_BAN_THRESHOLD):
        geo = geolocate_ip(source_ip)
        reason = (
            "honeypot_hit"
            if honeypot_hit
            else f"brute_force:{failures}_failures_60s"
        )
        await BannedIP.objects.aupdate_or_create(
            ip_address=source_ip,
            defaults={
                "country": geo["country"],
                "city": geo["city"],
                "isp": geo["isp"],
                "reason": reason,
                "risk_score": 97.0,
                "is_active": True,
            },
        )
        await TelemetryLog.objects.filter(pk=telemetry.pk).aupdate(
            risk_score=97.0,
            decision=TelemetryLog.Decision.BLOCK_AND_REVOKE,
            attack_detected=True,
        )

        diagnosis = (
            "OWASP A07:2025 Identification and Authentication Failures / "
            "CWE-307: Improper Restriction of Excessive Authentication "
            f"Attempts. Detectados {failures} fallos en 60 s desde "
            f"{source_ip or 'IP desconocida'}"
            + (" y acceso previo al honeypot /honeypot/admin-keys." if honeypot_hit else ".")
        )
        notification = await asyncio.to_thread(
            notify_developer,
            "Hermes-IAM: IP bloqueada por fuerza bruta",
            (
                f"IP {source_ip} bloqueada ({reason}). Fallos en 60 s: "
                f"{failures}. Geolocalización: {geo['country']}/{geo['city']} "
                f"({geo['isp']}). Decisión: BLOCK_AND_REVOKE."
            ),
        )
        await SecurityFinding.objects.acreate(
            telemetry_log=telemetry,
            event_type=TelemetryLog.EventType.LOGIN,
            attack_type="brute_force",
            severity=SecurityFinding.Severity.CRITICAL,
            risk_score=97.0,
            ai_diagnosis=diagnosis,
            remediation=(
                "Mantener la IP bloqueada, revocar sesiones activas, exigir "
                "MFA y rotar credenciales potencialmente comprometidas."
            ),
            source_ip=source_ip,
            alert_dispatched=bool(
                notification.get("telegram") or notification.get("gmail")
            ),
        )
        return JsonResponse(
            {
                "detail": "Demasiados intentos fallidos: IP bloqueada.",
                "decision": TelemetryLog.Decision.BLOCK_AND_REVOKE,
                "risk_score": 97.0,
                "banned_ip": source_ip,
                "spoken_reply": (
                    "He detectado un ataque de fuerza bruta. La dirección IP "
                    f"{source_ip} fue bloqueada y las sesiones revocadas."
                ),
            },
            status=403,
        )

    if failures >= LOGIN_SIM_THROTTLE_THRESHOLD:
        return JsonResponse(
            {
                "detail": "Demasiados intentos fallidos. Inténtalo más tarde.",
                "decision": TelemetryLog.Decision.REQUIRE_MFA,
                "spoken_reply": (
                    "Demasiados intentos fallidos. Espera un minuto antes de "
                    "volver a intentarlo."
                ),
            },
            status=429,
        )

    return JsonResponse(
        {
            "detail": "Credenciales inválidas.",
            "decision": TelemetryLog.Decision.ALLOW,
            "spoken_reply": "Credenciales inválidas. Acceso denegado.",
        },
        status=401,
    )


@router.post("/webhooks/keycloak", include_in_schema=False)
async def keycloak_webhook(request: HttpRequest) -> HttpResponse:
    """Webhook de eventos de Keycloak protegido por el WAF heurístico.

    Inspecciona el JSON recibido (incluidos campos anidados) y, si detecta
    una firma de ataque, bloquea la IP, persiste telemetría y un hallazgo
    crítico, notifica al desarrollador y responde HTTP 403 con
    ``spoken_reply``. En caso contrario confirma la recepción con HTTP 200.
    """
    try:
        payload = json.loads(request.body or b"{}")
    except (TypeError, ValueError):
        return JsonResponse(
            {"detail": "Payload JSON inválido."},
            status=400,
        )

    if not isinstance(payload, dict):
        payload = {"payload": payload}

    blocked = await _waf_block_if_attack(
        request,
        payload,
        event_type=TelemetryLog.EventType.LOGIN,
        channel="keycloak-webhook",
    )
    if blocked is not None:
        return blocked

    return JsonResponse({"status": "received"})


__all__ = ["router"]
