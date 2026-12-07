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
import base64
import hashlib
import hmac
import json
import logging
import secrets
import time

from django.conf import settings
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
from iam.schemas import ChallengeOut, LoginIn, LoginOut, MFAVerifyIn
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

#: Vida útil del código MFA de un solo uso (segundos).
MFA_OTP_TTL_SECONDS = 300
#: Intentos fallidos permitidos por código MFA antes de invalidarlo.
MFA_MAX_ATTEMPTS = 5
_MFA_OTP_CACHE_KEY = "mfa_otp:{username}"
_MFA_ATTEMPTS_CACHE_KEY = "mfa_attempts:{username}"


def _mfa_otp_key(username: str) -> str:
    return _MFA_OTP_CACHE_KEY.format(username=username.lower())


def _mfa_attempts_key(username: str) -> str:
    return _MFA_ATTEMPTS_CACHE_KEY.format(username=username.lower())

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
            "geolocation": geo,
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
            f"{channel}: {attack['matched_snippet']!r}. "
            f"Geolocalización: {geo['country']}/{geo['city']} ({geo['isp']})."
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


#: Dificultad PoW en condiciones normales (bits hexadecimales a cero).
_POW_DIFFICULTY_NORMAL = 4
#: Dificultad PoW cuando se detecta abuso (modo Under Attack).
_POW_DIFFICULTY_UNDER_ATTACK = 6
#: Contador global de retos emitidos en una ventana de 60 s.
_POW_GLOBAL_RATE_CACHE_KEY = "pow_global_rate_60s"
#: Umbral de retos/minuto a partir del cual se sube la dificultad.
_POW_GLOBAL_RATE_THRESHOLD = 20
#: Ventana para contar fallos de login recientes por IP.
_POW_RECENT_FAILURES_WINDOW = timedelta(minutes=5)
#: Fallos recientes por IP que activan la dificultad máxima.
_POW_RECENT_FAILURES_THRESHOLD = 2
#: Firmas de User-Agent típicas de clientes headless/CLI.
_POW_SUSPICIOUS_USER_AGENTS = (
    "curl",
    "python",
    "httpx",
    "aiohttp",
    "headless",
    "playwright",
    "selenium",
)
#: Vida útil del reto firmado (segundos).
_POW_CHALLENGE_TTL_SECONDS = 60
#: TTL de la marca anti-replay (algo mayor que el TTL del reto).
_POW_USED_TIMEOUT_SECONDS = 65
#: TTL de la ventana de deduplicación de alertas Under Attack.
_POW_ALERT_TIMEOUT_SECONDS = 300


async def _compute_pow_difficulty(request: HttpRequest) -> tuple[int, list[str]]:
    """
    Calcula la dificultad del Proof-of-Work y los motivos de endurecimiento.

    Sube a dificultad 6 (modo Under Attack) cuando el rate global supera el
    umbral, la IP está en ``BannedIP``, acumula fallos recientes de login o
    presenta un ``User-Agent`` vacío/headless. En caso normal devuelve 4.
    """
    cache.add(_POW_GLOBAL_RATE_CACHE_KEY, 0, timeout=60)
    try:
        rate = int(cache.incr(_POW_GLOBAL_RATE_CACHE_KEY))
    except ValueError:
        cache.set(_POW_GLOBAL_RATE_CACHE_KEY, 1, timeout=60)
        rate = 1

    reasons: list[str] = []
    source_ip = get_client_ip(request)

    if rate > _POW_GLOBAL_RATE_THRESHOLD:
        reasons.append("global_rate_exceeded")

    if source_ip and await is_ip_banned(source_ip):
        reasons.append("ip_banned")

    if source_ip:
        cutoff = timezone.now() - _POW_RECENT_FAILURES_WINDOW
        try:
            failures = await TelemetryLog.objects.filter(
                event_type=TelemetryLog.EventType.LOGIN,
                payload__success=False,
                source_ip=source_ip,
                timestamp__gte=cutoff,
            ).acount()
        except Exception:
            logger.warning(
                "No se pudieron contar los fallos recientes para el PoW.",
                exc_info=True,
            )
            failures = 0
        if failures >= _POW_RECENT_FAILURES_THRESHOLD:
            reasons.append("recent_login_failures")

    user_agent = request.headers.get("User-Agent", "")
    if not user_agent.strip():
        reasons.append("missing_user_agent")
    else:
        lowered_ua = user_agent.lower()
        if any(signature in lowered_ua for signature in _POW_SUSPICIOUS_USER_AGENTS):
            reasons.append("suspicious_user_agent")

    if reasons:
        return _POW_DIFFICULTY_UNDER_ATTACK, reasons
    return _POW_DIFFICULTY_NORMAL, []


def _challenge_rejection() -> JsonResponse:
    """Respuesta HTTP 403 uniforme ante un PoW ausente, inválido o reutilizado."""
    return JsonResponse(
        {
            "detail": "Desafío anti-bot inválido o expirado.",
            "decision": DECISION_BLOCK_AND_REVOKE,
            "risk_score": 85.0,
        },
        status=403,
    )


def _validate_pow(
    challenge_token: str | None,
    challenge_solution: str | int | None,
) -> JsonResponse | None:
    """
    Valida el reto Proof-of-Work presentado en ``POST /login``.

    Comprueba firma HMAC, expiración, anti-replay y que el SHA-256 de
    ``"{token}:{solution}"`` tenga ``difficulty`` ceros iniciales. Devuelve
    ``None`` si es válido o la respuesta HTTP 403 si falla.
    """
    if not challenge_token or challenge_solution is None or challenge_solution == "":
        return _challenge_rejection()

    payload_b64, separator, signature = challenge_token.rpartition(".")
    if not separator or not payload_b64 or not signature:
        return _challenge_rejection()

    expected_signature = hmac.new(
        settings.SECRET_KEY.encode(),
        payload_b64.encode(),
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(expected_signature, signature):
        return _challenge_rejection()

    try:
        padding = "=" * (-len(payload_b64) % 4)
        decoded = base64.urlsafe_b64decode(payload_b64 + padding)
        challenge = json.loads(decoded)
        expires_at = int(challenge["exp"])
        difficulty = int(challenge["difficulty"])
    except (KeyError, TypeError, ValueError):
        return _challenge_rejection()

    if expires_at < time.time() or difficulty <= 0:
        return _challenge_rejection()

    token_hash = hashlib.sha256(challenge_token.encode()).hexdigest()
    if not cache.add(
        f"pow_used:{token_hash}", 1, timeout=_POW_USED_TIMEOUT_SECONDS
    ):
        # El reto ya se consumió: replay.
        return _challenge_rejection()

    digest = hashlib.sha256(
        f"{challenge_token}:{challenge_solution}".encode()
    ).hexdigest()
    if not digest.startswith("0" * difficulty):
        return _challenge_rejection()

    return None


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


@router.get(
    "/auth/challenge",
    response=ChallengeOut,
    summary="Emite un desafío Proof-of-Work anti-bot",
    description=(
        "Genera un reto firmado (HMAC-SHA256) con dificultad 4 en condiciones "
        "normales o 6 en modo Under Attack (rate global, IP baneada, fallos "
        "recientes o User-Agent headless/CLI)."
    ),
)
async def auth_challenge(request: HttpRequest) -> ChallengeOut:
    difficulty, reasons = await _compute_pow_difficulty(request)

    payload = {
        "nonce": secrets.token_hex(16),
        "exp": int(time.time()) + _POW_CHALLENGE_TTL_SECONDS,
        "difficulty": difficulty,
    }
    payload_json = json.dumps(payload, separators=(",", ":")).encode()
    payload_b64 = base64.urlsafe_b64encode(payload_json).decode()
    signature = hmac.new(
        settings.SECRET_KEY.encode(),
        payload_b64.encode(),
        hashlib.sha256,
    ).hexdigest()
    challenge_token = f"{payload_b64}.{signature}"

    if difficulty == _POW_DIFFICULTY_UNDER_ATTACK and cache.add(
        f"pow_alert:{':'.join(reasons)}",
        1,
        timeout=_POW_ALERT_TIMEOUT_SECONDS,
    ):
        source_ip = get_client_ip(request)
        user_agent = request.headers.get("User-Agent", "")[:512]
        await TelemetryLog.objects.acreate(
            event_type=TelemetryLog.EventType.LOGIN,
            payload={
                "channel": "auth-challenge",
                "difficulty": difficulty,
                "reasons": reasons,
                "source_ip": source_ip,
            },
            source_ip=source_ip,
            user_agent=user_agent,
            risk_score=75.0,
            decision=TelemetryLog.Decision.REQUIRE_MFA,
            attack_detected=True,
        )
        await asyncio.to_thread(
            notify_developer,
            "Hermes-IAM: Modo Under Attack activado (PoW dificultad 6)",
            (
                f"IP {source_ip or 'desconocida'} "
                f"User-Agent: {user_agent!r}. "
                f"Motivos: {':'.join(reasons)}. "
                "Decisión: REQUIRE_MFA (PoW dificultad 6)."
            ),
        )

    return ChallengeOut(challenge_token=challenge_token, difficulty=difficulty)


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

    blocked = await _waf_block_if_attack(
        request,
        {
            "username": credentials.username,
            "password": credentials.password,
            "HTTP_USER_AGENT": request.META.get("HTTP_USER_AGENT", ""),
        },
        event_type=TelemetryLog.EventType.LOGIN,
        channel="login",
    )
    if blocked is not None:
        return blocked

    # Proof-of-Work obligatorio: sin reto válido no se evalúan credenciales.
    pow_rejection = _validate_pow(
        credentials.challenge_token,
        credentials.challenge_solution,
    )
    if pow_rejection is not None:
        return pow_rejection

    user = await User.objects.filter(username=credentials.username).afirst()

    if user is not None and not user.is_active:
        # Cuenta ya revocada por un BLOCK_AND_REVOKE previo (política del motor).
        return JsonResponse(
            {"detail": "Cuenta desactivada por política de seguridad."},
            status=403,
        )

    password_ok = bool(user and await user.acheck_password(credentials.password))

    # Geolocalización del origen: se resuelve una sola vez por intento y se
    # reutiliza en la telemetría de anomalías, en el payload del motor
    # (Telegram/Gmail + SecurityFinding) y en el mensaje MFA.
    geo = geolocate_ip(source_ip)

    if not password_ok:
        # Registra el intento fallido (sin contraseña) para el conteo por IP/usuario.
        await TelemetryLog.objects.acreate(
            event_type=TelemetryLog.EventType.LOGIN,
            payload={
                "username": credentials.username,
                "success": False,
                "source_ip": source_ip,
                "channel": "login",
                "geolocation": geo,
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
        "geolocation": geo,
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
        otp_code = f"{secrets.randbelow(1_000_000):06d}"
        cache.set(
            _mfa_otp_key(user.username),
            otp_code,
            timeout=MFA_OTP_TTL_SECONDS,
        )
        cache.set(
            _mfa_attempts_key(user.username),
            0,
            timeout=MFA_OTP_TTL_SECONDS,
        )
        await asyncio.to_thread(
            notify_developer,
            "Hermes-IAM: Código MFA de acceso",
            (
                "Tu código de verificación de un solo uso es: "
                f"{otp_code} (expira en 5 min).\n"
                f"Origen: {source_ip} · {geo['city']}, {geo['country']} "
                f"({geo['isp']})"
            ),
        )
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


@router.post(
    "/mfa/verify",
    response=LoginOut,
    summary="Verifica el segundo factor (MFA) emitido en POST /login",
    description=(
        "Valida el código OTP de 6 dígitos (máximo 5 intentos), recalcula el "
        "baseline de comportamiento para autorizar el nuevo dispositivo/IP y "
        "devuelve un JWT. 401 si el código es inválido o expiró."
    ),
)
async def mfa_verify(request: HttpRequest, data: MFAVerifyIn) -> HttpResponse:
    source_ip = client_ip(request)
    user_agent = request.headers.get("User-Agent", "")

    user = await User.objects.filter(username=data.username).afirst()
    if user is None or not user.is_active:
        return JsonResponse(
            {"detail": "Credenciales inválidas o cuenta inactiva."},
            status=401,
        )

    otp_key = _mfa_otp_key(user.username)
    attempts_key = _mfa_attempts_key(user.username)

    attempts = cache.get(attempts_key, 0) or 0
    if attempts >= MFA_MAX_ATTEMPTS:
        cache.delete(otp_key)
        cache.delete(attempts_key)
        return JsonResponse(
            {"detail": "Demasiados intentos MFA. Solicita un nuevo código."},
            status=401,
        )

    expected_code = cache.get(otp_key)
    if not expected_code or not hmac.compare_digest(str(expected_code), data.code):
        try:
            attempts = int(cache.incr(attempts_key))
        except ValueError:
            cache.set(attempts_key, 1, timeout=MFA_OTP_TTL_SECONDS)
            attempts = 1
        if attempts >= MFA_MAX_ATTEMPTS:
            cache.delete(otp_key)
            cache.delete(attempts_key)
        return JsonResponse(
            {"detail": "Código MFA inválido o expirado."},
            status=401,
        )

    cache.delete(otp_key)
    cache.delete(attempts_key)

    embedding = build_user_embedding(
        {
            "source_ip": source_ip,
            "user_agent": user_agent,
            "timestamp": timezone.now().isoformat(),
        }
    )
    if embedding is not None:
        user.behavior_embedding = embedding
        await user.asave(update_fields=["behavior_embedding"])

    token = create_access_token(user)
    return LoginOut(
        access_token=token,
        token_type=TOKEN_TYPE,
        expires_in=TOKEN_TTL_SECONDS,
        decision=DECISION_ALLOW,
        risk_score=10.0,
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
