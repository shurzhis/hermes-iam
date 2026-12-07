"""
Notificaciones y enriquecimiento de red para Hermes-IAM.

- ``geolocate_ip``: resuelve país/ciudad/ISP de una IP (LAN para rangos
  privados, ``ip-api.com`` para públicas).
- ``notify_developer``: alerta al desarrollador por Telegram y/o Gmail,
  con fallback seguro a log local si no hay credenciales o falla el envío.

Ninguna función propaga excepciones de red/credenciales: el flujo del motor
de evaluación nunca debe romperse por un fallo de notificación.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import smtplib
from email.message import EmailMessage

import httpx
from dotenv import load_dotenv

load_dotenv()

logger = logging.getLogger(__name__)

#: Respuesta de geolocalización para rangos privados / loopback.
_PRIVATE_GEO = {
    "country": "LAN",
    "city": "Intranet",
    "isp": "Private",
    "lat": 0.0,
    "lon": 0.0,
}

#: Respuesta de fallback cuando la geolocalización no puede resolverse.
_UNKNOWN_GEO = {
    "country": "Unknown",
    "city": "Unknown",
    "isp": "Unknown",
    "lat": 0.0,
    "lon": 0.0,
}

#: Endpoint público de geolocalización por IP (incluye coordenadas).
_IP_API_URL = (
    "http://ip-api.com/json/{ip}?fields=status,country,city,isp,lat,lon"
)

#: Timeout (segundos) de la consulta de geolocalización.
_GEO_TIMEOUT = 1.5

#: Red de documentación usada para simular ubicaciones en pruebas/demos.
_SIMULATED_NETWORK = ipaddress.ip_network("203.0.113.0/24")

#: Ubicaciones simuladas dentro de ``203.0.113.0/24`` (por último octeto).
_SIMULATED_OCTETS = {
    66: {"country": "Japan", "city": "Tokyo", "isp": "Simulated ISP"},
    10: {"country": "Russia", "city": "Moscow", "isp": "Simulated ISP"},
}

#: Coordenadas conocidas por ``(país, ciudad)`` en minúsculas.
_COORDS_BY_CITY = {
    ("japan", "tokyo"): (35.6762, 139.6503),
    ("russia", "moscow"): (55.7558, 37.6173),
}

#: Coordenadas de respaldo por país cuando no se conoce la ciudad.
_COORDS_BY_COUNTRY = {
    "japan": (36.2048, 138.2529),
    "russia": (61.5240, 105.3188),
}


def coords_for_location(country: str, city: str) -> tuple[float, float]:
    """Devuelve ``(lat, lon)`` para un país/ciudad conocidos.

    Si no hay coincidencia por ciudad se intenta por país; como último
    recurso devuelve ``(0.0, 0.0)`` para no romper la respuesta de la API.
    """

    normalized_city = (city or "").strip().lower()
    normalized_country = (country or "").strip().lower()

    coords = _COORDS_BY_CITY.get((normalized_country, normalized_city))
    if coords is None:
        coords = _COORDS_BY_COUNTRY.get(normalized_country)
    if coords is None:
        return (0.0, 0.0)
    return coords


def _simulated_geo(address: ipaddress.IPv4Address | ipaddress.IPv6Address):
    """Ubicación simulada para ``203.0.113.0/24`` o ``None`` si no aplica."""

    if not isinstance(address, ipaddress.IPv4Address):
        return None
    if address not in _SIMULATED_NETWORK:
        return None

    location = _SIMULATED_OCTETS.get(int(str(address).rsplit(".", 1)[-1]))
    if location is None:
        return None

    lat, lon = coords_for_location(location["country"], location["city"])
    return {**location, "lat": lat, "lon": lon}


def geolocate_ip(ip: str) -> dict:
    """
    Devuelve ``{"country", "city", "isp", "lat", "lon"}`` para la IP.

    - IPs de ``203.0.113.0/24`` -> ubicación simulada con coordenadas.
    - IPs privadas, loopback, link-local o no parseables -> ``LAN``.
    - IPs públicas -> ``ip-api.com`` (timeout 1.5 s), con ``lat``/``lon``.
    - Cualquier error o ``status != "success"`` -> ``"Unknown"``.
    """

    try:
        address = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return dict(_UNKNOWN_GEO)

    simulated = _simulated_geo(address)
    if simulated is not None:
        return simulated

    if (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_reserved
        or address.is_multicast
        or address.is_unspecified
    ):
        return dict(_PRIVATE_GEO)

    try:
        response = httpx.get(_IP_API_URL.format(ip=address), timeout=_GEO_TIMEOUT)
        response.raise_for_status()
        data = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        logger.warning("geolocate_ip(%s) falló: %s", ip, exc)
        return dict(_UNKNOWN_GEO)

    if data.get("status") != "success":
        return dict(_UNKNOWN_GEO)

    country = data.get("country") or "Unknown"
    city = data.get("city") or "Unknown"
    lat, lon = data.get("lat"), data.get("lon")
    if lat is None or lon is None:
        lat, lon = coords_for_location(country, city)

    return {
        "country": country,
        "city": city,
        "isp": data.get("isp") or "Unknown",
        "lat": float(lat),
        "lon": float(lon),
    }


def _send_telegram(subject: str, message: str) -> bool:
    """Envía la alerta por Telegram. Devuelve ``True`` si se envió."""

    token = os.getenv("TELEGRAM_BOT_TOKEN")
    chat_id = os.getenv("TELEGRAM_CHAT_ID")
    if not token or not chat_id:
        return False

    text = f"{subject}\n\n{message}"
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    try:
        response = httpx.post(
            url,
            json={"chat_id": chat_id, "text": text},
            timeout=5.0,
        )
        response.raise_for_status()
        return True
    except (httpx.HTTPError, ValueError) as exc:
        logger.warning("Telegram no disponible: %s", exc)
        return False


def _send_gmail(subject: str, message: str) -> bool:
    """Envía la alerta por Gmail (SMTP_SSL). Devuelve ``True`` si se envió."""

    gmail_user = os.getenv("GMAIL_USER")
    gmail_password = os.getenv("GMAIL_APP_PASSWORD")
    recipient = os.getenv("DEV_ALERT_EMAIL") or gmail_user
    if not gmail_user or not gmail_password or not recipient:
        return False

    email = EmailMessage()
    email["Subject"] = subject
    email["From"] = gmail_user
    email["To"] = recipient
    email.set_content(message)

    try:
        with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=10) as smtp:
            smtp.login(gmail_user, gmail_password)
            smtp.send_message(email)
        return True
    except (smtplib.SMTPException, OSError) as exc:
        logger.warning("Gmail no disponible: %s", exc)
        return False


def notify_developer(subject: str, message: str) -> dict:
    """
    Alerta al desarrollador por los canales configurados.

    Intenta Telegram y Gmail (cualquiera de los dos activo basta). Si ninguno
    está configurado o todos fallan, registra la alerta en el log local como
    fallback seguro. Nunca lanza excepciones.

    Retorna ``{"telegram": bool, "gmail": bool, "logged": bool}``.
    """

    telegram_sent = _send_telegram(subject, message)
    gmail_sent = _send_gmail(subject, message)

    logged = False
    if not telegram_sent and not gmail_sent:
        logger.warning("ALERTA [%s] %s", subject, message)
        logged = True

    return {"telegram": telegram_sent, "gmail": gmail_sent, "logged": logged}
