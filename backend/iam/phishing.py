"""
Detección de phishing y enriquecimiento con VirusTotal para Hermes-IAM.

Funciones principales:
- ``check_url_virustotal`` / ``check_hash_virustotal``: consultan la API v3
  de VirusTotal (timeout 4 s) y aplican heurísticas locales cuando no hay
  clave, el recurso no existe o la API falla.
- ``analyze_email_phishing``: analiza un correo (URLs, hashes, adjuntos y
  spoofing From/Reply-To) y alerta al desarrollador si hay riesgo.
- ``scan_gmail_inbox``: lee correos UNSEEN por IMAP y los evalúa.

Ninguna función propaga excepciones de red/credenciales: el flujo del motor
de evaluación nunca debe romperse por un fallo de análisis o notificación.
"""

from __future__ import annotations

import base64
import email
import hashlib
import html
import imaplib
import ipaddress
import logging
import os
import re
import unicodedata
from email.header import decode_header
from email.utils import parseaddr
from urllib.parse import urlparse

import httpx

from .notifier import notify_developer

logger = logging.getLogger(__name__)

#: Timeout (segundos) de las consultas a VirusTotal.
_VT_TIMEOUT = 4.0

#: Base de la API v3 de VirusTotal.
_VT_BASE = "https://www.virustotal.com/api/v3"

#: Veredictos de riesgo usados en los dictámenes.
RISK_DANGEROUS = "PELIGROSO"
RISK_POSSIBLE = "POSIBLE_MALICIOSO"
RISK_SUSPICIOUS = "SOSPECHOSO"
RISK_PHISHING = "PHISHING"
RISK_CLEAN = "LIMPIO"

#: Umbrales del dictamen global de phishing.
SUSPICIOUS_SCORE = 40
PHISHING_SCORE = 75

#: Clasificación resumida del dictamen (resumen para clientes/telemetría).
CLASSIFICATION_GOOD = "BUENO"
CLASSIFICATION_BAD = "MALO"

#: TLDs usados con frecuencia en campañas de phishing.
_RISKY_TLDS = (".xyz", ".tk", ".top")

#: Dominios reservados/de prueba que nunca deberían enviar correo real.
_RESERVED_DOMAINS = (
    "example.com",
    "example.net",
    "example.org",
    "localhost",
)

#: Palabras clave típicas de robo de credenciales en rutas de URL.
_CREDENTIAL_PATH_KEYWORDS = (
    "login",
    "verify",
    "auth",
    "account",
    "secure",
    "update",
    "signin",
    "banking",
)

#: Extensiones ejecutables/riesgosas.
_RISKY_EXTENSIONS = (".exe", ".ps1", ".vbs", ".bat", ".iso")

#: Pesos de las heurísticas locales (fallback de VirusTotal).
_WEIGHT_TLD = 55
_WEIGHT_PUNYCODE = 45
_WEIGHT_IP_LITERAL = 50
_WEIGHT_DOUBLE_EXTENSION = 60
_WEIGHT_RISKY_EXTENSION = 60
_WEIGHT_NO_TLS = 20
_WEIGHT_SUBDOMAIN = 15
_WEIGHT_CREDENTIAL_PATH = 30
_WEIGHT_RESERVED_DOMAIN = 40
_WEIGHT_HTTP_COMBO = 10

#: Pesos de las señales de ingeniería social en asunto/cuerpo.
_WEIGHT_CONTENT_URGENCY = 18
_WEIGHT_CONTENT_CREDENTIAL = 20
_WEIGHT_CONTENT_COMBO = 45
_WEIGHT_CONTENT_SUBJECT = 10
_MAX_CONTENT_URGENCY = 36
_MAX_CONTENT_CREDENTIAL = 40

#: Patrones de hashes MD5/SHA1/SHA256.
_HASH_PATTERNS = (
    ("sha256", re.compile(r"\b[a-fA-F0-9]{64}\b")),
    ("sha1", re.compile(r"\b[a-fA-F0-9]{40}\b")),
    ("md5", re.compile(r"\b[a-fA-F0-9]{32}\b")),
)

#: Extracción de URLs en texto plano (incluye defanging ``hxxp``).
_URL_RE = re.compile(r"(?:https?://|hxxps?://)[^\s<>\"'()\[\]{}]+", re.IGNORECASE)

#: Detección de direcciones dentro del nombre visible del remitente.
_EMAIL_IN_NAME_RE = re.compile(r"[^@\s<>]+@[^@\s<>]+\.[A-Za-z0-9-]+")

#: Etiquetas HTML para obtener texto plano de un correo.
_HTML_TAG_RE = re.compile(r"<[^>]+>")

#: Validación de un valor hexadecimal que parezca hash.
_HASH_VALUE_RE = re.compile(r"^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$")

#: Señales de urgencia/amenaza de suspensión o bloqueo (texto normalizado).
_URGENCY_SIGNALS = (
    "urgente",
    "urgent",
    "urgency",
    "inmediat",
    "immediately",
    "ultimo aviso",
    "last warning",
    "final notice",
    "24 horas",
    "48 horas",
    "24 hours",
    "48 hours",
    "suspend",
    "suspension",
    "suspendida",
    "suspendido",
    "bloque",
    "blocked",
    "blocking",
    "desactiv",
    "deactivat",
    "expira",
    "expire",
    "expiring",
    "cerrar sesion",
    "cierre de sesion",
    "restringid",
    "restricted",
    "limited",
)

#: Señales de petición de contraseña, código MFA o verificación de acceso.
_CREDENTIAL_SIGNALS = (
    "contrasena",
    "password",
    "passwd",
    "codigo mfa",
    "mfa",
    "otp",
    "2fa",
    "two-factor",
    "two factor",
    "codigo de verificacion",
    "verification code",
    "verifica tu acceso",
    "verify your access",
    "verifica tu cuenta",
    "verify your account",
    "confirma tu identidad",
    "confirm your identity",
    "inicia sesion",
    "sign in",
    "log in",
    "login",
    "actualiza tus datos",
    "actualiza tu cuenta",
    "update your account",
    "update your information",
    "ingresa tu",
    "introduce tu",
    "enter your password",
)


# ---------------------------------------------------------------------------
# Utilidades de dictamen
# ---------------------------------------------------------------------------


def _build_result(
    indicator: str,
    indicator_type: str,
    verdict: str,
    risk_score: int,
    source: str,
    reasons: list[str] | None = None,
    stats: dict | None = None,
    notes: list[str] | None = None,
) -> dict:
    """Construye un dictamen homogéneo para URLs, hashes y spoofing."""

    return {
        "indicator": indicator or "",
        "type": indicator_type,
        "verdict": verdict,
        "risk_score": int(risk_score),
        "source": source,
        "reasons": list(reasons or []),
        "stats": dict(stats or {}),
        "notes": list(notes or []),
    }


def _with_note(result: dict, note: str) -> dict:
    """Añade una nota de fallback al dictamen sin perder las existentes."""

    result.setdefault("notes", []).append(note)
    return result


def _verdict_from_score(score: int) -> str:
    """Traduce una puntuación heurística al dictamen de phishing.

    ``LIMPIO`` por debajo de 40, ``SOSPECHOSO`` entre 40 y 74 y ``PHISHING``
    a partir de 75.
    """

    if score >= PHISHING_SCORE:
        return RISK_PHISHING
    if score >= SUSPICIOUS_SCORE:
        return RISK_SUSPICIOUS
    return RISK_CLEAN


# ---------------------------------------------------------------------------
# Heurísticas locales (fallback)
# ---------------------------------------------------------------------------


def _url_host(url: str) -> str:
    """Extrae el hostname de una URL, admitiendo URLs sin esquema."""

    candidate = url if "://" in url else f"//{url}"
    try:
        parsed = urlparse(candidate)
    except ValueError:
        return ""
    return (parsed.hostname or "").strip().lower().strip(".")


def _url_basename(url: str) -> str:
    """Devuelve el nombre de fichero de la ruta de una URL."""

    candidate = url if "://" in url else f"//{url}"
    try:
        path = urlparse(candidate).path
    except ValueError:
        path = ""
    return path.rsplit("/", 1)[-1]


def _is_ip_literal(host: str) -> bool:
    """Comprueba si el host es una dirección IP literal."""

    try:
        ipaddress.ip_address((host or "").strip("[]"))
        return True
    except (ValueError, TypeError):
        return False


def _has_risky_tld(host: str) -> bool:
    """Comprueba si el host termina en un TLD de alto riesgo."""

    host = (host or "").lower().strip(".")
    return any(host.endswith(tld) for tld in _RISKY_TLDS)


def _has_reserved_domain(host: str) -> bool:
    """Comprueba si el host pertenece a dominios reservados/de prueba."""

    host = (host or "").lower().strip(".")
    return any(
        host == domain or host.endswith(f".{domain}")
        for domain in _RESERVED_DOMAINS
    )


def _url_scheme(url: str) -> str:
    """Devuelve el esquema de la URL en minúsculas (``http``/``https``)."""

    candidate = url if "://" in url else f"//{url}"
    try:
        return (urlparse(candidate).scheme or "").lower()
    except ValueError:
        return ""


def _url_path(url: str) -> str:
    """Devuelve ruta y query de la URL para inspeccionar palabras clave."""

    candidate = url if "://" in url else f"//{url}"
    try:
        parsed = urlparse(candidate)
    except ValueError:
        return ""
    path = parsed.path or ""
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return path


def _credential_path_keywords(url: str) -> list[str]:
    """Devuelve las palabras clave de credenciales halladas en la ruta."""

    path = _url_path(url).lower()
    if not path:
        return []
    return [kw for kw in _CREDENTIAL_PATH_KEYWORDS if kw in path]


def _has_deep_subdomain(host: str) -> bool:
    """Detecta subdominios, ignorando un ``www.`` simple."""

    host = (host or "").lower().strip(".")
    if not host or _is_ip_literal(host):
        return False
    stripped = host[4:] if host.startswith("www.") else host
    return stripped.count(".") >= 2


def _has_risky_extension(name: str) -> bool:
    """Comprueba si el nombre termina en una extensión ejecutable."""

    name = (name or "").lower()
    return any(name.endswith(ext) for ext in _RISKY_EXTENSIONS)


def _has_double_extension(name: str) -> bool:
    """Detecta nombres como ``factura.pdf.exe`` (doble extensión)."""

    parts = [part for part in (name or "").lower().strip(".").split(".") if part]
    return len(parts) >= 3 and parts[-1] in _RISKY_EXTENSIONS


def _heuristic_url(url: str) -> dict:
    """Evalúa una URL con reglas locales cuando VirusTotal no está disponible.

    Combina señales de transporte (``http://`` sin TLS), de suplantación
    (dominios reservados, TLDs de riesgo, punycode, subdominios) y de robo de
    credenciales en la ruta. Una URL sin TLS que además muestre señales de
    suplantación recibe un peso adicional.
    """

    reasons: list[str] = []
    score = 0
    host = _url_host(url)
    no_tls = _url_scheme(url) == "http"
    reserved = _has_reserved_domain(host) if host else False
    risky_tld = _has_risky_tld(host) if host else False

    if no_tls:
        reasons.append("sin TLS (http://)")
        score += _WEIGHT_NO_TLS

    if host:
        if _is_ip_literal(host):
            reasons.append("IP literal como host")
            score += _WEIGHT_IP_LITERAL
        if "xn--" in host:
            reasons.append("dominio punycode (xn--)")
            score += _WEIGHT_PUNYCODE
        if risky_tld:
            reasons.append("TLD de alto riesgo (.xyz/.tk/.top)")
            score += _WEIGHT_TLD
        if reserved:
            reasons.append("dominio reservado/de prueba")
            score += _WEIGHT_RESERVED_DOMAIN
        if _has_deep_subdomain(host):
            reasons.append("uso de subdominios")
            score += _WEIGHT_SUBDOMAIN

    credential_keywords = _credential_path_keywords(url)
    if credential_keywords:
        reasons.append(
            "ruta con palabras clave de credenciales ("
            + ", ".join(credential_keywords)
            + ")"
        )
        score += _WEIGHT_CREDENTIAL_PATH

    # Combinar señales de transporte, suplantación y robo de credenciales
    # refuerza la heurística frente a enlaces que aislados parecerían benignos.
    if (no_tls and (credential_keywords or reserved or risky_tld)) or (
        credential_keywords and (reserved or risky_tld)
    ):
        reasons.append(
            "combinación de señales de phishing (TLS/dominio/credenciales)"
        )
        score += _WEIGHT_HTTP_COMBO

    basename = _url_basename(url)
    if _has_double_extension(basename):
        reasons.append("doble extensión en el recurso")
        score += _WEIGHT_DOUBLE_EXTENSION
    if _has_risky_extension(basename):
        reasons.append("extensión ejecutable en el recurso")
        score += _WEIGHT_RISKY_EXTENSION

    score = min(score, 95)
    return _build_result(
        url,
        "url",
        _verdict_from_score(score),
        score,
        "heuristic",
        reasons=reasons,
    )


def _heuristic_file(sha256: str, filename: str = "") -> dict:
    """Evalúa un hash usando solo el nombre del adjunto como señal local."""

    reasons: list[str] = []
    score = 0
    basename = (filename or "").replace("\\", "/").rsplit("/", 1)[-1]

    if _has_double_extension(basename):
        reasons.append("doble extensión en el nombre del adjunto")
        score += _WEIGHT_DOUBLE_EXTENSION
    if _has_risky_extension(basename):
        reasons.append("extensión ejecutable en el adjunto")
        score += _WEIGHT_RISKY_EXTENSION

    score = min(score, 95)
    return _build_result(
        sha256,
        "hash",
        _verdict_from_score(score),
        score,
        "heuristic",
        reasons=reasons,
    )


# ---------------------------------------------------------------------------
# VirusTotal
# ---------------------------------------------------------------------------


def _query_virustotal(
    path: str,
    indicator: str,
    indicator_type: str,
    heuristic: callable,
) -> dict:
    """Consulta VirusTotal y cae a la heurística ante cualquier problema."""

    api_key = os.getenv("VIRUSTOTAL_API_KEY")
    if not api_key:
        return _with_note(heuristic(), "sin VIRUSTOTAL_API_KEY")

    headers = {"x-apikey": api_key, "accept": "application/json"}
    try:
        response = httpx.get(
            f"{_VT_BASE}{path}",
            headers=headers,
            timeout=_VT_TIMEOUT,
        )
    except httpx.HTTPError as exc:
        logger.warning("VirusTotal no disponible para %s: %s", indicator, exc)
        return _with_note(heuristic(), f"error de red: {exc}")

    if response.status_code == 404:
        return _with_note(heuristic(), "no encontrado en VirusTotal")
    if response.status_code != 200:
        logger.warning(
            "VirusTotal HTTP %s para %s", response.status_code, indicator
        )
        return _with_note(heuristic(), f"VirusTotal HTTP {response.status_code}")

    try:
        stats = response.json()["data"]["attributes"]["last_analysis_stats"]
        malicious = int(stats.get("malicious") or 0)
        suspicious = int(stats.get("suspicious") or 0)
    except (KeyError, TypeError, ValueError) as exc:
        logger.warning(
            "Respuesta VirusTotal inválida para %s: %s", indicator, exc
        )
        return _with_note(heuristic(), f"respuesta VirusTotal inválida: {exc}")

    if malicious > 0:
        verdict, score = RISK_DANGEROUS, 97
    elif suspicious > 0:
        verdict, score = RISK_POSSIBLE, 78
    else:
        verdict, score = RISK_CLEAN, 0

    return _build_result(
        indicator,
        indicator_type,
        verdict,
        score,
        "virustotal",
        stats=stats,
    )


def check_url_virustotal(url: str) -> dict:
    """
    Consulta una URL en VirusTotal.

    La URL se codifica en base64 urlsafe sin padding y se consulta en
    ``GET /api/v3/urls/{id}``. Si VirusTotal reporta ``malicious > 0`` el
    veredicto es ``PELIGROSO`` (97); si solo hay ``suspicious > 0`` es
    ``POSIBLE_MALICIOSO`` (78). Ante 404, falta de clave o error de red se
    aplica la heurística local.
    """

    url = (url or "").strip()
    if not url:
        return _build_result("", "url", RISK_CLEAN, 0, "heuristic", ["URL vacía"])

    encoded = (
        base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
    )
    return _query_virustotal(
        f"/urls/{encoded}",
        indicator=url,
        indicator_type="url",
        heuristic=lambda: _heuristic_url(url),
    )


def check_hash_virustotal(sha256: str, filename: str = "") -> dict:
    """
    Consulta un hash en VirusTotal.

    Se usa ``GET /api/v3/files/{sha256}``; la API admite también MD5 y SHA1.
    Si hay detecciones maliciosas el veredicto es ``PELIGROSO`` (97); con
    detecciones sospechosas es ``POSIBLE_MALICIOSO`` (78). Ante 404, falta de
    clave o error de red se aplica la heurística local sobre ``filename``.
    """

    hash_value = (sha256 or "").strip()
    if not hash_value:
        return _build_result(
            "", "hash", RISK_CLEAN, 0, "heuristic", ["hash vacío"]
        )

    return _query_virustotal(
        f"/files/{hash_value}",
        indicator=hash_value,
        indicator_type="hash",
        heuristic=lambda: _heuristic_file(hash_value, filename),
    )


# ---------------------------------------------------------------------------
# Extracción de indicadores desde correos
# ---------------------------------------------------------------------------


def _normalize_url(url: str) -> str:
    """Desarma ``hxxp`` y elimina puntuación final pegada a la URL."""

    value = (url or "").strip()
    if value.lower().startswith("hxxp"):
        value = "http" + value[4:]
    return value.rstrip(".,;:!?)]}\"'")


def _extract_urls(text: str) -> list[str]:
    """Extrae URLs únicas del texto (incluye dominios con ``hxxp``)."""

    urls: list[str] = []
    seen: set[str] = set()
    for match in _URL_RE.findall(text or ""):
        url = _normalize_url(match)
        if url and url not in seen:
            seen.add(url)
            urls.append(url)
    return urls


def _extract_hashes(text: str) -> list[tuple[str, str]]:
    """Extrae hashes MD5/SHA1/SHA256 únicos del texto."""

    found: dict[str, str] = {}
    for algorithm, pattern in _HASH_PATTERNS:
        for match in pattern.findall(text or ""):
            found.setdefault(match.lower(), algorithm)
    return list(found.items())


def _decode_header(value: str) -> str:
    """Decodifica cabeceras MIME (From/Subject/Reply-To)."""

    if not value:
        return ""
    try:
        chunks = decode_header(str(value))
    except (LookupError, ValueError):
        return str(value)

    decoded: list[str] = []
    for chunk, charset in chunks:
        if isinstance(chunk, bytes):
            try:
                decoded.append(chunk.decode(charset or "utf-8", errors="replace"))
            except (LookupError, UnicodeDecodeError):
                decoded.append(chunk.decode("utf-8", errors="replace"))
        else:
            decoded.append(chunk)
    return "".join(decoded)


def _decode_payload(part) -> str:
    """Devuelve el contenido textual decodificado de una parte MIME."""

    try:
        payload = part.get_payload(decode=True)
    except (ValueError, TypeError):
        payload = None

    if payload is None:
        try:
            value = part.get_payload()
        except (ValueError, TypeError):
            value = ""
        return value if isinstance(value, str) else ""

    charset = part.get_content_charset() or "utf-8"
    try:
        return payload.decode(charset, errors="replace")
    except (LookupError, UnicodeDecodeError):
        return payload.decode("utf-8", errors="replace")


def _strip_html(value: str) -> str:
    """Convierte HTML simple en texto plano legible."""

    return html.unescape(_HTML_TAG_RE.sub(" ", value or "")).strip()


def _extract_body(msg) -> str:
    """Obtiene el cuerpo de texto preferentemente ``text/plain``."""

    if not msg.is_multipart():
        content = _decode_payload(msg)
        if msg.get_content_type() == "text/html":
            return _strip_html(content)
        return content

    plain_parts: list[str] = []
    html_parts: list[str] = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        disposition = str(part.get("Content-Disposition") or "").lower()
        if "attachment" in disposition or part.get_filename():
            continue
        content_type = part.get_content_type()
        if content_type == "text/plain":
            plain_parts.append(_decode_payload(part))
        elif content_type == "text/html":
            html_parts.append(_decode_payload(part))

    if plain_parts:
        return "\n".join(plain_parts)
    if html_parts:
        return _strip_html("\n".join(html_parts))
    return ""


def _extract_attachments(msg) -> list[dict]:
    """Hashea en memoria los adjuntos de un mensaje MIME."""

    attachments: list[dict] = []
    for part in msg.walk():
        filename = part.get_filename()
        if not filename:
            continue
        try:
            payload = part.get_payload(decode=True) or b""
        except (ValueError, TypeError):
            payload = b""
        attachments.append(
            {
                "filename": _decode_header(filename),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "size": len(payload),
            }
        )
    return attachments


def _looks_like_hash(value: str) -> bool:
    """Indica si un texto tiene forma de MD5/SHA1/SHA256."""

    return bool(_HASH_VALUE_RE.match((value or "").strip()))


def _normalize_attachment(attachment) -> tuple[str, str]:
    """Normaliza un adjunto a ``(filename, sha256)``."""

    filename = ""
    digest = ""

    if isinstance(attachment, dict):
        filename = str(
            attachment.get("filename") or attachment.get("name") or ""
        )
        digest = str(
            attachment.get("sha256") or attachment.get("hash") or ""
        )
    elif isinstance(attachment, (list, tuple)):
        if attachment:
            filename = str(attachment[0] or "")
        if len(attachment) > 1:
            digest = str(attachment[1] or "")
    elif isinstance(attachment, str):
        value = attachment.strip()
        if _looks_like_hash(value):
            digest = value
        else:
            filename = value

    return filename, digest.strip().lower()


# ---------------------------------------------------------------------------
# Spoofing From/Reply-To
# ---------------------------------------------------------------------------


def _analyze_spoofing(sender: str, reply_to: str) -> list[dict]:
    """Detecta discrepancias entre remitente, nombre visible y Reply-To."""

    findings: list[dict] = []
    name, sender_addr = parseaddr(str(sender or ""))
    _, reply_addr = parseaddr(str(reply_to or ""))
    sender_addr = (sender_addr or "").strip().lower()
    reply_addr = (reply_addr or "").strip().lower()

    if sender_addr and reply_addr:
        sender_domain = sender_addr.rsplit("@", 1)[-1]
        reply_domain = reply_addr.rsplit("@", 1)[-1]
        if sender_domain and reply_domain and sender_domain != reply_domain:
            findings.append(
                _build_result(
                    f"{sender_addr} -> {reply_addr}",
                    "spoofing",
                    RISK_POSSIBLE,
                    78,
                    "heuristic",
                    reasons=[
                        "Reply-To "
                        f"({reply_domain}) no coincide con el remitente "
                        f"({sender_domain})"
                    ],
                )
            )

    if sender_addr and name:
        for candidate in _EMAIL_IN_NAME_RE.findall(name):
            if candidate.strip().lower() != sender_addr:
                findings.append(
                    _build_result(
                        sender_addr,
                        "spoofing",
                        RISK_POSSIBLE,
                        78,
                        "heuristic",
                        reasons=[
                            "Nombre visible contiene otra dirección "
                            f"({candidate.strip()})"
                        ],
                    )
                )
                break

    return findings


# ---------------------------------------------------------------------------
# Ingeniería social en asunto/cuerpo
# ---------------------------------------------------------------------------


def _normalize_text(value: str) -> str:
    """Minúsculas y sin acentos para comparar señales de ingeniería social."""

    normalized = unicodedata.normalize("NFKD", str(value or ""))
    normalized = "".join(
        char for char in normalized if not unicodedata.combining(char)
    )
    return normalized.lower()


def _matched_signals(text: str, signals: tuple[str, ...]) -> list[str]:
    """Devuelve las señales presentes en el texto normalizado."""

    return [signal for signal in signals if signal in text]


def _analyze_social_engineering(subject: str, body: str) -> dict | None:
    """Puntúa urgencia/amenaza y petición de credenciales en el correo."""

    combined = _normalize_text(f"{subject or ''}\n{body or ''}")
    subject_text = _normalize_text(subject or "")

    urgency = _matched_signals(combined, _URGENCY_SIGNALS)
    credentials = _matched_signals(combined, _CREDENTIAL_SIGNALS)

    if not urgency and not credentials:
        return None

    reasons: list[str] = []
    score = 0

    if urgency:
        score += min(
            _WEIGHT_CONTENT_URGENCY * len(urgency),
            _MAX_CONTENT_URGENCY,
        )
        reasons.append(
            "urgencia/amenaza de suspensión: " + ", ".join(urgency[:6])
        )

    if credentials:
        score += min(
            _WEIGHT_CONTENT_CREDENTIAL * len(credentials),
            _MAX_CONTENT_CREDENTIAL,
        )
        reasons.append(
            "petición de contraseña/MFA/verificación: "
            + ", ".join(credentials[:6])
        )

    if urgency and credentials:
        score += _WEIGHT_CONTENT_COMBO
        reasons.append(
            "patrón de ingeniería social (urgencia + robo de credenciales)"
        )

    if subject_text and _matched_signals(
        subject_text, _URGENCY_SIGNALS + _CREDENTIAL_SIGNALS
    ):
        score += _WEIGHT_CONTENT_SUBJECT
        reasons.append("señales de phishing en el asunto")

    score = min(score, 95)
    return _build_result(
        subject or "(sin asunto)",
        "content",
        _verdict_from_score(score),
        score,
        "heuristic",
        reasons=reasons,
    )


# ---------------------------------------------------------------------------
# Análisis de correo y notificación
# ---------------------------------------------------------------------------


def _format_alert(
    sender: str,
    subject: str,
    body: str,
    reply_to: str,
    findings: list[dict],
    verdict: str,
    risk_score: int,
    urls: list[str] | None = None,
) -> tuple[str, str]:
    """Construye asunto y cuerpo de la alerta con el correo citado."""

    urls = urls or []
    lines = [
        f"Dictamen: {verdict} (risk_score={risk_score}/100)",
        f"Puntaje: {risk_score}/100",
        f"Remitente: {sender or '-'}",
        f"Reply-To: {reply_to or '-'}",
        f"Asunto: {subject or '-'}",
        f"URLs detectadas: {', '.join(urls) if urls else 'ninguna'}",
        "",
        "Hallazgos:",
    ]

    if not findings:
        lines.append("- Sin hallazgos.")
    for index, finding in enumerate(findings, 1):
        reasons = "; ".join(finding.get("reasons") or []) or "sin detalle"
        notes = "; ".join(finding.get("notes") or [])
        suffix = f" [{notes}]" if notes else ""
        lines.append(
            f"{index}. {finding.get('verdict')} "
            f"({finding.get('risk_score')}) "
            f"{finding.get('type')} - {finding.get('indicator')} "
            f"[{finding.get('source')}] -> {reasons}{suffix}"
        )

    lines.extend(["", "Correo completo citado:", ""])
    header = [
        f"De: {sender or '-'}",
        f"Reply-To: {reply_to or '-'}",
        f"Asunto: {subject or '-'}",
        "",
    ]
    quoted_lines = header + (body or "").splitlines()
    lines.extend(f"> {line}" for line in quoted_lines)

    alert_subject = (
        f"[Hermes-IAM] Posible phishing detectado: {subject or 'sin asunto'}"
    )[:180]
    return alert_subject, "\n".join(lines)


def analyze_email_phishing(
    sender: str,
    subject: str,
    body: str,
    reply_to: str = "",
    attachments: list | None = None,
) -> dict:
    """
    Analiza un correo en busca de indicadores de phishing.

    Revisa URLs del asunto/cuerpo, hashes MD5/SHA1/SHA256 presentes en el
    texto, adjuntos (preferentemente con su ``sha256``), posibles
    suplantaciones entre ``From`` y ``Reply-To`` y señales de ingeniería
    social (urgencia/amenaza de suspensión junto a petición de contraseña,
    código MFA o verificación de acceso). Cuando el dictamen es
    ``SOSPECHOSO`` o ``PHISHING`` envía una alerta por Gmail mediante
    ``notify_developer`` con el remitente, las URLs detectadas y el puntaje.

    Retorna un dictamen con ``findings``, ``urls``, ``risk_score``,
    ``verdict`` (``LIMPIO``/``SOSPECHOSO``/``PHISHING``), ``classification``
    (``BUENO``/``MALO``), ``has_risk`` y el resultado de la notificación.
    """

    attachments = attachments or []
    findings: list[dict] = []

    # URLs detectadas en asunto y cuerpo (se incluyen en la alerta).
    urls = _extract_urls(f"{subject or ''}\n{body or ''}")
    for url in urls:
        findings.append(check_url_virustotal(url))

    # Hashes MD5/SHA1/SHA256 en el texto.
    for algorithm, digest in _extract_hashes(body or ""):
        finding = check_hash_virustotal(digest)
        finding["hash_algorithm"] = algorithm
        findings.append(finding)

    # Adjuntos: hash sha256 (o solo heurística de nombre si no hay hash).
    for attachment in attachments:
        filename, digest = _normalize_attachment(attachment)
        if digest:
            finding = check_hash_virustotal(digest, filename=filename)
        else:
            finding = _heuristic_file("", filename)
            _with_note(finding, "adjunto sin hash; solo heurística de nombre")
        finding["filename"] = filename
        findings.append(finding)

    # Spoofing From/Reply-To y nombre visible.
    findings.extend(_analyze_spoofing(sender, reply_to))

    # Ingeniería social en asunto y cuerpo (urgencia + robo de credenciales).
    content_finding = _analyze_social_engineering(subject, body)
    if content_finding:
        findings.append(content_finding)

    url_scores = [
        finding["risk_score"]
        for finding in findings
        if finding.get("type") == "url"
    ]
    content_score = content_finding["risk_score"] if content_finding else 0

    risk_score = max((finding["risk_score"] for finding in findings), default=0)
    # Combinar señales de URL y de contenido eleva el riesgo global.
    if url_scores and max(url_scores) >= SUSPICIOUS_SCORE and content_score >= 50:
        risk_score = min(95, risk_score + 10)

    verdict = _verdict_from_score(risk_score)
    classification = (
        CLASSIFICATION_BAD
        if verdict in (RISK_SUSPICIOUS, RISK_PHISHING)
        else CLASSIFICATION_GOOD
    )
    has_risk = classification == CLASSIFICATION_BAD

    report: dict = {
        "sender": sender or "",
        "reply_to": reply_to or "",
        "subject": subject or "",
        "urls": urls,
        "findings": findings,
        "risk_score": risk_score,
        "verdict": verdict,
        "classification": classification,
        "has_risk": has_risk,
        "notified": False,
        "notification": {},
    }

    # Solo se alerta cuando el correo es SOSPECHOSO o PHISHING.
    if has_risk:
        alert_subject, alert_message = _format_alert(
            sender,
            subject,
            body,
            reply_to,
            findings,
            verdict,
            risk_score,
            urls=urls,
        )
        try:
            notification = notify_developer(alert_subject, alert_message)
            if isinstance(notification, dict):
                report["notification"] = notification
            else:
                report["notification"] = {"gmail": bool(notification)}
            report["notified"] = True
        except Exception as exc:  # notify_developer no debería lanzar.
            logger.warning("analyze_email_phishing: fallo al notificar: %s", exc)
            report["notification"] = {
                "telegram": False,
                "gmail": False,
                "logged": False,
            }
            report["notified"] = False

    return report


# ---------------------------------------------------------------------------
# Lectura de Gmail por IMAP
# ---------------------------------------------------------------------------


def scan_gmail_inbox(limit: int = 5) -> list[dict]:
    """
    Lee correos ``UNSEEN`` de Gmail y los evalúa con ``analyze_email_phishing``.

    Usa ``imaplib.IMAP4_SSL("imap.gmail.com", 993)`` con ``GMAIL_USER`` y
    ``GMAIL_APP_PASSWORD``. Los adjuntos se hashean en memoria con
    ``hashlib.sha256``. Los errores de conexión/credenciales se registran y
    se devuelve la lista de análisis disponibles sin propagar excepciones.
    """

    user = os.getenv("GMAIL_USER")
    password = os.getenv("GMAIL_APP_PASSWORD")
    if not user or not password:
        logger.warning(
            "scan_gmail_inbox: faltan GMAIL_USER/GMAIL_APP_PASSWORD"
        )
        return []

    try:
        limit = max(1, int(limit))
    except (TypeError, ValueError):
        limit = 5

    results: list[dict] = []
    mail = None
    try:
        mail = imaplib.IMAP4_SSL("imap.gmail.com", 993)
        mail.login(user, password)
        status, _ = mail.select("INBOX")
        if status != "OK":
            raise imaplib.IMAP4.error(f"select INBOX: {status}")

        status, data = mail.search(None, "UNSEEN")
        if status != "OK":
            raise imaplib.IMAP4.error(f"search UNSEEN: {status}")

        message_ids = (data[0] or b"").split()
        for message_id in message_ids[-limit:]:
            status, payload = mail.fetch(message_id, "(RFC822)")
            if status != "OK" or not payload:
                continue

            raw = b""
            for item in payload:
                if (
                    isinstance(item, tuple)
                    and len(item) >= 2
                    and isinstance(item[1], (bytes, bytearray))
                ):
                    raw = bytes(item[1])
                    break
            if not raw:
                continue

            msg = email.message_from_bytes(raw)
            sender = _decode_header(msg.get("From", ""))
            subject = _decode_header(msg.get("Subject", ""))
            reply_to = _decode_header(msg.get("Reply-To", ""))
            body = _extract_body(msg)
            attachments = _extract_attachments(msg)

            analysis = analyze_email_phishing(
                sender,
                subject,
                body,
                reply_to=reply_to,
                attachments=attachments,
            )
            analysis["message_uid"] = message_id.decode(
                "ascii", errors="ignore"
            )
            results.append(analysis)

    except (imaplib.IMAP4.error, OSError) as exc:
        logger.warning("scan_gmail_inbox falló: %s", exc)
    finally:
        if mail is not None:
            try:
                mail.logout()
            except (imaplib.IMAP4.error, OSError):
                pass

    return results
