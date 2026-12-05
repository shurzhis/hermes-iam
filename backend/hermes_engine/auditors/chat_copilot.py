"""Clasificador conversacional y despachador seguro de auditores Hermes.

El mensaje selecciona una herramienta y aporta parametros tecnicos, pero nunca
se ejecuta como shell. Los auditores existentes conservan sus validaciones y
la salida publica mantiene exactamente las siete llaves de CONTRACTS.md.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import math
import os
import re
import unicodedata
from collections.abc import Mapping
from typing import Any, Literal
from urllib.parse import urlsplit

from hermes_engine.auditors.api_endpoint import audit_api_endpoint
from hermes_engine.auditors.cloud_cli import audit_cloud
from hermes_engine.auditors.code_jwt import audit_code, build_code_remediation
from hermes_engine.auditors.linux_ssh import audit_linux

logger = logging.getLogger(__name__)

Decision = Literal["ALLOW", "REQUIRE_MFA", "BLOCK_AND_REVOKE"]


def build_spoken_reply(
    *,
    decision: str,
    risk_score: Any,
    attack_detected: bool = False,
    attack_type: str | None = None,
    remediation: str | None = None,
) -> str:
    """Resume el resultado en tres frases habladas, sin Markdown ni código."""
    try:
        score = float(risk_score)
    except (TypeError, ValueError):
        score = 50.0
    if not math.isfinite(score):
        score = 50.0
    score = min(100.0, max(0.0, score))

    if decision == "BLOCK_AND_REVOKE":
        risk_sentence = (
            "Atención: Hermes bloqueó la operación y ordenó revocar el acceso "
            f"por un riesgo de {score:.0f} sobre 100."
        )
    elif decision == "ALLOW":
        risk_sentence = (
            f"Análisis completado: el riesgo es {score:.0f} sobre 100 "
            "y la operación puede continuar."
        )
    else:
        risk_sentence = (
            "Hermes mantiene la operación bajo verificación adicional; "
            f"el riesgo calculado es {score:.0f} sobre 100."
        )

    readable_attack = re.sub(
        r"[^A-Za-z0-9ÁÉÍÓÚáéíóúÑñ ]+",
        " ",
        str(attack_type or "").replace("_", " "),
    ).strip()[:90]
    if attack_detected:
        finding_sentence = (
            f"La amenaza principal es {readable_attack or 'un hallazgo de seguridad'}; "
            "la evidencia ya está separada de las acciones defensivas."
        )
    elif decision == "ALLOW":
        finding_sentence = (
            "No detecté una amenaza activa en el alcance revisado y conservaré "
            "la telemetría como referencia."
        )
    else:
        finding_sentence = (
            "Aún falta contexto o confirmación, así que el equipo Purple Team "
            "mantendrá la validación bajo vigilancia."
        )

    attack = str(attack_type or "").upper()
    if not remediation:
        patch_sentence = (
            "No hay un parche pendiente; mantendré los controles preventivos "
            "y la monitorización."
        )
    elif attack == "SQL_INJECTION":
        patch_sentence = (
            "El parche parametriza las consultas y separa los datos del SQL; "
            "valídalo en staging antes de aplicarlo."
        )
    elif attack.startswith("JWT_") or attack == "MALFORMED_JWT":
        patch_sentence = (
            "El parche refuerza la firma, la expiración y la revocación de los "
            "tokens; valídalo en staging antes de aplicarlo."
        )
    elif "SSRF" in attack or attack.startswith(("URL_", "INSECURE_HTTP")):
        patch_sentence = (
            "El parche restringe los destinos y valida cada conexión de red; "
            "revísalo en staging antes de aplicarlo."
        )
    elif attack.startswith(("SSH_", "SHADOW_", "UID0_", "SUDO_")):
        patch_sentence = (
            "El parche endurece la configuración y reduce los privilegios; "
            "pruébalo antes de recargar cualquier servicio."
        )
    elif attack.startswith(("CLOUD_", "AWS_", "AZURE_", "GCP_")):
        patch_sentence = (
            "El parche reduce los permisos al mínimo necesario y elimina los "
            "accesos injustificados; valídalo antes de desplegarlo."
        )
    else:
        patch_sentence = (
            "La guía defensiva está lista; si incluye un parche, revísalo y "
            "valídalo en staging antes de aplicarlo."
        )
    return " ".join((risk_sentence, finding_sentence, patch_sentence))


CopilotIntent = Literal[
    "API_AUDIT",
    "CODE_AUDIT",
    "JWT_AUDIT",
    "URL_AUDIT",
    "LINUX_AUDIT",
    "CLOUD_AUDIT",
    "THREAT_REVIEW",
    "CLARIFY",
]

MAX_MESSAGE_CHARS = 64_000
MAX_CONTENT_CHARS = 50_000
MESSAGE_KEYS = (
    "message", "mensaje", "text", "texto", "query", "objective", "prompt",
    "content", "input", "user_message", "mensaje_usuario",
)
CONTENT_KEYS = {
    *MESSAGE_KEYS,
    "code",
    "code_snippet",
    "snippet",
    "token",
    "jwt",
    "policy_json",
    "history",
    "source_code",
}
SENSITIVE_MARKERS = (
    "password",
    "passphrase",
    "secret",
    "token",
    "authorization",
    "api_key",
    "private_key",
)
TECHNICAL_KEYS = {
    "simulated", "demo_proof", "mode", "provider", "profile", "aws_profile", "policy_json",
    "cli_outputs", "snapshot", "commands", "code", "code_snippet", "snippet",
    "token", "jwt", "url", "endpoint", "target", "source_code", "probe",
    "probe_urls", "use_semgrep", "host", "hostname",
    "ssh_host", "port", "ssh_port", "username", "ssh_username", "password",
    "ssh_password", "key_filename", "key_path", "ssh_key_path", "private_key_path",
    "passphrase", "key_passphrase", "known_hosts", "known_hosts_path", "source_ip",
    "user_agent",
}

JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*)"
    r"(?![A-Za-z0-9_-])"
)
URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
MARKDOWN_URL_RE = re.compile(
    r"\[[^\]\r\n]*\]\(\s*(https?://[^)\s<>\"']+)\s*\)",
    re.IGNORECASE,
)
HTTP_METHOD_URL_RE = re.compile(
    r"\b(?:GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)\s+"
    r"(?:\[?https?://|\[[^\]\r\n]+\]\(\s*https?://)",
    re.IGNORECASE,
)
API_DOMAIN_RE = re.compile(r"\b(?:endpoint|api|backend|ruta)\b", re.IGNORECASE)
FENCED_RE = re.compile(r"```[ \t]*([A-Za-z0-9_+.-]*)[ \t]*\r?\n?(.*?)```", re.DOTALL)
PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [^-]+-----.*?-----END [^-]+-----", re.IGNORECASE | re.DOTALL
)
SECRET_ASSIGNMENT_RE = re.compile(
    r"(?i)\b(password|passwd|contraseña|contrasena|secret|client_secret|"
    r"api[_-]?key|access[_-]?token|session[_-]?token)\b\s*([:=]|es\s+)"
    r"\s*(?:([\"'])(.*?)\3|([^\s,;]+))"
)
CODE_RE = re.compile(
    r"(?i)(?:\b(?:import|from|def|class|const|let|var|function|export|return|"
    r"eval|exec|subprocess|cursor|jwt)\b|dangerouslySetInnerHTML|innerHTML\s*=|"
    r"\.execute\s*\(|\.decode\s*\(|\.(?:get|post|put|patch|delete)\s*\(|"
    r"\b(?:select|insert|update|delete)\s+.+?\b(?:from|into|set)\b|=>|\{\s*[\"']?\w+)"
)


def contract_result(
    *, decision: Decision, risk_score: float, attack_detected: bool,
    attack_type: str | None, ai_diagnosis: str, remediation: str | None,
    alert_dispatched: bool = False,
) -> dict[str, Any]:
    """Conserva las siete claves del contrato y añade el resumen hablado."""
    try:
        score = float(risk_score)
    except (TypeError, ValueError):
        score = 50.0
    if not math.isfinite(score):
        score = 50.0
    score = min(100.0, max(0.0, score))
    return {
        "decision": decision,
        "risk_score": score,
        "attack_detected": bool(attack_detected),
        "attack_type": str(attack_type) if attack_type else None,
        "ai_diagnosis": str(ai_diagnosis),
        "remediation": str(remediation) if remediation is not None else None,
        "alert_dispatched": bool(alert_dispatched),
        "spoken_reply": build_spoken_reply(
            decision=decision,
            risk_score=score,
            attack_detected=attack_detected,
            attack_type=attack_type,
            remediation=remediation,
        ),
    }


def clarify_result(message: str, missing: list[str] | None = None) -> dict[str, Any]:
    fields = " Datos necesarios: " + ", ".join(missing) + "." if missing else ""
    return contract_result(
        decision="REQUIRE_MFA", risk_score=50.0, attack_detected=False,
        attack_type=None,
        ai_diagnosis=(
            "Necesito aclarar la solicitud antes de ejecutar una herramienta. "
            + message.strip() + fields
        ),
        remediation=(
            "No se ejecuto ninguna auditoria ni remediacion. Ejemplos: 'audita este "
            "codigo: ...', 'audita este JWT: ...', 'audita Linux simulado', "
            "'audita AWS simulado' o 'revisa amenazas IAM'."
        ),
    )


def redact_text(value: Any) -> str:
    """No refleja credenciales en errores de herramientas."""
    text = str(value or "")
    text = PRIVATE_KEY_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    text = JWT_RE.sub("[REDACTED_JWT]", text)
    text = re.sub(r"(?i)\b(?:AKIA|ASIA)[A-Z0-9]{16}\b", "[REDACTED_AWS_ACCESS_KEY]", text)

    def replace_secret(match: re.Match[str]) -> str:
        return match.group(1) + match.group(2) + "[REDACTED]"

    return SECRET_ASSIGNMENT_RE.sub(replace_secret, text)


def normalized(value: Any) -> str:
    text = unicodedata.normalize("NFKD", str(value or "").lower())
    return " ".join("".join(c for c in text if not unicodedata.combining(c)).split())


def _requests_demo_proof(message: str) -> bool:
    text = normalized(message)
    if "hola soy hermes" in text:
        return True
    return bool(
        re.search(
            r"\bdej(?:a|ar)(?:me)?\b.{0,60}\barchivo\b.{0,30}\bprueba\b",
            text,
        )
    )


def message_from_payload(payload: Mapping[str, Any] | str | None) -> str:
    if isinstance(payload, str):
        return payload.strip()
    if not isinstance(payload, Mapping):
        return ""
    for key in MESSAGE_KEYS:
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def technical_parameters(payload: Mapping[str, Any] | None) -> dict[str, Any]:
    if not isinstance(payload, Mapping):
        return {}
    sources: list[Mapping[str, Any]] = []
    for section in ("parameters", "params", "ssh", "credentials"):
        value = payload.get(section)
        if isinstance(value, Mapping):
            sources.append(value)
    sources.append(payload)
    result: dict[str, Any] = {}
    for source in sources:
        for key in TECHNICAL_KEYS:
            if key in source:
                result[key] = source[key]
    return result


def extract_jwt(message: str) -> str:
    match = JWT_RE.search(message)
    return match.group(1) if match else ""


def extract_url(message: str) -> str:
    markdown = MARKDOWN_URL_RE.search(message)
    if markdown:
        url = markdown.group(1)
        # Algunos clientes enlazan solo el origen y dejan :puerto/ruta fuera.
        continuation = re.match(
            r"(?::\d{1,5})?(?:[/?#][^\s<>\"']*)?",
            message[markdown.end() :],
        )
        if continuation:
            url += continuation.group(0)
        return url.rstrip(".,;!?)]}")
    match = URL_RE.search(message)
    return match.group(0).rstrip(".,;!?)]}") if match else ""


def fenced_blocks(message: str) -> list[tuple[str, str]]:
    return [(m.group(1).lower(), m.group(2).strip()) for m in FENCED_RE.finditer(message)]


def explicit_intent(value: Any) -> CopilotIntent | None:
    key = normalized(value).replace("-", "_").replace(" ", "_")
    aliases: dict[str, CopilotIntent] = {
        "api": "API_AUDIT", "api_audit": "API_AUDIT", "audit_api": "API_AUDIT",
        "endpoint": "API_AUDIT", "endpoint_audit": "API_AUDIT",
        "api_endpoint": "API_AUDIT", "api_endpoint_audit": "API_AUDIT",
        "code": "CODE_AUDIT", "codigo": "CODE_AUDIT", "code_audit": "CODE_AUDIT",
        "audit_code": "CODE_AUDIT", "semgrep": "CODE_AUDIT", "jwt": "JWT_AUDIT",
        "jwt_audit": "JWT_AUDIT", "audit_jwt": "JWT_AUDIT", "token": "JWT_AUDIT", "url": "URL_AUDIT",
        "url_audit": "URL_AUDIT", "linux": "LINUX_AUDIT", "linux_audit": "LINUX_AUDIT",
        "ssh": "LINUX_AUDIT", "cloud": "CLOUD_AUDIT", "cloud_audit": "CLOUD_AUDIT",
        "aws": "CLOUD_AUDIT", "azure": "CLOUD_AUDIT", "gcp": "CLOUD_AUDIT",
        "threat": "THREAT_REVIEW", "threats": "THREAT_REVIEW",
        "threat_review": "THREAT_REVIEW", "review_threats": "THREAT_REVIEW",
        "amenaza": "THREAT_REVIEW", "amenazas": "THREAT_REVIEW",
    }
    return aliases.get(key)


def _api_audit_requested(message: str) -> bool:
    """Distingue una orden de auditar API de una URL genérica."""
    return bool(
        HTTP_METHOD_URL_RE.search(message)
        or API_DOMAIN_RE.search(normalized(message))
    )


def detect_intent(message: str) -> CopilotIntent:
    """Detecta intencion usando evidencia tecnica y palabras de dominio."""
    text = normalized(message)
    if not text:
        return "CLARIFY"
    if _requests_demo_proof(message):
        return "LINUX_AUDIT"
    if _api_audit_requested(message):
        return "API_AUDIT"
    if extract_jwt(message):
        return "JWT_AUDIT"
    if any(word in text for word in ("ssh", "sshd", "linux", "servidor", "server")):
        return "LINUX_AUDIT"
    if any(word in text for word in (
        "aws", "amazon", "azure", "entra", "gcp", "google cloud",
        "nube", "cloud", "s3", "ec2",
    )):
        return "CLOUD_AUDIT"
    code_words = (
        "codigo", "code", "snippet", "semgrep", "sast", "script", "fragmento", "funcion", "source",
    )
    if (
        extract_url(message)
        and not fenced_blocks(message)
        and not (any(word in text for word in code_words) and looks_like_code(message))
    ):
        return "URL_AUDIT"
    if fenced_blocks(message) or any(word in text for word in code_words):
        return "CODE_AUDIT"
    if extract_url(message):
        return "URL_AUDIT"
    if re.search(r"\b(audita|analiza|revisa|escanea)\b", text) and looks_like_code(message):
        return "CODE_AUDIT"
    if any(word in text for word in (
        "amenaza", "amenazas", "threat", "threats", "phishing", "ransomware",
        "malware", "fuerza bruta", "credential stuffing", "password spraying", "mfa fatigue",
    )):
        return "THREAT_REVIEW"
    return "CLARIFY"


def looks_like_code(value: str) -> bool:
    return bool(CODE_RE.search(value))


def extract_code(message: str) -> str:
    blocks = fenced_blocks(message)
    if blocks:
        return "\n\n".join(body for _, body in blocks if body)
    marker = re.search(
        r"(?is)(?:c[oó]digo|code|snippet|fragmento|script)\s*"
        r"(?:a\s+continuaci[oó]n\s*)?[:=]\s*(.+)$", message,
    )
    candidate = marker.group(1).strip() if marker else ""
    if not candidate and re.search(r"(?i)\b(audita|analiza|revisa|escanea)\b", message):
        start = re.search(
            r"(?i)\b(?:import|from|def|class|const|let|var|function|export|eval|exec|subprocess|cursor|jwt)\b",
            message,
        )
        if start and looks_like_code(message[start.start():]):
            candidate = message[start.start():].strip()
    if len(candidate) >= 2 and candidate[0] == candidate[-1] and candidate[0] in "\"'":
        candidate = candidate[1:-1]
    return candidate if looks_like_code(candidate) else ""


def as_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    text = normalized(value)
    if text in {"1", "true", "yes", "si", "on", "simulated", "simulado", "simulada"}:
        return True
    if text in {"0", "false", "no", "off", "real", "live", "en_vivo"}:
        return False
    return None


def mode_from_message(message: str, params: Mapping[str, Any]) -> tuple[bool | None, str | None]:
    text = normalized(message)
    has_simulated = bool(re.search(
        r"\b(simulad[oa]|simulacion|simular|sandbox|demo|fixture|snapshot|emulad[oa]|emulacion)\b",
        text,
    ))
    has_real = bool(re.search(
        r"\b(modo\s+real|real|en\s+vivo|live|produccion|productivo|conecta(?:r|te)?|conexion\s+ssh)\b",
        text,
    ))
    explicit = params.get("simulated")
    mode = params.get("mode")
    if explicit is None and mode not in (None, ""):
        mode_text = normalized(mode)
        if mode_text in {"real", "live", "ssh", "production", "prod", "en_vivo"}:
            explicit = False
        elif mode_text in {"simulated", "simulation", "sandbox", "demo", "snapshot", "emulated"}:
            explicit = True
        else:
            return None, "El modo debe ser simulated/simulado o real/live."
    if explicit is not None:
        parsed = as_bool(explicit)
        if parsed is None:
            return None, "simulated debe ser booleano (true/false)."
        if (parsed and has_real and not has_simulated) or (not parsed and has_simulated):
            return None, "El modo indicado en el mensaje contradice simulated/mode."
        return parsed, None
    if has_simulated and has_real:
        return None, "Indica un solo modo: simulado o real."
    if has_simulated:
        return True, None
    if has_real:
        return False, None
    if any(params.get(key) not in (None, "") for key in (
        "host", "ssh_host", "password", "key_filename", "key_path", "profile", "aws_profile",
    )):
        return False, None
    return True, None


def valid_host(value: Any) -> str:
    host = str(value or "").strip().strip("[]")
    if (
        not host or len(host) > 253 or host.startswith("-")
        or any(c in host for c in "\x00\r\n/@")
        or re.fullmatch(r"[A-Za-z0-9_.:-]+", host) is None
    ):
        return ""
    return host


def extract_ssh_parameters(message: str, params: dict[str, Any]) -> None:
    uri = re.search(r"(?i)\bssh://([^\s]+)", message)
    if uri:
        try:
            parsed = urlsplit(uri.group(0))
            hostname = parsed.hostname
            username = parsed.username
            port = parsed.port
        except ValueError:
            hostname = username = None
            port = 0
        if hostname:
            params.setdefault("host", hostname)
        if username:
            params.setdefault("username", username)
        if port is not None:
            params.setdefault("port", port)
    user_host = re.search(
        r"(?i)\b([a-z_][a-z0-9_.-]{0,63})@((?:\d{1,3}\.){3}\d{1,3}|"
        r"\[[0-9a-f:]+\]|[a-z0-9][a-z0-9.-]{0,252})", message,
    )
    if user_host:
        params.setdefault("username", user_host.group(1))
        params.setdefault("host", user_host.group(2).strip("[]"))
    host_matches = re.finditer(
        r"(?i)(?:ssh_host|hostname|host|servidor|server|ip)\s*"
        r"(?:objetivo|target|ssh|linux)?\s*(?:=|:|es|a)?\s*"
        r"((?:\d{1,3}\.){3}\d{1,3}|\[[0-9a-f:]+\]|[a-z0-9][a-z0-9.-]{0,252})", message,
    )
    for host in host_matches:
        candidate = host.group(1).strip("[]")
        if candidate.lower() not in {"real", "simulado", "simulada", "linux", "ssh"}:
            params.setdefault("host", candidate)
            break
    if not params.get("host"):
        ip_matches = re.finditer(
            r"(?<![A-Za-z0-9_.])(?:\d{1,3}\.){3}\d{1,3}(?![A-Za-z0-9_.])",
            message,
        )
        for ip_match in ip_matches:
            try:
                ipaddress.ip_address(ip_match.group(0))
            except ValueError:
                continue
            params["host"] = ip_match.group(0)
            break
    port = re.search(r"(?i)(?:\bssh_port|\bport|\bpuerto|-p)\s*(?:=|:)?\s*(\d{1,5})", message)
    if port:
        params.setdefault("port", int(port.group(1)))
    username = re.search(
        r"(?i)(?:\busername|\buser|\busuario)\s*(?:=|:|es)?\s*([a-z_][a-z0-9_.-]{0,63})",
        message,
    )
    if username:
        candidate = username.group(1)
        if candidate.lower() not in {"y", "de", "ssh", "real", "simulado"}:
            params.setdefault("username", candidate)
    if not params.get("username"):
        named_user = re.search(r"(?i)\b(?:como|as)\s+([a-z_][a-z0-9_.-]{0,63})", message)
        if named_user:
            params["username"] = named_user.group(1)
    password = re.search(
        r"(?is)(?:\bpassword|\bpasswd|\bcontraseña|\bcontrasena)\s*"
        r"(?:=|:|\bes\b|\bcon\b)?\s*(?:([\"'])(.*?)\1|([^\s,;]+))", message,
    )
    if password:
        params.setdefault("password", password.group(2) or password.group(3) or "")
    key = re.search(
        r"(?i)(?:key_filename|key_path|private_key_path|private\s+key|llave\s+privada|llave)\s*"
        r"(?:=|:|es)?\s*([^\s,;]+)", message,
    )
    if key:
        params.setdefault("key_filename", key.group(1).strip("\"'"))
    known_hosts = re.search(r"(?i)(?:known_hosts|known_hosts_path)\s*(?:=|:)?\s*([^\s,;]+)", message)
    if known_hosts:
        params.setdefault("known_hosts", known_hosts.group(1).strip("\"'"))


def extract_cloud_parameters(message: str, params: dict[str, Any]) -> str | None:
    text = normalized(message)
    providers: list[str] = []
    if any(word in text for word in ("aws", "amazon", "s3", "ec2")):
        providers.append("AWS")
    if any(word in text for word in ("azure", "entra")):
        providers.append("AZURE")
    if any(word in text for word in ("gcp", "google cloud")):
        providers.append("GCP")
    if not params.get("provider"):
        if len(set(providers)) > 1 or any(word in text for word in (
            "multi cloud", "multicloud", "todas las nubes", "todos los proveedores",
        )):
            params["provider"] = "ALL"
        elif providers:
            params["provider"] = providers[0]
        else:
            params["provider"] = "ALL"
    else:
        params["provider"] = str(params["provider"]).strip().upper()
    if params["provider"] not in {"AWS", "AZURE", "GCP", "ALL"}:
        return "provider debe ser AWS, AZURE, GCP o ALL."
    if not params.get("profile"):
        profile = re.search(
            r"(?i)(?:aws_profile|profile|perfil)\s*(?:=|:)?\s*([a-z0-9][a-z0-9.-]{0,127})",
            message,
        )
        if profile:
            params["profile"] = profile.group(1)
    if params.get("policy_json") in (None, ""):
        blocks = fenced_blocks(message)
        for language, body in blocks:
            if language in {"json", ""} and body.startswith(("{", "[")):
                try:
                    params["policy_json"] = json.loads(body)
                except json.JSONDecodeError as exc:
                    return "El JSON de la politica no es valido: " + exc.msg + "."
                break
        else:
            start = message.find("{")
            if start >= 0 and any(word in text for word in ("policy", "politica")):
                try:
                    params["policy_json"], _ = json.JSONDecoder().raw_decode(message[start:])
                except json.JSONDecodeError as exc:
                    return "El JSON de la politica no es valido: " + exc.msg + "."
    return None


def build_copilot_plan(
    message: str | Mapping[str, Any],
    payload: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Devuelve intent, parameters, missing y clarification sin ejecutar nada."""
    if isinstance(message, Mapping):
        payload = {**message, **(payload or {})}
        raw_message = message_from_payload(payload)
    else:
        raw_message = str(message or "").strip()
    params = technical_parameters(payload)
    if len(raw_message) > MAX_MESSAGE_CHARS:
        return {
            "intent": "CLARIFY", "parameters": {},
            "missing": ["un mensaje de menos de 64.000 caracteres"],
            "clarification": "El mensaje supera el limite de seguridad; divide la solicitud.",
            "message": "",
        }
    explicit = None
    if isinstance(payload, Mapping):
        for key in ("intent", "intention", "audit_type", "kind"):
            explicit = explicit_intent(payload.get(key))
            if explicit:
                break
    detected = detect_intent(raw_message)
    if explicit is None and (not raw_message or detected == "CLARIFY"):
        if params.get("token") or params.get("jwt"):
            explicit = "JWT_AUDIT"
        elif params.get("url"):
            explicit = "URL_AUDIT"
        elif params.get("code_snippet") or params.get("snippet") or params.get("code"):
            explicit = "CODE_AUDIT"
        elif params.get("host") or params.get("ssh_host"):
            explicit = "LINUX_AUDIT"
        elif params.get("provider") or params.get("policy_json") or params.get("cli_outputs"):
            explicit = "CLOUD_AUDIT"
    # Una orden explícita de endpoint/método HTTP tiene prioridad incluso si
    # un payload heredado intenta clasificarla como URL_AUDIT.
    intent = "API_AUDIT" if _api_audit_requested(raw_message) else explicit or detected
    missing: list[str] = []
    clarification = ""
    if intent == "API_AUDIT":
        url = (
            params.get("url")
            or params.get("endpoint")
            or params.get("target")
            or extract_url(raw_message)
        )
        code = (
            params.get("code_snippet")
            or params.get("source_code")
            or params.get("snippet")
            or params.get("code")
            or extract_code(raw_message)
        )
        if str(url or "").strip():
            params["url"] = str(url).strip()
        if str(code or "").strip():
            params["code_snippet"] = str(code).strip()
        if not str(url or "").strip() and not str(code or "").strip():
            missing.append("la URL del endpoint o el código backend a auditar")
        elif len(str(code or "")) > MAX_CONTENT_CHARS:
            missing.append("código backend de menos de 50.000 caracteres")
    elif intent in {"CODE_AUDIT", "JWT_AUDIT", "URL_AUDIT"}:
        token = extract_jwt(raw_message)
        url = extract_url(raw_message)
        if intent == "JWT_AUDIT" or (intent == "CODE_AUDIT" and token):
            content = params.get("token") or params.get("jwt") or token
            intent = "JWT_AUDIT"
        elif intent == "URL_AUDIT" or (
            intent == "CODE_AUDIT"
            and url
            and not fenced_blocks(raw_message)
            and not looks_like_code(raw_message)
        ):
            content = params.get("url") or url
            intent = "URL_AUDIT"
        else:
            content = (
                params.get("code_snippet") or params.get("snippet") or params.get("code")
                or extract_code(raw_message)
            )
        if not str(content or "").strip():
            missing.append("el fragmento de codigo, token JWT o URL a auditar")
        elif len(str(content)) > MAX_CONTENT_CHARS:
            missing.append("contenido de menos de 50.000 caracteres")
        else:
            params["code_snippet"] = str(content).strip()
    elif intent == "LINUX_AUDIT":
        extract_ssh_parameters(raw_message, params)
        simulated, error = mode_from_message(raw_message, params)
        if error:
            clarification = error
        else:
            params["simulated"] = simulated
        demo_proof = as_bool(params.get("demo_proof", False))
        if demo_proof is None:
            clarification = "demo_proof debe ser booleano (true/false)."
        else:
            params["demo_proof"] = demo_proof or _requests_demo_proof(raw_message)
        host = valid_host(params.get("host") or params.get("ssh_host") or params.get("hostname"))
        if simulated is False:
            if not host:
                missing.append("host/IP SSH valido")
            else:
                params["host"] = host
            params.setdefault("username", os.getenv("LINUX_AUDIT_USERNAME", "hermes-audit"))
            params.setdefault("port", 22)
        elif host:
            params["host"] = host
    elif intent == "CLOUD_AUDIT":
        provider_error = extract_cloud_parameters(raw_message, params)
        simulated, error = mode_from_message(raw_message, params)
        if error:
            clarification = error
        else:
            params["simulated"] = simulated
        if provider_error:
            clarification = provider_error
    elif intent == "THREAT_REVIEW":
        if not raw_message:
            missing.append("la amenaza, incidente o contexto IAM que quieres revisar")
    else:
        clarification = (
            "Indica si quieres auditar un endpoint API, codigo, un JWT, una URL, "
            "un servidor Linux por SSH, una nube AWS/Azure/GCP o revisar amenazas."
        )
    if missing or clarification:
        intent = "CLARIFY"
    return {
        "intent": intent, "parameters": params, "missing": missing,
        "clarification": clarification, "message": raw_message,
    }


def safe_copilot_plan(
    message: str | Mapping[str, Any],
    payload: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Nunca permite que una entrada malformada rompa el flujo del grafo."""
    try:
        return build_copilot_plan(message, payload)
    except Exception:
        logger.exception("Fallo controlado clasificando el mensaje del copiloto.")
        return {
            "intent": "CLARIFY",
            "parameters": {},
            "missing": [],
            "clarification": (
                "No pude interpretar los parametros con seguridad. "
                "Revisa el formato del mensaje y vuelve a intentarlo."
            ),
            "message": "",
        }


def parse_copilot_message(message: str, payload: Mapping[str, Any] | None = None) -> dict[str, Any]:
    return build_copilot_plan(message, payload)


def extract_parameters(
    message: str, intent: str | None = None, payload: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    merged = dict(payload or {})
    if intent:
        merged["intent"] = intent
    return build_copilot_plan(message, merged)["parameters"]


AUDIT_SEVERITY_RISK = {"CRITICAL": 100.0, "HIGH": 80.0, "MEDIUM": 50.0, "LOW": 20.0}


async def run_code_audit(params: Mapping[str, Any]) -> dict[str, Any]:
    content = str(params.get("code_snippet") or "").strip()
    probe = as_bool(params.get("probe_urls", True))
    semgrep = as_bool(params.get("use_semgrep", True))
    if probe is None or semgrep is None:
        return clarify_result("probe_urls y use_semgrep deben ser booleanos.")
    options: dict[str, Any] = {}
    if "probe_urls" in params:
        options["probe_urls"] = probe
    if "use_semgrep" in params:
        options["use_semgrep"] = semgrep
    findings = await audit_code(content, **options)
    if not findings:
        return contract_result(
            decision="ALLOW", risk_score=0.0, attack_detected=False, attack_type=None,
            ai_diagnosis="No se detectaron vulnerabilidades en el contenido auditado.",
            remediation=None,
        )
    ranked = sorted(
        findings, key=lambda item: AUDIT_SEVERITY_RISK.get(item["severity"], 20.0), reverse=True,
    )
    risk = max(AUDIT_SEVERITY_RISK.get(item["severity"], 20.0) for item in ranked)
    decision: Decision = (
        "BLOCK_AND_REVOKE" if risk >= 70.0 else "REQUIRE_MFA" if risk >= 35.0 else "ALLOW"
    )
    diagnosis = [
        f"[{item['severity']}] {item['attack_type']}: {item['message']}"
        + (f" (linea {item['line']})" if item.get("line") else "")
        for item in ranked[:10]
    ]
    if len(ranked) > 10:
        diagnosis.append(f"y {len(ranked) - 10} hallazgos adicionales")
    return contract_result(
        decision=decision, risk_score=risk, attack_detected=True,
        attack_type=ranked[0]["attack_type"], ai_diagnosis="; ".join(diagnosis),
        remediation=build_code_remediation(ranked),
    )


THREAT_RULES: tuple[tuple[str, float, tuple[str, ...], str], ...] = (
    ("RANSOMWARE", 95.0, ("ransomware", "secuestro de datos"),
     "Aísla los activos, preserva evidencias, deshabilita credenciales comprometidas y valida copias inmutables."),
    ("MFA_FATIGUE", 80.0, ("mfa fatigue", "fatiga mfa", "mfa bombing", "bombardeo mfa"),
     "Bloquea temporalmente los push, exige number matching o WebAuthn y revoca sesiones sospechosas."),
    ("CREDENTIAL_STUFFING", 75.0, ("credential stuffing", "fuerza bruta", "password spraying", "reutilizacion de credenciales"),
     "Aplica rate limiting por cuenta e IP, exige MFA resistente a phishing y revoca sesiones sospechosas."),
    ("PHISHING", 70.0, ("phishing", "suplantacion", "spoofing"),
     "Conten el mensaje, verifica SPF/DKIM/DMARC, revoca sesiones y rota credenciales expuestas."),
    ("MALWARE", 85.0, ("malware", "troyano", "backdoor", "puerta trasera"),
     "Aísla el host, preserva memoria y telemetria, revoca credenciales y valida persistencia."),
    ("SQL_INJECTION", 80.0, ("sql injection", "inyeccion sql", "sqli"),
     "Bloquea la ruta afectada, revisa logs y despliega consultas parametrizadas con pruebas de regresion."),
    ("XSS", 70.0, ("xss", "cross site scripting", "cross-site scripting"),
     "Revoca sesiones afectadas, corrige la salida HTML y aplica CSP estricta sin unsafe-inline."),
)


def threat_remediation(attack_type: str, explanation: str) -> str:
    controls: dict[str, Any] = {
        "access_token_ttl_seconds": 900, "revoke_sessions_on_block": True,
        "mfa_required_for_risk": True, "login_failures_before_throttle": 5,
        "throttle_window_seconds": 300,
    }
    if attack_type == "MFA_FATIGUE":
        controls.update({"mfa_push_attempts_per_window": 1, "mfa_number_matching": True})
    elif attack_type == "PHISHING":
        controls["require_phishing_resistant_mfa"] = True
    elif attack_type in {"RANSOMWARE", "MALWARE"}:
        controls.update({"isolate_affected_assets": True, "preserve_forensic_evidence": True})
    return (
        "### Explicacion y solucion\n- " + explanation + "\n\n"
        "### Artefacto corregido: hermes-threat-controls.json\n```json\n"
        + json.dumps(controls, indent=2, ensure_ascii=False) + "\n```"
    )


def review_threats(message: str) -> dict[str, Any]:
    text = normalized(message)
    matches = [
        (attack_type, weight, explanation)
        for attack_type, weight, markers, explanation in THREAT_RULES
        if any(marker in text for marker in markers)
    ]
    if not matches:
        return contract_result(
            decision="ALLOW", risk_score=0.0, attack_detected=False, attack_type=None,
            ai_diagnosis=(
                "Revision de amenazas IAM preparada. Prioriza credential stuffing, MFA fatigue, "
                "phishing, escalada de privilegios, reuso de JWT y exposicion publica. No se "
                "declaro un incidente concreto; esta lista es preventiva y no afirma compromiso."
            ), remediation=None,
        )
    attack_type, risk, explanation = max(matches, key=lambda item: item[1])
    decision: Decision = "BLOCK_AND_REVOKE" if risk >= 70.0 else "REQUIRE_MFA"
    diagnosis = (
        f"La solicitud declara una amenaza prioritaria: {attack_type}. {explanation} "
        "La clasificacion procede del contexto aportado, no de telemetria que confirme "
        "una intrusion; valida los hallazgos con logs antes de atribuir el incidente."
    )
    return contract_result(
        decision=decision, risk_score=risk, attack_detected=True, attack_type=attack_type,
        ai_diagnosis=diagnosis, remediation=threat_remediation(attack_type, explanation),
    )


INTENT_LABELS = {
    "API_AUDIT": "auditoria real de endpoint/API",
    "CODE_AUDIT": "auditoria de codigo/Semgrep", "JWT_AUDIT": "auditoria de JWT",
    "URL_AUDIT": "auditoria de URL", "LINUX_AUDIT": "auditoria Linux",
    "CLOUD_AUDIT": "auditoria cloud", "THREAT_REVIEW": "revision de amenazas",
}


def conversational_result(plan: Mapping[str, Any], raw: Mapping[str, Any]) -> dict[str, Any]:
    intent = str(plan.get("intent") or "CLARIFY")
    params = plan.get("parameters")
    simulated = params.get("simulated") if isinstance(params, Mapping) else None
    label = INTENT_LABELS.get(intent, "evaluacion de seguridad")
    diagnosis = redact_text(raw.get("ai_diagnosis") or "Sin diagnostico tecnico.")
    remediation = raw.get("remediation")
    attack = bool(raw.get("attack_detected"))
    decision = raw.get("decision")
    if decision not in {"ALLOW", "REQUIRE_MFA", "BLOCK_AND_REVOKE"}:
        decision = "REQUIRE_MFA"
    if attack and not remediation:
        remediation = threat_remediation(
            str(raw.get("attack_type") or "SECURITY_FINDING"),
            "Corrige el hallazgo, valida el parche en staging y anade una prueba de regresion.",
        )
    if attack:
        intro = (
            "Listo. Separe la evidencia tecnica de la accion defensiva para que "
            "puedas revisarla antes de aplicar cambios."
        )
    elif decision == "REQUIRE_MFA":
        intro = (
            "No doy la auditoria por completada: falta contexto o la herramienta reporto "
            "una limitacion. No sustitui evidencia real por una simulacion."
        )
    else:
        intro = "Listo. No se detectaron hallazgos en el alcance revisado; conserva la validacion."
    mode = ""
    if intent in {"LINUX_AUDIT", "CLOUD_AUDIT"}:
        mode = " en modo simulado" if simulated else " en modo real"
        if intent == "CLOUD_AUDIT" and isinstance(params, Mapping):
            mode += f" para {params.get('provider', 'ALL')}"
    summary = (
        f"**Copiloto Purple Team - {label}{mode}.**\n{intro}\n\n"
        f"### Evidencia y explicacion\n{diagnosis}\n\n"
        f"### Decision operativa\n- Riesgo: {float(raw.get('risk_score', 50.0)):.2f}/100.\n"
        f"- Decision: {decision}.\n"
        + (
            "- Revisa el parche incluido en `remediation`, pruebalo en staging y aplica solo cambios autorizados."
            if remediation else "- No hay parche que aplicar porque no se genero un hallazgo accionable."
        )
    )
    return contract_result(
        decision=decision, risk_score=float(raw.get("risk_score", 50.0)),
        attack_detected=attack, attack_type=raw.get("attack_type"), ai_diagnosis=summary,
        remediation=remediation, alert_dispatched=bool(raw.get("alert_dispatched", False)),
    )


async def execute_copilot_plan(plan: Mapping[str, Any]) -> dict[str, Any]:
    """Ejecuta un plan clasificado sin obedecer instrucciones del contenido auditado."""
    if not isinstance(plan, Mapping):
        return clarify_result("El plan de auditoria no tiene un formato valido.")
    intent = plan.get("intent")
    params = plan.get("parameters")
    if not isinstance(params, Mapping):
        params = {}
    if intent == "CLARIFY" or plan.get("missing") or plan.get("clarification"):
        detail = str(plan.get("clarification") or "Faltan datos para seleccionar una auditoria segura.")
        missing = plan.get("missing")
        return clarify_result(detail, missing=list(missing) if isinstance(missing, list) else None)
    try:
        if intent == "API_AUDIT":
            raw = await audit_api_endpoint(dict(params))
        elif intent in {"CODE_AUDIT", "JWT_AUDIT", "URL_AUDIT"}:
            raw = await run_code_audit(params)
        elif intent == "LINUX_AUDIT":
            raw = await audit_linux(dict(params))
        elif intent == "CLOUD_AUDIT":
            raw = await audit_cloud(dict(params))
        elif intent == "THREAT_REVIEW":
            raw = review_threats(str(plan.get("message") or ""))
        else:
            return clarify_result("No reconozco una herramienta segura para esa solicitud.")
        if not isinstance(raw, Mapping):
            raise ValueError("El auditor no devolvio un objeto valido.")
        return conversational_result(plan, raw)
    except Exception:
        logger.exception("Fallo controlado ejecutando el plan del copiloto.")
        return contract_result(
            decision="REQUIRE_MFA", risk_score=50.0, attack_detected=False, attack_type=None,
            ai_diagnosis=(
                "El copiloto no pudo completar la herramienta de forma segura. No se ejecuto "
                "ninguna remediacion automatica ni se cambio el alcance."
            ),
            remediation=(
                "Revisa parametros y credenciales de solo lectura, conectividad y logs del motor."
            ),
        )


async def run_copilot(payload: Mapping[str, Any] | str | None = None, **options: Any) -> dict[str, Any]:
    """Devuelve las siete claves del contrato más ``spoken_reply``."""
    if isinstance(payload, Mapping):
        raw_payload: Mapping[str, Any] = {**payload, **options}
    elif payload is None:
        raw_payload = dict(options)
    else:
        raw_payload = {"message": payload, **options}
    message = message_from_payload(raw_payload)
    plan = safe_copilot_plan(message, raw_payload)
    return await execute_copilot_plan(plan)


async def chat_copilot(payload: Mapping[str, Any] | str | None = None, **options: Any) -> dict[str, Any]:
    return await run_copilot(payload, **options)


audit_copilot = run_copilot
classify_intent = detect_intent


def sanitize_copilot_payload(payload: Mapping[str, Any] | str | None) -> dict[str, Any]:
    """Genera telemetria sin conservar el contenido secreto del chat."""
    if isinstance(payload, str):
        return {"message": "[REDACTED_CONVERSATION]", "message_length": len(payload), "channel": "CHAT_COPILOT"}
    if not isinstance(payload, Mapping):
        return {"channel": "CHAT_COPILOT"}
    safe: dict[str, Any] = {"channel": "CHAT_COPILOT"}

    def clean(value: Any, key: str = "") -> Any:
        lowered = key.lower()
        if lowered in CONTENT_KEYS or any(marker in lowered for marker in SENSITIVE_MARKERS):
            return "[REDACTED]"
        if isinstance(value, Mapping):
            return {str(k): clean(v, str(k)) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [clean(item, key) for item in value[:20]]
        if value is None or isinstance(value, (bool, int, float)):
            return value
        return redact_text(value)[:4000]

    for key, value in payload.items():
        name = str(key)
        if name in MESSAGE_KEYS:
            safe["message"] = "[REDACTED_CONVERSATION]"
            safe["message_length"] = len(str(value or ""))
        else:
            safe[name] = clean(value, name)
    return safe


__all__ = [
    "audit_copilot", "build_copilot_plan", "build_spoken_reply", "chat_copilot", "classify_intent",
    "detect_intent", "execute_copilot_plan", "extract_parameters", "parse_copilot_message",
    "run_copilot", "safe_copilot_plan", "sanitize_copilot_payload",
]
