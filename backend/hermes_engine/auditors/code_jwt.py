"""Auditoría offline de código y JWT, con probes HTTP protegidos contra SSRF."""

from __future__ import annotations

import asyncio
import base64
import ipaddress
import json
import logging
import math
import os
import re
import socket
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, Literal, TypedDict
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt

logger = logging.getLogger(__name__)

RULES_PATH = Path(__file__).resolve().parents[1] / "rules" / "iam_appsec_rules.yaml"
Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
_WEAK_JWT_SECRETS = (
    "secret",
    "secret-key",
    "jwt-secret",
    "jwt_secret",
    "password",
    "changeme",
    "change-me",
    "supersecret",
    "123456",
    "qwerty",
    "letmein",
    "admin",
    "test",
)


class AuditFinding(TypedDict):
    attack_type: str
    severity: Severity
    message: str
    remediation: str
    line: int | None


def _finding(
    attack_type: str,
    severity: Severity,
    message: str,
    remediation: str,
    line: int | None = None,
) -> AuditFinding:
    return {
        "attack_type": attack_type,
        "severity": severity,
        "message": message,
        "remediation": remediation,
        "line": line,
    }


def _deduplicate(findings: list[AuditFinding]) -> list[AuditFinding]:
    unique: dict[tuple[str, int | None], AuditFinding] = {}
    for finding in findings:
        key = (finding["attack_type"], finding["line"])
        current = unique.get(key)
        if current is None or _SEVERITY_ORDER[finding["severity"]] < _SEVERITY_ORDER[
            current["severity"]
        ]:
            unique[key] = finding
    return sorted(
        unique.values(),
        key=lambda item: (_SEVERITY_ORDER[item["severity"]], item["line"] or 0),
    )


def _heuristic_code_findings(snippet: str) -> list[AuditFinding]:
    checks: tuple[tuple[str, str, Severity, str, str], ...] = (
        (
            "UNSAFE_DYNAMIC_EVALUATION",
            r"\b(?:eval|exec)\s*\(",
            "HIGH",
            "Uso de eval/exec capaz de ejecutar entrada manipulada.",
            "Eliminar eval/exec y usar parsers o despachos explícitos de operaciones.",
        ),
        (
            "HARD_CODED_SECRET",
            r"\b\w*(?:api[_-]?key|client[_-]?secret|secret|password|passwd|access[_-]?token)\w*\b\s*[:=]\s*(?P<quote>['\"])(?P<value>[^'\"\n]{8,})(?P=quote)",
            "HIGH",
            "Posible credencial o secreto criptográfico hardcodeado.",
            "Retirar el secreto, rotarlo y cargarlo desde un gestor seguro de secretos.",
        ),
        (
            "SQL_INJECTION",
            r"\b(?:execute|executemany|raw)\s*\(\s*(?:f['\"]|[^)\n]*\+)",
            "HIGH",
            "Consulta SQL construida mediante interpolación o concatenación.",
            "Usar consultas parametrizadas y nunca interpolar datos del cliente en SQL.",
        ),
        (
            "XSS",
            r"\b(?:dangerouslySetInnerHTML|innerHTML\b\s*=|document\.write\s*\()",
            "HIGH",
            "Inserción directa de HTML susceptible a XSS.",
            "Usar renderizado seguro y sanitización con una lista blanca estricta.",
        ),
        (
            "SSRF",
            r"https?://(?:localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|169\.254\.169\.254|\[?::1\]?)",
            "CRITICAL",
            "URL interna o de metadata cloud en código potencialmente alcanzable.",
            "Validar destinos con una lista blanca y bloquear redes privadas y metadata.",
        ),
        (
            "SSRF",
            r"\b(?:requests|httpx)\.(?:get|post|put|patch|delete)\s*\(\s*[a-zA-Z_]\w*\s*[,)]",
            "HIGH",
            "Petición HTTP con destino variable; requiere validación SSRF.",
            "Resolver y validar cada IP de destino antes de ejecutar la petición.",
        ),
    )
    findings: list[AuditFinding] = []
    for attack_type, pattern, severity, message, remediation in checks:
        for match in re.finditer(pattern, snippet, re.IGNORECASE | re.MULTILINE):
            findings.append(
                _finding(
                    attack_type,
                    severity,
                    message,
                    remediation,
                    snippet.count("\n", 0, match.start()) + 1,
                )
            )
    return findings


def _looks_like_tsx(snippet: str) -> bool:
    return bool(
        re.search(
            r"dangerouslySetInnerHTML|innerHTML|document\.write|\bimport\s+.*\bfrom\b|"
            r"\bexport\s+(?:default\s+)?(?:function|const)|\bconst\s+\w+\s*=|=>",
            snippet,
        )
    )


_RULE_ATTACK_TYPES = {
    "hermes-jwt-insecure-decode": "JWT_INSECURE_DECODE",
    "hermes-jwt-hardcoded-secret": "HARD_CODED_SECRET",
    "hermes-api-wildcard-cors": "INSECURE_CORS",
    "hermes-api-unauthenticated-mutation": "UNAUTHENTICATED_MUTATION",
    "hermes-sqli-python": "SQL_INJECTION",
    "hermes-xss-frontend": "XSS",
    "hermes-ssrf-python": "SSRF",
    "hermes-csrf-django": "CSRF_DISABLED",
    "hermes-reverse-shell-backdoor": "REVERSE_SHELL",
    "hermes-command-injection-rce": "COMMAND_INJECTION",
}


def _semgrep_remediation(attack_type: str) -> str:
    remediations = {
        "SQL_INJECTION": "Usar consultas parametrizadas y validar todos los argumentos.",
        "XSS": "Evitar HTML directo y sanitizar cualquier contenido imprescindible.",
        "SSRF": "Aplicar listas blancas y bloquear IPs privadas, loopback y metadata.",
        "HARD_CODED_SECRET": "Rotar el secreto y externalizarlo a un gestor seguro.",
        "JWT_INSECURE_DECODE": "Exigir algorithms=['HS256'] y verificar firma, exp, iat y jti.",
        "COMMAND_INJECTION": "Evitar shell=True y usar argumentos fijos sin interpolación.",
        "REVERSE_SHELL": "Eliminar el código de redirección de descriptores y revisar el host.",
    }
    return remediations.get(
        attack_type,
        "Corregir el patrón señalado y añadir una prueba de regresión de seguridad.",
    )


def _normalized_rules_yaml() -> str:
    """Cita patrones escalares para que YAML acepte JSON/JSX sin alterar la fuente."""
    normalized: list[str] = []
    current_rule = ""
    for line in RULES_PATH.read_text(encoding="utf-8").splitlines():
        rule_match = re.match(r"^\s*-\s+id:\s*(\S+)\s*$", line)
        if rule_match:
            current_rule = rule_match.group(1)
        if current_rule == "hermes-reverse-shell-backdoor" and re.match(
            r"^\s+languages:\s*\[", line
        ):
            indent = line[: len(line) - len(line.lstrip())]
            line = f"{indent}languages: [python]"
        match = re.match(r"^(\s*-\s+pattern:\s+)(.*)$", line)
        if match:
            value = match.group(2).strip()
            if value == "dangerouslySetInnerHTML={{ __html: $VAR }}":
                value = "<$EL dangerouslySetInnerHTML={{ __html: $VAR }} />"
            if value and not value.startswith(("|", ">", "'", '"')):
                line = f"{match.group(1)}{json.dumps(value, ensure_ascii=False)}"
        normalized.append(line)
    return "\n".join(normalized) + "\n"


async def _semgrep_findings(snippet: str) -> list[AuditFinding]:
    suffix = ".tsx" if _looks_like_tsx(snippet) else ".py"
    with tempfile.TemporaryDirectory(prefix="hermes-code-audit-") as temp_dir:
        target = Path(temp_dir) / f"snippet{suffix}"
        target.write_text(snippet, encoding="utf-8")
        rules = Path(temp_dir) / "rules.yaml"
        rules.write_text(_normalized_rules_yaml(), encoding="utf-8")
        environment = dict(os.environ)
        environment["SEMGREP_SEND_METRICS"] = "off"
        try:
            process = await asyncio.create_subprocess_exec(
                "semgrep",
                "scan",
                "--config",
                str(rules),
                "--json",
                "--quiet",
                "--metrics=off",
                "--disable-version-check",
                "--jobs",
                "1",
                str(target),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=environment,
            )
            stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=30.0)
        except (FileNotFoundError, ProcessLookupError):
            logger.warning("Semgrep no está disponible; se usarán reglas locales.")
            return []
        except TimeoutError:
            if "process" in locals() and process.returncode is None:
                process.kill()
                await process.wait()
            logger.warning("Semgrep excedió el tiempo límite; se usarán reglas locales.")
            return []

    if process.returncode not in (0, 1):
        logger.warning(
            "Semgrep terminó con código %s: %s",
            process.returncode,
            stderr.decode("utf-8", errors="replace")[:500],
        )
        return []
    try:
        report = json.loads(stdout.decode("utf-8"))
        results = report.get("results", [])
    except (json.JSONDecodeError, AttributeError):
        logger.warning("Semgrep devolvió una salida JSON inválida.")
        return []

    findings: list[AuditFinding] = []
    for result in results:
        check_id = str(result.get("check_id", "")).rsplit(".", 1)[-1]
        attack_type = _RULE_ATTACK_TYPES.get(
            check_id,
            check_id.removeprefix("hermes-").replace("-", "_").upper() or "CODE_VULNERABILITY",
        )
        extra = result.get("extra") or {}
        raw_severity = str(extra.get("severity", "WARNING")).upper()
        severity: Severity = (
            "CRITICAL"
            if attack_type in {"REVERSE_SHELL", "COMMAND_INJECTION"}
            else "HIGH"
            if raw_severity == "ERROR"
            else "MEDIUM"
            if raw_severity == "WARNING"
            else "LOW"
        )
        findings.append(
            _finding(
                attack_type,
                severity,
                str(extra.get("message") or f"Hallazgo Semgrep {check_id}"),
                _semgrep_remediation(attack_type),
                int((result.get("start") or {}).get("line", 0)) or None,
            )
        )
    return findings


def _audit_jwt(token: str) -> list[AuditFinding]:
    findings: list[AuditFinding] = []
    parts = token.split(".")
    if len(parts) != 3:
        return [
            _finding(
                "MALFORMED_JWT",
                "HIGH",
                "El token no tiene los tres segmentos JWT esperados.",
                "Rechazar tokens mal formados antes de procesar sus claims.",
                1,
            )
        ]
    try:
        header = jwt.get_unverified_header(token)
        claims = jwt.decode(
            token,
            options={
                "verify_signature": False,
                "verify_exp": False,
                "verify_nbf": False,
                "verify_iat": False,
                "verify_aud": False,
            },
        )
    except jwt.InvalidTokenError:
        return [
            _finding(
                "MALFORMED_JWT",
                "HIGH",
                "No se pudieron decodificar la cabecera o los claims JWT.",
                "Rechazar el token y registrar el fallo de validación sin aceptar sus claims.",
                1,
            )
        ]

    algorithm = str(header.get("alg") or "")
    if algorithm.lower() == "none" or not algorithm or not parts[2]:
        findings.append(
            _finding(
                "JWT_ALG_NONE",
                "CRITICAL",
                "El token usa alg=none, no declara algoritmo o carece de firma.",
                "Rechazar alg=none y exigir una lista blanca de algoritmos y firma válida.",
                1,
            )
        )

    for url_header in ("jku", "x5u"):
        if url_header in header:
            findings.append(
                _finding(
                    "JWT_KEY_URL_SSRF",
                    "HIGH",
                    f"La cabecera {url_header} puede inducir descarga remota de claves.",
                    "Ignorar URLs dinámicas de claves y fijar un JWKS confiable.",
                    1,
                )
            )

    now = time.time()
    expiration = claims.get("exp")
    if expiration is None:
        findings.append(
            _finding(
                "JWT_MISSING_EXPIRATION",
                "HIGH",
                "El token no define exp y puede no expirar automáticamente.",
                "Emitir access tokens con exp de 15 minutos como máximo.",
                1,
            )
        )
    else:
        try:
            if isinstance(expiration, bool):
                raise ValueError
            numeric_expiration = float(expiration)
            if not math.isfinite(numeric_expiration):
                raise ValueError
            if numeric_expiration <= now:
                findings.append(
                    _finding(
                        "JWT_EXPIRED",
                        "MEDIUM",
                        "El token está expirado.",
                        "Rechazar tokens expirados y aplicar como máximo 15 minutos de vigencia.",
                        1,
                    )
                )
        except (TypeError, ValueError):
            findings.append(
                _finding(
                    "JWT_INVALID_EXPIRATION",
                    "HIGH",
                    "El claim exp no es una fecha numérica válida.",
                    "Rechazar exp inválido y emitir NumericDate en segundos.",
                    1,
                )
            )

    if not claims.get("jti"):
        findings.append(
            _finding(
                "JWT_MISSING_JTI",
                "MEDIUM",
                "El token no tiene identificador jti para revocación y detección de reúso.",
                "Incluir jti UUIDv4, iat y exp de 15 minutos en cada token.",
                1,
            )
        )

    if algorithm.upper() in {"HS256", "HS384", "HS512"} and parts[2]:
        for candidate in _WEAK_JWT_SECRETS:
            try:
                jwt.decode(
                    token,
                    candidate,
                    algorithms=[algorithm.upper()],
                    options={
                        "verify_exp": False,
                        "verify_nbf": False,
                        "verify_iat": False,
                        "verify_aud": False,
                    },
                )
            except jwt.InvalidTokenError:
                continue
            findings.append(
                _finding(
                    "JWT_WEAK_SECRET",
                    "CRITICAL",
                    "La firma HMAC se verificó con un secreto débil de diccionario.",
                    "Rotar el secreto por una clave aleatoria de al menos 256 bits y revocar tokens.",
                    1,
                )
            )
            break
    return findings


def _internal_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_reserved
        or address.is_multicast
        or address.is_unspecified
    )


def _hostname_is_internal(hostname: str) -> bool:
    normalized = hostname.rstrip(".").lower()
    try:
        return _internal_address(ipaddress.ip_address(normalized.strip("[]")))
    except ValueError:
        return (
            normalized == "localhost"
            or normalized.endswith((".localhost", ".local", ".internal"))
            or normalized in {"metadata.google.internal", "metadata.azure.internal"}
            or normalized.isdigit()
            or normalized.startswith("0x")
            or "%" in normalized
        )


def _url_static_findings(url: str) -> tuple[list[AuditFinding], str, int, bool]:
    findings: list[AuditFinding] = []
    try:
        parsed = urlsplit(url)
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        hostname = parsed.hostname or ""
        if parsed.scheme not in {"http", "https"} or not hostname:
            raise ValueError
    except ValueError:
        return [
            _finding(
                "MALFORMED_URL",
                "MEDIUM",
                "La URL no tiene un esquema, host o puerto válido.",
                "Rechazar URLs mal formadas y permitir únicamente HTTP/HTTPS.",
                1,
            )
        ], "", 0, True

    blocked = False
    hostname = hostname.rstrip(".").lower()
    if parsed.username is not None or parsed.password is not None:
        findings.append(
            _finding(
                "URL_EMBEDDED_CREDENTIALS",
                "HIGH",
                "La URL contiene credenciales que pueden filtrarse en logs.",
                "Eliminar credenciales de la URL y usar cabeceras o un gestor de secretos.",
                1,
            )
        )
    if parsed.scheme == "http":
        findings.append(
            _finding(
                "INSECURE_HTTP_URL",
                "MEDIUM",
                "La URL usa HTTP sin cifrado TLS.",
                "Migrar el destino a HTTPS y validar certificados.",
                1,
            )
        )

    blocked = _hostname_is_internal(hostname)
    if blocked:
        findings.append(
            _finding(
                "SSRF_INTERNAL_TARGET",
                "CRITICAL",
                "El destino apunta a loopback, red privada o metadata interna.",
                "Bloquear el destino y aplicar validación de todas las IP resueltas.",
                1,
            )
        )

    for values in parse_qs(parsed.query).values():
        for value in values:
            nested = urlsplit(value)
            nested_hostname = nested.hostname or ""
            if nested.scheme in {"http", "https"} and _hostname_is_internal(
                nested_hostname
            ):
                blocked = True
                findings.append(
                    _finding(
                        "SSRF_NESTED_TARGET",
                        "CRITICAL",
                        "Un parámetro de la URL contiene un destino interno.",
                        "Rechazar parámetros de redirección o proxy hacia redes internas.",
                        1,
                    )
                )
                break
    return findings, hostname, port, blocked


def _unsigned_jwt() -> str:
    def encode(data: dict[str, Any]) -> str:
        raw = json.dumps(data, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    now = int(time.time())
    return (
        f"{encode({'alg': 'none', 'typ': 'JWT'})}."
        f"{encode({'sub': 'hermes-probe', 'iat': now, 'exp': now + 900, 'jti': str(uuid.uuid4())})}."
    )


async def _probe_url(url: str) -> list[AuditFinding]:
    findings: list[AuditFinding] = []
    origin = "https://hermes-iam.invalid"
    try:
        async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
            options = await client.options(
                url,
                headers={"Origin": origin, "Access-Control-Request-Method": "GET"},
            )
            allow_origin = options.headers.get("access-control-allow-origin", "")
            credentials = options.headers.get(
                "access-control-allow-credentials", ""
            ).lower()
            if allow_origin == "*" or (allow_origin == origin and credentials == "true"):
                findings.append(
                    _finding(
                        "INSECURE_CORS",
                        "HIGH" if credentials == "true" else "MEDIUM",
                        "El endpoint permite un origen CORS comodín o reflejado con credenciales.",
                        "Restringir CORS a orígenes explícitos y evitar credenciales con comodines.",
                        1,
                    )
                )
            response = await client.get(
                url,
                headers={"Authorization": f"Bearer {_unsigned_jwt()}", "Origin": origin},
            )
            if response.status_code not in {401, 403}:
                findings.append(
                    _finding(
                        "JWT_NONE_NOT_REJECTED",
                        "MEDIUM",
                        f"El endpoint no rechazó explícitamente alg=none (HTTP {response.status_code}).",
                        "Verificar en rutas protegidas que alg=none siempre devuelva 401 o 403.",
                        1,
                    )
                )
    except (httpx.HTTPError, ValueError):
        logger.info("No se pudo completar el probe HTTP del destino auditado.")
    return findings


async def _audit_url(url: str, probe: bool) -> list[AuditFinding]:
    findings, hostname, port, blocked = _url_static_findings(url)
    if not probe or blocked or not hostname:
        return _deduplicate(findings)

    try:
        addresses = await asyncio.to_thread(
            socket.getaddrinfo,
            hostname,
            port,
            type=socket.SOCK_STREAM,
        )
        if any(
            _internal_address(ipaddress.ip_address(str(item[4][0])))
            for item in addresses
        ):
            findings.append(
                _finding(
                    "SSRF_DNS_INTERNAL_TARGET",
                    "CRITICAL",
                    "El host público se resolvió a una IP privada, loopback o metadata.",
                    "Bloquear la resolución interna y volver a validar en cada conexión.",
                    1,
                )
            )
            return _deduplicate(findings)
    except (socket.gaierror, ValueError, OSError):
        return _deduplicate(findings)

    findings.extend(await _probe_url(url))
    return _deduplicate(findings)


async def audit_code(
    snippet: str,
    *,
    probe_urls: bool = True,
    use_semgrep: bool = True,
) -> list[AuditFinding]:
    """Detecta automáticamente JWT, URL o código y devuelve hallazgos normalizados."""
    content = snippet.strip()
    if content.lower().startswith("bearer "):
        content = content[7:].strip()
    if content.startswith("eyJ"):
        return _deduplicate(_audit_jwt(content))
    if content.startswith(("http://", "https://")):
        return await _audit_url(content, probe_urls)

    findings: list[AuditFinding] = []
    if use_semgrep and content:
        findings.extend(await _semgrep_findings(content))
    findings.extend(_heuristic_code_findings(content))
    return _deduplicate(findings)


__all__ = ["AuditFinding", "audit_code"]
