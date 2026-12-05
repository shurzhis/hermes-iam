"""Auditoría Purple Team de endpoints HTTP y código backend."""

from __future__ import annotations

import asyncio
import base64
import ipaddress
import json
import logging
import re
import socket
import time
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal
from urllib.parse import urlsplit, urlunsplit

import httpx

logger = logging.getLogger(__name__)

Decision = Literal["ALLOW", "REQUIRE_MFA", "BLOCK_AND_REVOKE"]
Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
_SEVERITY_RISK: dict[Severity, float] = {
    "CRITICAL": 100.0,
    "HIGH": 80.0,
    "MEDIUM": 50.0,
    "LOW": 20.0,
}
_METADATA_ADDRESS = ipaddress.ip_address("169.254.169.254")
_MAX_URL_CHARS = 2048
_MAX_CODE_CHARS = 100_000

API1 = "OWASP API1:2023 - Broken Object Level Authorization"
API2 = "OWASP API2:2023 - Broken Authentication"
API5 = "OWASP API5:2023 - Broken Function Level Authorization"
API7 = "OWASP API7:2023 - Server Side Request Forgery"
API8 = "OWASP API8:2023 - Security Misconfiguration"
A05 = "OWASP A05:2025 - Injection"
A08 = "OWASP A08:2025 - Software or Data Integrity Failures"


@dataclass(frozen=True, slots=True)
class APIFinding:
    attack_type: str
    severity: Severity
    owasp: str
    message: str
    remediation: str
    line: int | None = None


class _MetadataTargetError(RuntimeError):
    """El destino explícito o su DNS apunta a metadata cloud."""


class _TargetUnavailableError(RuntimeError):
    """No fue posible resolver el destino antes del sondeo."""


def _contract_result(
    *,
    decision: Decision,
    risk_score: float,
    attack_detected: bool,
    attack_type: str | None,
    ai_diagnosis: str,
    remediation: str | None,
) -> dict[str, Any]:
    return {
        "decision": decision,
        "risk_score": float(risk_score),
        "attack_detected": attack_detected,
        "attack_type": attack_type,
        "ai_diagnosis": ai_diagnosis,
        "remediation": remediation,
        "alert_dispatched": False,
    }


def _operational_result(message: str) -> dict[str, Any]:
    return _contract_result(
        decision="REQUIRE_MFA",
        risk_score=50.0,
        attack_detected=False,
        attack_type=None,
        ai_diagnosis=f"{API8}: {message}",
        remediation=(
            "Verificar la URL, la resolución DNS y que el servicio de desarrollo esté "
            "escuchando. Repetir el sondeo sin seguir redirecciones ni aportar credenciales."
        ),
    )


def _line_number(content: str, position: int) -> int:
    return content.count("\n", 0, position) + 1


def _is_metadata(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return address == _METADATA_ADDRESS or getattr(address, "ipv4_mapped", None) == _METADATA_ADDRESS


async def _validated_target(raw_url: str) -> str:
    """Permite destinos públicos/locales y bloquea solo metadata cloud."""
    candidate = raw_url.strip()
    if not candidate or len(candidate) > _MAX_URL_CHARS:
        raise ValueError("La URL está vacía o supera 2048 caracteres.")
    try:
        parsed = urlsplit(candidate)
        hostname = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError as exc:
        raise ValueError("La URL tiene un host o puerto inválido.") from exc
    if parsed.scheme not in {"http", "https"} or not hostname:
        raise ValueError("Solo se admiten URLs HTTP/HTTPS con hostname.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("No se admiten credenciales embebidas en la URL.")

    try:
        direct_address = ipaddress.ip_address(hostname.strip("[]"))
    except ValueError:
        direct_address = None
    if direct_address is not None:
        addresses = [direct_address]
    else:
        try:
            resolved = await asyncio.to_thread(
                socket.getaddrinfo,
                hostname,
                port,
                type=socket.SOCK_STREAM,
            )
        except (socket.gaierror, OSError) as exc:
            raise _TargetUnavailableError(
                "No se pudo resolver el hostname del endpoint."
            ) from exc
        addresses = []
        for item in resolved:
            try:
                addresses.append(ipaddress.ip_address(str(item[4][0])))
            except (ValueError, IndexError):
                continue
    if any(_is_metadata(address) for address in addresses):
        raise _MetadataTargetError
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", parsed.query, ""))


def _unsigned_jwt() -> str:
    def encode(value: Mapping[str, Any]) -> str:
        raw = json.dumps(value, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    now = int(time.time())
    return (
        f"{encode({'alg': 'none', 'typ': 'JWT'})}."
        f"{encode({'sub': 'hermes-api-probe', 'iat': now, 'exp': now + 900, 'jti': str(uuid.uuid4())})}."
    )


def _successful(response: httpx.Response | None) -> bool:
    return response is not None and 200 <= response.status_code < 300


async def _probe_endpoint(url: str) -> tuple[list[APIFinding], int]:
    findings: list[APIFinding] = []
    errors = 0
    parsed = urlsplit(url)
    origin = urlunsplit((parsed.scheme, parsed.netloc, "", "", ""))
    cors_headers = {
        "Origin": "https://hermes-iam.invalid",
        "Access-Control-Request-Method": "GET",
    }
    base_headers = {"Accept": "application/json", "User-Agent": "Hermes-IAM-API-Audit/1.0"}

    async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
        async def request(
            label: str,
            method: str,
            target: str,
            headers: Mapping[str, str] | None = None,
        ) -> tuple[str, httpx.Response | None]:
            nonlocal errors
            try:
                response = await client.request(
                    method,
                    target,
                    headers={**base_headers, **dict(headers or {})},
                )
                return label, response
            except (httpx.HTTPError, OSError, ValueError):
                errors += 1
                return label, None

        requests = [
            request("baseline", "GET", url),
            request("options", "OPTIONS", url, cors_headers),
            request(
                "unsigned",
                "GET",
                url,
                {"Authorization": f"Bearer {_unsigned_jwt()}"},
            ),
            request(
                "put",
                "PUT",
                url,
                {"Content-Type": "application/json"},
            ),
            request("delete", "DELETE", url),
        ]
        for route in ("/docs", "/openapi.json", "/actuator", "/debug"):
            requests.append(request(f"route:{route}", "GET", f"{origin}{route}"))
        responses = dict(await asyncio.gather(*requests))

    baseline = responses["baseline"]
    if _successful(baseline):
        findings.append(
            APIFinding(
                "API_UNAUTHENTICATED_ACCESS",
                "HIGH",
                f"{API1} / {API2}",
                f"GET {url} respondió HTTP {baseline.status_code} sin autenticación.",
                "Exigir autenticación y autorización por objeto en la ruta; devolver 401/403 al principal anónimo.",
            )
        )

    unsigned = responses["unsigned"]
    if _successful(unsigned):
        findings.append(
            APIFinding(
                "JWT_ALG_NONE_ACCEPTED",
                "CRITICAL",
                API2,
                f"El endpoint aceptó un JWT alg=none con HTTP {unsigned.status_code}.",
                "Rechazar alg=none y fijar una lista blanca de algoritmos, firma y claims exp/iat/jti.",
            )
        )

    for label, method in (("put", "PUT"), ("delete", "DELETE")):
        response = responses[label]
        if _successful(response):
            findings.append(
                APIFinding(
                    "API_VERB_TAMPERING",
                    "CRITICAL",
                    f"{API5} / {API2}",
                    f"{method} sin autenticación obtuvo HTTP {response.status_code}.",
                    f"Aplicar autorización de función a {method}, rechazar principales anónimos y revisar efectos producidos durante el sondeo.",
                )
            )

    options = responses["options"]
    if options is not None:
        allow_origin = options.headers.get("access-control-allow-origin", "").strip()
        credentials = options.headers.get("access-control-allow-credentials", "").lower()
        if allow_origin == "*" and credentials == "true":
            findings.append(
                APIFinding(
                    "API_INSECURE_CORS",
                    "HIGH",
                    API8,
                    "CORS combina Access-Control-Allow-Origin: * con credenciales.",
                    "Sustituir el comodín por orígenes HTTPS explícitos y mantener credenciales solo para orígenes autorizados.",
                )
            )

    if baseline is not None:
        missing = []
        if urlsplit(url).scheme == "https" and "strict-transport-security" not in baseline.headers:
            missing.append("Strict-Transport-Security")
        for header, label in (
            ("x-content-type-options", "X-Content-Type-Options"),
            ("content-security-policy", "Content-Security-Policy"),
            ("cache-control", "Cache-Control"),
        ):
            if header not in baseline.headers:
                missing.append(label)
        if missing:
            findings.append(
                APIFinding(
                    "API_SECURITY_HEADERS_MISSING",
                    "MEDIUM",
                    API8,
                    "Faltan cabeceras de seguridad: " + ", ".join(missing) + ".",
                    "Añadir HSTS en HTTPS, nosniff, una CSP restrictiva y Cache-Control: no-store mediante middleware.",
                )
            )

    for route in ("/docs", "/openapi.json", "/actuator", "/debug"):
        response = responses[f"route:{route}"]
        if _successful(response):
            severity: Severity = "HIGH" if route in {"/actuator", "/debug"} else "MEDIUM"
            findings.append(
                APIFinding(
                    "API_SENSITIVE_ROUTE_EXPOSED",
                    severity,
                    API8,
                    f"La ruta sensible {route} es accesible anónimamente (HTTP {response.status_code}).",
                    f"Desactivar {route} en producción o protegerlo con autenticación, autorización y segmentación de red.",
                )
            )
    return findings, errors


def _frameworks(code: str) -> set[str]:
    lowered = code.lower()
    frameworks: set[str] = set()
    if (
        any(marker in lowered for marker in ("fastapi", "from starlette", "apirouter"))
        or re.search(r"@(app|router)\.(get|post|put|patch|delete|options|head)\s*\(", code, re.IGNORECASE)
    ):
        frameworks.add("FASTAPI")
    if (
        any(marker in lowered for marker in ("django", "rest_framework", "ninjaapi", "jsonresponse", "@api_view"))
        or re.search(r"@api\.(get|post|put|patch|delete|options|head)\s*\(", code, re.IGNORECASE)
    ):
        frameworks.add("DJANGO")
    if (
        any(marker in lowered for marker in ("springframework", "@restcontroller"))
        or re.search(r"@(Get|Post|Put|Patch|Delete|Request)Mapping\b", code)
    ):
        frameworks.add("SPRING")
    if (
        any(marker in lowered for marker in ("net/http", "http.handlefunc", "gin-gonic", "labstack/echo"))
        or re.search(r"\b\w+\.(?:GET|POST|PUT|PATCH|DELETE|Handle|HandleFunc)\s*\(", code)
    ):
        frameworks.add("GO")
    return frameworks


def _global_auth(code: str, framework: str) -> bool:
    if framework == "FASTAPI":
        return bool(
            re.search(r"FastAPI\s*\([^)]*dependencies\s*=\s*\[\s*(?:Depends|Security)\s*\(", code, re.DOTALL)
            or re.search(r"add_middleware\s*\(\s*AuthenticationMiddleware", code)
        )
    if framework == "DJANGO":
        return "LoginRequiredMiddleware" in code or bool(
            re.search(r"DEFAULT_PERMISSION_CLASSES.*?IsAuthenticated", code, re.DOTALL)
        )
    if framework == "SPRING":
        authenticated = re.search(r"anyRequest\s*\(\s*\)\s*\.authenticated\s*\(", code)
        public = re.search(r"anyRequest\s*\(\s*\)\s*\.permitAll\s*\(", code)
        return bool(authenticated and not public)
    if framework == "GO":
        return bool(re.search(r"\.Use\s*\([^\n]*(?:Auth|JWT|RequireAuth|LoginRequired)", code))
    return False


def _window_has_auth(window: str, code: str, framework: str) -> bool:
    if re.search(r"AllowAny|permitAll\s*\(", window, re.IGNORECASE):
        return False
    if _global_auth(code, framework):
        return True
    if re.search(r"Depends\s*\(|Security\s*\(|IsAuthenticated|login_required|permission_required|PreAuthorize|Secured|RolesAllowed", window):
        return True
    return bool(re.search(r"\bauth\s*=\s*(?!None\b)[A-Za-z_]", window))


def _endpoint_static_findings(code: str) -> list[APIFinding]:
    findings: list[APIFinding] = []
    frameworks = _frameworks(code)
    lines = code.splitlines()
    reported: set[tuple[str, int]] = set()

    def add(framework: str, line: int, route: str) -> None:
        key = (framework, line)
        if key in reported:
            return
        reported.add(key)
        findings.append(
            APIFinding(
                "API_ENDPOINT_WITHOUT_AUTH",
                "HIGH",
                f"{API2} / {API5}",
                f"Endpoint {framework} sin autenticación/autorización explícita ({route}).",
                "Proteger la ruta con autenticación verificada y autorización de función/objeto; no confiar solo en ocultar su URL.",
                line,
            )
        )

    for index, line in enumerate(lines):
        route_match = re.search(
            r"@(app|router|api)\.(get|post|put|patch|delete|options|head)\s*\(",
            line,
            re.IGNORECASE,
        )
        if route_match:
            framework = "FASTAPI" if "FASTAPI" in frameworks else "DJANGO"
            if framework in frameworks:
                window = "\n".join(lines[index : index + 9])
                if not _window_has_auth(window, code, framework):
                    add(framework, index + 1, route_match.group(0).rstrip("("))

        if "DJANGO" in frameworks and re.search(r"@api_view\s*\(", line):
            window = "\n".join(lines[index : index + 9])
            if not _window_has_auth(window, code, "DJANGO"):
                add("DJANGO", index + 1, "@api_view")

        if "DJANGO" in frameworks:
            function = re.match(r"^\s*(?:async\s+)?def\s+\w+\s*\(([^)]*request[^)]*)\)\s*:", line)
            if function:
                window = "\n".join(lines[max(0, index - 4) : index + 1])
                body = "\n".join(lines[index + 1 : index + 18])
                if (
                    re.search(r"JsonResponse|HttpResponse|Response\s*\(", body)
                    and not _window_has_auth(window, code, "DJANGO")
                ):
                    add("DJANGO", index + 1, "vista Django con request")

        if "SPRING" in frameworks and re.search(
            r"@(GetMapping|PostMapping|PutMapping|PatchMapping|DeleteMapping|RequestMapping)\b", line
        ):
            window = "\n".join(lines[max(0, index - 4) : index + 9])
            if not _window_has_auth(window, code, "SPRING"):
                add("SPRING", index + 1, line.strip())

        if "GO" in frameworks and re.search(
            r"(?:http\.(?:Handle|HandleFunc)|\b\w+\.(?:GET|POST|PUT|PATCH|DELETE|Handle|HandleFunc))\s*\(",
            line,
        ):
            if not _global_auth(code, "GO") and not re.search(
                r"AuthMiddleware|RequireAuth|JWTAuth|LoginRequired", line, re.IGNORECASE
            ):
                add("GO", index + 1, line.strip()[:140])
    return findings


def _static_findings(code: str) -> list[APIFinding]:
    findings: list[APIFinding] = []
    checks = (
        (
            "OS_COMMAND_INJECTION",
            "CRITICAL",
            A05,
            r"\bsubprocess\s*\.\s*(?:run|Popen|call|check_call|check_output)\s*\([^)]*\bshell\s*=\s*True",
            "subprocess ejecuta un shell con shell=True.",
            "Usar listas de argumentos fijas, shell=False, timeout y validación estricta de entrada.",
        ),
        (
            "OS_COMMAND_INJECTION",
            "CRITICAL",
            A05,
            r"\bos\s*\.\s*system\s*\(",
            "os.system ejecuta comandos mediante el shell.",
            "Reemplazar os.system por subprocess.run con argumentos separados y shell=False.",
        ),
        (
            "UNSAFE_DESERIALIZATION",
            "CRITICAL",
            A08,
            r"\bpickle\s*\.\s*(?:loads|load)\s*\(",
            "pickle puede instanciar objetos y ejecutar código al deserializar.",
            "Sustituir pickle por JSON con validación de tipos, tamaño y esquema.",
        ),
        (
            "SQL_INJECTION",
            "HIGH",
            A05,
            r"\b(?:execute|executemany|raw|query|exec|createQuery|createNativeQuery)\s*\(\s*(?:f[\"']|[^)\n]*\+)",
            "Consulta SQL construida con interpolación o concatenación.",
            "Usar consultas parametrizadas/prepared statements y separar siempre valores del texto SQL.",
        ),
        (
            "SSRF",
            "HIGH",
            API7,
            r"(?:\b(?:requests|httpx|http)\.(?:get|post|put|patch|delete)\s*\(\s*[A-Za-z_]\w*\s*[,)]|\brestTemplate\.\w+\s*\(\s*[A-Za-z_]\w*\s*[,)]|\bhttp\.NewRequest\s*\([^)]*,\s*[A-Za-z_]\w*\s*[,)]|169\.254\.169\.254)",
            "Destino HTTP variable o endpoint de metadata sin una política de salida visible.",
            "Aplicar allowlist de hosts, validar cada IP resuelta, bloquear metadata y deshabilitar redirecciones.",
        ),
    )
    for attack_type, severity, owasp, pattern, message, remediation in checks:
        for match in re.finditer(pattern, code, re.IGNORECASE | re.DOTALL):
            findings.append(
                APIFinding(
                    attack_type,
                    severity,
                    owasp,
                    message,
                    remediation,
                    _line_number(code, match.start()),
                )
            )

    for match in re.finditer(r"\byaml\s*\.\s*load\s*\(([^)]*)\)", code, re.IGNORECASE | re.DOTALL):
        if not re.search(r"(?:C?SafeLoader)", match.group(1), re.IGNORECASE):
            findings.append(
                APIFinding(
                    "UNSAFE_YAML_LOAD",
                    "CRITICAL",
                    A08,
                    "yaml.load no usa SafeLoader/CSafeLoader.",
                    "Usar yaml.safe_load o SafeLoader y validar el esquema resultante.",
                    _line_number(code, match.start()),
                )
            )
    findings.extend(_endpoint_static_findings(code))
    return findings


_FASTAPI_ARTIFACT = '''### Middleware corregido FastAPI
```python
import os
import jwt
from fastapi import Depends, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
bearer = HTTPBearer(auto_error=True)

async def authenticated(
    credentials: HTTPAuthorizationCredentials = Depends(bearer),
) -> dict:
    return jwt.decode(
        credentials.credentials,
        os.environ["JWT_SECRET"],
        algorithms=["HS256"],
        options={"require": ["exp", "iat", "jti"]},
    )

@app.middleware("http")
async def secure_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    response.headers["Cache-Control"] = "no-store"
    if request.url.scheme == "https":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response

app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://iam.example.com"],
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type"],
)
```'''

_DJANGO_ARTIFACT = '''### Configuración y middleware corregidos Django/DRF
```python
# settings.py
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.auth.middleware.LoginRequiredMiddleware",
    "api.middleware.SecurityHeadersMiddleware",
]
REST_FRAMEWORK = {
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
}
SECURE_HSTS_SECONDS = 31536000
SECURE_CONTENT_TYPE_NOSNIFF = True

# api/middleware.py
class SecurityHeadersMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        response.headers["Cache-Control"] = "no-store"
        return response
```'''

_SPRING_ARTIFACT = '''### SecurityFilterChain corregido Spring Boot
```java
@Bean
SecurityFilterChain apiSecurity(HttpSecurity http) throws Exception {
    return http
        .authorizeHttpRequests(auth -> auth
            .requestMatchers("/docs", "/openapi.json", "/actuator", "/debug").denyAll()
            .anyRequest().authenticated())
        .oauth2ResourceServer(oauth2 -> oauth2.jwt(Customizer.withDefaults()))
        .headers(headers -> headers
            .contentTypeOptions(Customizer.withDefaults())
            .contentSecurityPolicy(csp -> csp.policyDirectives("default-src 'none'; frame-ancestors 'none'"))
            .cacheControl(Customizer.withDefaults()))
        .cors(cors -> cors.configurationSource(request -> {
            var config = new CorsConfiguration();
            config.setAllowedOrigins(List.of("https://iam.example.com"));
            config.setAllowedMethods(List.of("GET", "POST"));
            config.setAllowCredentials(true);
            return config;
        }))
        .build();
}
```'''

_GO_ARTIFACT = '''### Middleware corregido Go
```go
func requireAuth(next http.HandlerFunc) http.HandlerFunc {
    return func(w http.ResponseWriter, r *http.Request) {
        raw := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
        token, err := jwt.Parse(raw, func(token *jwt.Token) (any, error) {
            if token.Method != jwt.SigningMethodHS256 {
                return nil, fmt.Errorf("algoritmo JWT no permitido")
            }
            return []byte(os.Getenv("JWT_SECRET")), nil
        }, jwt.WithValidMethods([]string{"HS256"}), jwt.WithExpirationRequired(), jwt.WithIssuedAt())
        if raw == "" || err != nil || !token.Valid {
            http.Error(w, "unauthorized", http.StatusUnauthorized)
            return
        }
        next.ServeHTTP(w, r)
    }
}

func secureHeaders(next http.Handler) http.Handler {
    return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        w.Header().Set("X-Content-Type-Options", "nosniff")
        w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
        w.Header().Set("Cache-Control", "no-store")
        next.ServeHTTP(w, r)
    })
}
```'''

_SAFE_BACKEND_ARTIFACT = '''### Primitivas backend corregidas
```python
import json
import subprocess
import yaml

completed = subprocess.run(
    ["semgrep", "scan", "--config", "rules/iam_appsec_rules.yaml", "src/"],
    shell=False,
    check=True,
    capture_output=True,
    text=True,
    timeout=30,
)
data = json.loads(raw_json)
config = yaml.safe_load(raw_yaml)
with connection.cursor() as cursor:
    cursor.execute("SELECT id FROM users WHERE email = %s", (email,))

# SSRF: exigir ALLOWED_OUTBOUND_HOSTS y rechazar cualquier IP resuelta
# igual a 169.254.169.254; usar follow_redirects=False y timeout=5.0.
```'''


def _build_remediation(findings: list[APIFinding], code: str) -> str:
    explanations = list(
        dict.fromkeys(f"{finding.owasp}: {finding.remediation}" for finding in findings)
    )
    artifacts: list[str] = []
    attack_types = {finding.attack_type for finding in findings}
    api_attacks = {
        "API_UNAUTHENTICATED_ACCESS",
        "JWT_ALG_NONE_ACCEPTED",
        "API_VERB_TAMPERING",
        "API_INSECURE_CORS",
        "API_SECURITY_HEADERS_MISSING",
        "API_SENSITIVE_ROUTE_EXPOSED",
        "API_ENDPOINT_WITHOUT_AUTH",
    }
    if attack_types & api_attacks:
        frameworks = _frameworks(code)
        if not frameworks:
            frameworks = {"FASTAPI"}
        for framework in sorted(frameworks):
            artifact = {
                "FASTAPI": _FASTAPI_ARTIFACT,
                "DJANGO": _DJANGO_ARTIFACT,
                "SPRING": _SPRING_ARTIFACT,
                "GO": _GO_ARTIFACT,
            }.get(framework)
            if artifact:
                artifacts.append(artifact)
    if attack_types & {
        "OS_COMMAND_INJECTION",
        "UNSAFE_DESERIALIZATION",
        "UNSAFE_YAML_LOAD",
        "SQL_INJECTION",
        "SSRF",
        "METADATA_TARGET_BLOCKED",
    }:
        artifacts.append(_SAFE_BACKEND_ARTIFACT)
    return (
        "### Explicación y solución\n- "
        + "\n- ".join(explanations)
        + "\n\n"
        + "\n\n".join(artifacts)
    )


def _ranked(findings: list[APIFinding]) -> list[APIFinding]:
    unique: dict[tuple[str, int | None, str], APIFinding] = {}
    for finding in findings:
        key = (finding.attack_type, finding.line, finding.message)
        current = unique.get(key)
        if current is None or _SEVERITY_RISK[finding.severity] > _SEVERITY_RISK[current.severity]:
            unique[key] = finding
    return sorted(
        unique.values(),
        key=lambda item: (_SEVERITY_RISK[item.severity], -(item.line or 0)),
        reverse=True,
    )


def _as_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in {0, 1}:
        return bool(value)
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in {"1", "true", "yes", "on"}:
            return True
        if normalized in {"0", "false", "no", "off"}:
            return False
    return None


async def audit_api_endpoint(
    payload: Mapping[str, Any] | str | None = None,
    **options: Any,
) -> dict[str, Any]:
    """Sondea una URL y/o analiza backend, devolviendo exactamente siete campos."""
    if isinstance(payload, str):
        params = {"url" if payload.strip().startswith(("http://", "https://")) else "code_snippet": payload}
    else:
        params = dict(payload or {})
    params.update(options)
    raw_url = str(params.get("url") or params.get("endpoint") or params.get("target") or "").strip()
    code = str(
        params.get("code_snippet")
        or params.get("source_code")
        or params.get("snippet")
        or params.get("code")
        or ""
    )
    probe = _as_bool(params.get("probe", params.get("probe_urls", True)))
    if probe is None:
        return _operational_result("probe/probe_urls debe ser booleano.")
    if len(code) > _MAX_CODE_CHARS:
        return _operational_result("El código supera el límite de 100.000 caracteres.")
    if not raw_url and not code.strip():
        return _operational_result("Indica una URL HTTP/HTTPS o un fragmento de código backend.")

    findings: list[APIFinding] = []
    probe_errors = 0
    if raw_url and probe:
        try:
            target = await _validated_target(raw_url)
        except _MetadataTargetError:
            findings.append(
                APIFinding(
                    "METADATA_TARGET_BLOCKED",
                    "CRITICAL",
                    API7,
                    "Se bloqueó el destino 169.254.169.254 antes de emitir tráfico.",
                    "Mantener una allowlist de salida y bloquear metadata en cada resolución DNS y conexión.",
                )
            )
        except _TargetUnavailableError as exc:
            if not code.strip():
                return _operational_result(str(exc))
            probe_errors += 1
        except ValueError as exc:
            return _operational_result(str(exc))
        else:
            try:
                live_findings, probe_errors = await _probe_endpoint(target)
                findings.extend(live_findings)
            except Exception:
                logger.exception("Fallo controlado durante el sondeo del endpoint.")
                if not code.strip():
                    return _operational_result("No se pudo completar el sondeo HTTP de 5 segundos.")
                probe_errors += 1
    elif raw_url and not probe and not code.strip():
        return _operational_result("probe=False deja la auditoría sin evidencia; aporta código o habilita el sondeo.")

    if code.strip():
        findings.extend(_static_findings(code))
    ranked = _ranked(findings)
    if not ranked:
        if probe_errors:
            return _operational_result(
                f"El sondeo quedó incompleto ({probe_errors} solicitudes sin respuesta); no se afirma que el endpoint sea seguro."
            )
        return _contract_result(
            decision="ALLOW",
            risk_score=0.0,
            attack_detected=False,
            attack_type=None,
            ai_diagnosis=(
                f"{API8}: no se detectaron accesos anónimos, alg=none, verb tampering, "
                "CORS inseguro, cabeceras ausentes, rutas sensibles ni patrones backend inseguros en el alcance revisado."
            ),
            remediation=None,
        )

    risk_score = max(_SEVERITY_RISK[finding.severity] for finding in ranked)
    decision: Decision = "BLOCK_AND_REVOKE" if risk_score >= 70.0 else "REQUIRE_MFA"
    diagnosis_items = [
        f"[{finding.severity}] {finding.attack_type} ({finding.owasp}): {finding.message}"
        + (f" Línea {finding.line}." if finding.line else "")
        for finding in ranked[:12]
    ]
    if len(ranked) > 12:
        diagnosis_items.append(f"y {len(ranked) - 12} hallazgos adicionales")
    if probe_errors:
        diagnosis_items.append(f"{probe_errors} solicitudes no respondieron; la cobertura restante quedó incompleta")
    return _contract_result(
        decision=decision,
        risk_score=risk_score,
        attack_detected=True,
        attack_type=ranked[0].attack_type,
        ai_diagnosis="; ".join(diagnosis_items),
        remediation=_build_remediation(ranked, code),
    )


audit_api = audit_api_endpoint

__all__ = ["APIFinding", "audit_api", "audit_api_endpoint"]
