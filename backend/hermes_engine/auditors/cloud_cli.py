"""Auditoría multi-nube simulada y auditoría AWS real mediante AWS CLI."""

from __future__ import annotations

import asyncio
import json
import logging
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from hermes_engine.owasp import (
    owasp_diagnosis,
    owasp_query,
    owasp_remediation,
    search_owasp_context,
)

logger = logging.getLogger(__name__)

Decision = Literal["ALLOW", "REQUIRE_MFA", "BLOCK_AND_REVOKE"]
Provider = Literal["AWS", "AZURE", "GCP"]
_PROVIDERS: tuple[Provider, ...] = ("AWS", "AZURE", "GCP")

AWS_IAM_COMMAND = "aws iam get-account-authorization-details"
AWS_S3_COMMAND = "aws s3api get-bucket-acl --bucket corp-public-backups"
AWS_EC2_COMMAND = "aws ec2 describe-security-groups"
AWS_LIVE_IAM_COMMAND = "aws iam get-account-authorization-details --output json"
AWS_LIST_BUCKETS_COMMAND = "aws s3api list-buckets --output json"
AWS_LIVE_EC2_COMMAND = "aws ec2 describe-security-groups --output json"
AWS_CLI_TIMEOUT_SECONDS = 8.0
_AWS_PROFILE_PATTERN = re.compile(r"^[A-Za-z0-9.-]+$")
_PUBLIC_BLOCK_FLAGS = (
    "BlockPublicAcls",
    "IgnorePublicAcls",
    "BlockPublicPolicy",
    "RestrictPublicBuckets",
)
AZURE_ROLE_COMMAND = "az role definition list -o json"
AZURE_STORAGE_COMMAND = "az storage account list -o json"
AZURE_CONTAINER_COMMAND = (
    "az storage container list --account-name stpublicprod -o json"
)
AZURE_NSG_COMMAND = "az network nsg list -o json"
GCP_PROJECT_POLICY_COMMAND = "gcloud projects get-iam-policy hermes-prod --format=json"
GCP_BUCKET_POLICY_COMMAND = (
    "gcloud storage buckets get-iam-policy gs://corp-public-data --format=json"
)
GCP_FIREWALL_COMMAND = "gcloud compute firewall-rules list --format=json"

CLI_COMMANDS: dict[str, tuple[str, ...]] = {
    "AWS": (AWS_IAM_COMMAND, AWS_S3_COMMAND, AWS_EC2_COMMAND),
    "AZURE": (
        AZURE_ROLE_COMMAND,
        AZURE_STORAGE_COMMAND,
        AZURE_CONTAINER_COMMAND,
        AZURE_NSG_COMMAND,
    ),
    "GCP": (
        GCP_PROJECT_POLICY_COMMAND,
        GCP_BUCKET_POLICY_COMMAND,
        GCP_FIREWALL_COMMAND,
    ),
}

_SENSITIVE_PORTS = {
    22: "SSH",
    3389: "RDP",
    1433: "SQL Server",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    9200: "Elasticsearch",
    27017: "MongoDB",
}
_OPEN_SOURCES = {"0.0.0.0/0", "::/0", "*", "internet", "any"}
_PUBLIC_GCP_MEMBERS = {"allusers", "allauthenticatedusers"}
_PUBLIC_S3_GROUPS = {
    "http://acs.amazonaws.com/groups/global/allusers",
    "http://acs.amazonaws.com/groups/global/authenticatedusers",
}


@dataclass(frozen=True, slots=True)
class _Finding:
    attack_type: str
    weight: float
    message: str
    remediation: str
    source: str
    resource: str = ""
    port_spec: str = ""
    protocol: str = ""
    open_sources: tuple[str, ...] = ()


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


def _invalid_result(message: str) -> dict[str, Any]:
    return _contract_result(
        decision="REQUIRE_MFA",
        risk_score=50.0,
        attack_detected=False,
        attack_type=None,
        ai_diagnosis=message,
        remediation=(
            "Indicar provider=AWS, AZURE, GCP o ALL y JSON CLI/policy_json válido; "
            "no ejecutar acciones automáticas con una auditoría incompleta."
        ),
    )


class _AWSOperationalError(RuntimeError):
    """Fallo esperado de ejecutable, credenciales, red o JSON de AWS CLI."""


def _operational_result(message: str) -> dict[str, Any]:
    return _contract_result(
        decision="REQUIRE_MFA",
        risk_score=50.0,
        attack_detected=False,
        attack_type=None,
        ai_diagnosis=message,
        remediation=(
            "Instalar AWS CLI v2 y configurar un perfil con credenciales válidas y "
            "permisos de solo lectura. Revisar conectividad y repetir; no se ejecutó "
            "ninguna remediación ni comando de escritura."
        ),
    )


def _aws_outputs() -> dict[str, Any]:
    """Forma equivalente al JSON de AWS CLI v2, ya decodificado."""
    return {
        AWS_IAM_COMMAND: {
            "UserDetailList": [],
            "GroupDetailList": [],
            "RoleDetailList": [],
            "Policies": [
                {
                    "PolicyName": "LegacyFullAccess",
                    "Arn": "arn:aws:iam::123456789012:policy/LegacyFullAccess",
                    "DefaultVersionId": "v1",
                    "PolicyVersionList": [
                        {
                            "Document": {
                                "Version": "2012-10-17",
                                "Statement": [
                                    {
                                        "Sid": "UnrestrictedAdministrator",
                                        "Effect": "Allow",
                                        "Action": "*",
                                        "Resource": "*",
                                    }
                                ],
                            },
                            "IsDefaultVersion": True,
                        }
                    ],
                }
            ],
            "IsTruncated": False,
        },
        AWS_S3_COMMAND: {
            "Owner": {"DisplayName": "corp", "ID": "0123456789abcdef"},
            "Grants": [
                {
                    "Grantee": {
                        "Type": "Group",
                        "URI": "http://acs.amazonaws.com/groups/global/AllUsers",
                    },
                    "Permission": "READ",
                },
                {
                    "Grantee": {
                        "Type": "CanonicalUser",
                        "ID": "0123456789abcdef",
                    },
                    "Permission": "FULL_CONTROL",
                },
            ],
        },
        AWS_EC2_COMMAND: {
            "SecurityGroups": [
                {
                    "GroupId": "sg-0123456789abcdef0",
                    "GroupName": "prod-web-admin",
                    "IpPermissions": [
                        {
                            "IpProtocol": "tcp",
                            "FromPort": 22,
                            "ToPort": 22,
                            "IpRanges": [
                                {"CidrIp": "0.0.0.0/0", "Description": "Legacy admin"}
                            ],
                            "Ipv6Ranges": [],
                        },
                        {
                            "IpProtocol": "tcp",
                            "FromPort": 443,
                            "ToPort": 443,
                            "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
                            "Ipv6Ranges": [],
                        },
                    ],
                }
            ]
        },
    }


def _azure_outputs() -> dict[str, Any]:
    """Forma equivalente a ``az ... -o json`` para RBAC, Storage y NSG."""
    return {
        AZURE_ROLE_COMMAND: [
            {
                "roleName": "LegacySubscriptionRoot",
                "type": "CustomRole",
                "assignableScopes": [
                    "/subscriptions/00000000-0000-0000-0000-000000000000"
                ],
                "permissions": [
                    {
                        "actions": ["*"],
                        "notActions": [],
                        "dataActions": ["*"],
                        "notDataActions": [],
                    }
                ],
            }
        ],
        AZURE_STORAGE_COMMAND: [
            {
                "name": "stpublicprod",
                "resourceGroup": "rg-prod",
                "allowBlobPublicAccess": True,
                "enableHttpsTrafficOnly": True,
            }
        ],
        AZURE_CONTAINER_COMMAND: [
            {
                "name": "public-backups",
                "publicAccess": "container",
                "deleted": False,
            }
        ],
        AZURE_NSG_COMMAND: [
            {
                "name": "nsg-web-prod",
                "resourceGroup": "rg-prod",
                "securityRules": [
                    {
                        "name": "Allow-RDP-Internet",
                        "direction": "Inbound",
                        "access": "Allow",
                        "protocol": "Tcp",
                        "sourceAddressPrefix": "0.0.0.0/0",
                        "sourceAddressPrefixes": [],
                        "destinationPortRange": "3389",
                        "destinationPortRanges": [],
                    }
                ],
            }
        ],
    }


def _gcp_outputs() -> dict[str, Any]:
    """Forma equivalente a ``gcloud ... --format=json``."""
    return {
        GCP_PROJECT_POLICY_COMMAND: {
            "version": 1,
            "etag": "BwHermesDemo=",
            "bindings": [
                {
                    "role": "roles/owner",
                    "members": ["user:legacy-owner@example.com"],
                },
                {
                    "role": "roles/viewer",
                    "members": ["serviceAccount:ci@hermes-prod.iam.gserviceaccount.com"],
                },
            ],
        },
        GCP_BUCKET_POLICY_COMMAND: {
            "version": 1,
            "etag": "BwHermesBucket=",
            "bindings": [
                {
                    "role": "roles/storage.objectViewer",
                    "members": ["allUsers"],
                }
            ],
        },
        GCP_FIREWALL_COMMAND: [
            {
                "name": "legacy-ssh-world",
                "direction": "INGRESS",
                "priority": 1000,
                "disabled": False,
                "network": "projects/hermes-prod/global/networks/prod",
                "sourceRanges": ["0.0.0.0/0"],
                "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}],
            },
            {
                "name": "internal-https",
                "direction": "INGRESS",
                "disabled": False,
                "sourceRanges": ["10.0.0.0/8"],
                "allowed": [{"IPProtocol": "tcp", "ports": ["443"]}],
            },
        ],
    }


def emulate_cloud_cli(provider: str = "ALL") -> dict[str, Any]:
    """Devuelve objetos serializables a JSON, sin ejecutar procesos ni red."""
    normalized = provider.strip().upper()
    if normalized == "AWS":
        return _aws_outputs()
    if normalized == "AZURE":
        return _azure_outputs()
    if normalized == "GCP":
        return _gcp_outputs()
    if normalized == "ALL":
        outputs: dict[str, Any] = {}
        for name in _PROVIDERS:
            outputs.update(emulate_cloud_cli(name))
        return outputs
    raise ValueError("provider debe ser AWS, AZURE, GCP o ALL.")


# Alias semántico para consumidores que llamen a la emulación una simulación.
simulate_cloud_cli = emulate_cloud_cli


def _decoded(value: Any) -> Any:
    if isinstance(value, str):
        return json.loads(value)
    return value


def _items(value: Any) -> list[Any]:
    value = _decoded(value)
    if isinstance(value, Mapping) and isinstance(value.get("value"), list):
        return list(value["value"])
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return list(value)
    return []


def _has_star(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip() == "*"
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return any(isinstance(item, str) and item.strip() == "*" for item in value)
    return False


def _wildcard_policy_findings(document: Any, source: str) -> list[_Finding]:
    """Busca recursivamente Statement Effect=Allow, Action=* y Resource=*."""
    findings: list[_Finding] = []

    def visit(node: Any, path: str) -> None:
        if isinstance(node, Mapping):
            if "Statement" in node:
                statements = node["Statement"]
                if isinstance(statements, Mapping):
                    statements = [statements]
                if isinstance(statements, Sequence) and not isinstance(
                    statements, (str, bytes, bytearray)
                ):
                    for index, statement in enumerate(statements):
                        if not isinstance(statement, Mapping):
                            continue
                        if str(statement.get("Effect", "")).lower() != "allow":
                            continue
                        if _has_star(statement.get("Action")) and _has_star(
                            statement.get("Resource")
                        ):
                            findings.append(
                                _Finding(
                                    "CLOUD_IAM_WILDCARD_POLICY",
                                    100.0,
                                    f"{path}.Statement[{index}] concede Action='*' sobre Resource='*'.",
                                    "Sustituir la política *:* por acciones y recursos explícitos de mínimo privilegio, revisar sus principales y rotar credenciales si estuvo expuesta.",
                                    source,
                                )
                            )
            for key, value in node.items():
                if key != "Statement":
                    visit(value, f"{path}.{key}")
        elif isinstance(node, Sequence) and not isinstance(
            node, (str, bytes, bytearray)
        ):
            for index, value in enumerate(node):
                visit(value, f"{path}[{index}]")

    visit(_decoded(document), "policy_json" if source == "policy_json" else "AWS.IAM")
    return findings


def _is_open_source(value: Any) -> bool:
    return str(value or "").strip().lower() in _OPEN_SOURCES


def _port_assessment(specification: str, *, all_ports: bool = False) -> tuple[str, float]:
    spec = specification.strip()
    if all_ports or not spec or spec in {"*", "0-65535", "1-65535"}:
        return "todos los puertos", 95.0 if all_ports else 90.0

    sensitive: list[str] = []
    valid_spec = False
    for part in spec.split(","):
        match = re.fullmatch(r"\s*(\d+)(?:\s*-\s*(\d+))?\s*", part)
        if match is None:
            continue
        valid_spec = True
        start = int(match.group(1))
        end = int(match.group(2) or start)
        if start > end:
            start, end = end, start
        for port, label in _SENSITIVE_PORTS.items():
            if start <= port <= end:
                sensitive.append(f"{port}/{label}")
    if not valid_spec:
        return spec or "puerto desconocido", 45.0
    if sensitive:
        return f"puerto(s) {spec} ({', '.join(sensitive)})", 75.0
    return f"puerto(s) {spec}", 45.0


def _validated_aws_profile(value: Any) -> str:
    if value is None:
        return ""
    profile = str(value).strip()
    if not profile:
        return ""
    if _AWS_PROFILE_PATTERN.fullmatch(profile) is None:
        raise ValueError(
            "El perfil AWS solo puede contener caracteres alfanuméricos, guiones y puntos."
        )
    return profile


def _as_bool(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on"}
    return bool(value)


def _clean_aws_cli_error(value: Any) -> str:
    cleaned = " ".join(str(value or "").splitlines()).strip()
    return (cleaned or "error operativo sin detalle")[:500]


def _aws_failure_kind(detail: str) -> str:
    normalized = detail.lower()
    credential_markers = (
        "credential",
        "expiredtoken",
        "invalidclienttokenid",
        "unrecognizedclient",
        "signaturedoesnotmatch",
        "accessdenied",
        "unauthorized",
        "authfailure",
        "sso",
        "profile",
    )
    return (
        "credenciales/perfil/permisos AWS"
        if any(marker in normalized for marker in credential_markers)
        else "AWS CLI"
    )


async def _run_aws_json(arguments: tuple[str, ...], profile: str) -> Any:
    """Ejecuta AWS CLI sin shell y con un límite duro de ocho segundos."""
    argv = ["aws", *arguments, "--output", "json"]
    if profile:
        argv.extend(("--profile", profile))
    display_command = " ".join(argv)
    try:
        process = await asyncio.create_subprocess_exec(
            *argv,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except FileNotFoundError as exc:
        raise _AWSOperationalError(
            "AWS CLI no está instalado o el ejecutable 'aws' no está disponible en PATH."
        ) from exc
    except OSError as exc:
        raise _AWSOperationalError(
            f"No se pudo iniciar {display_command}: {_clean_aws_cli_error(exc)}"
        ) from exc

    try:
        stdout, stderr = await asyncio.wait_for(
            process.communicate(),
            timeout=AWS_CLI_TIMEOUT_SECONDS,
        )
    except TimeoutError as exc:
        try:
            process.kill()
        except ProcessLookupError:
            pass
        await process.communicate()
        raise _AWSOperationalError(
            f"{display_command} superó el timeout de 8 segundos."
        ) from exc

    if process.returncode != 0:
        detail = _clean_aws_cli_error(
            stderr.decode("utf-8", errors="replace")
            or f"exit_code={process.returncode}"
        )
        raise _AWSOperationalError(
            f"Fallo de {_aws_failure_kind(detail)} en {display_command}: {detail}"
        )
    try:
        return json.loads(stdout.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _AWSOperationalError(
            f"{display_command} devolvió una salida que no es JSON válido."
        ) from exc


async def _bucket_with_public_block(
    bucket: Mapping[str, Any],
    profile: str,
    semaphore: asyncio.Semaphore,
) -> dict[str, Any]:
    enriched = dict(bucket)
    if "PublicAccessBlockConfiguration" in bucket or "PublicAccessBlockStatus" in bucket:
        return enriched
    name = str(bucket.get("Name") or "").strip()
    if not name:
        raise _AWSOperationalError("aws s3api list-buckets devolvió un bucket sin Name.")
    async with semaphore:
        try:
            configuration = await _run_aws_json(
                ("s3api", "get-public-access-block", "--bucket", name),
                profile,
            )
        except _AWSOperationalError as exc:
            if "NoSuchPublicAccessBlockConfiguration" not in str(exc):
                raise
            enriched["PublicAccessBlockConfiguration"] = None
            enriched["PublicAccessBlockStatus"] = "NOT_CONFIGURED"
            return enriched
    if not isinstance(configuration, Mapping):
        raise _AWSOperationalError(
            f"get-public-access-block para {name} no devolvió un objeto JSON."
        )
    # AWS CLI envuelve las cuatro banderas en PublicAccessBlockConfiguration.
    nested_configuration = configuration.get(
        "PublicAccessBlockConfiguration",
        configuration,
    )
    if not isinstance(nested_configuration, Mapping):
        raise _AWSOperationalError(
            f"get-public-access-block para {name} devolvió una configuración inválida."
        )
    enriched["PublicAccessBlockConfiguration"] = dict(nested_configuration)
    enriched["PublicAccessBlockStatus"] = "CONFIGURED"
    return enriched


async def _live_aws_outputs(profile: str) -> dict[str, Any]:
    """Obtiene IAM, inventario S3 y Security Groups reales de solo lectura."""
    commands = (
        (AWS_IAM_COMMAND, ("iam", "get-account-authorization-details")),
        (AWS_LIST_BUCKETS_COMMAND, ("s3api", "list-buckets")),
        (AWS_EC2_COMMAND, ("ec2", "describe-security-groups")),
    )
    results = await asyncio.gather(
        *(_run_aws_json(arguments, profile) for _, arguments in commands),
        return_exceptions=True,
    )
    outputs: dict[str, Any] = {}
    for (label, _), result in zip(commands, results, strict=True):
        if isinstance(result, BaseException):
            if isinstance(result, _AWSOperationalError):
                raise result
            raise _AWSOperationalError(
                f"Fallo operativo en {label}: {_clean_aws_cli_error(result)}"
            )
        if not isinstance(result, Mapping):
            raise _AWSOperationalError(f"{label} no devolvió un objeto JSON raíz.")
        outputs[label] = dict(result)

    list_buckets = dict(outputs[AWS_LIST_BUCKETS_COMMAND])
    buckets = _items(list_buckets.get("Buckets", []))
    if any(not isinstance(bucket, Mapping) for bucket in buckets):
        raise _AWSOperationalError("list-buckets contiene entradas que no son objetos.")
    semaphore = asyncio.Semaphore(8)
    enriched_results = await asyncio.gather(
        *(
            _bucket_with_public_block(bucket, profile, semaphore)
            for bucket in buckets
        ),
        return_exceptions=True,
    )
    enriched_buckets: list[dict[str, Any]] = []
    for result in enriched_results:
        if isinstance(result, BaseException):
            if isinstance(result, _AWSOperationalError):
                raise result
            raise _AWSOperationalError(
                f"Fallo consultando bloqueo público S3: {_clean_aws_cli_error(result)}"
            )
        enriched_buckets.append(result)
    list_buckets["Buckets"] = enriched_buckets
    outputs[AWS_LIST_BUCKETS_COMMAND] = list_buckets
    return outputs


def _aws_public_block_findings(document: Any) -> list[_Finding]:
    data = _decoded(document)
    if not isinstance(data, Mapping):
        return []
    findings: list[_Finding] = []
    for bucket in _items(data.get("Buckets", [])):
        if not isinstance(bucket, Mapping):
            continue
        name = str(bucket.get("Name") or "bucket-sin-nombre")
        status = str(bucket.get("PublicAccessBlockStatus") or "")
        if status == "ERROR":
            detail = _clean_aws_cli_error(bucket.get("PublicAccessBlockError"))
            raise _AWSOperationalError(f"No se pudo evaluar {name}: {detail}")
        raw_configuration = bucket.get("PublicAccessBlockConfiguration")
        configuration = (
            raw_configuration if isinstance(raw_configuration, Mapping) else {}
        )
        missing_flags = [
            flag for flag in _PUBLIC_BLOCK_FLAGS if configuration.get(flag) is not True
        ]
        if not missing_flags:
            continue
        detail = (
            "no tiene configuración Block Public Access"
            if not configuration
            else "tiene protecciones desactivadas: " + ", ".join(missing_flags)
        )
        findings.append(
            _Finding(
                "AWS_S3_PUBLIC_BLOCK_MISSING",
                85.0,
                f"Bucket {name} {detail}.",
                "Activar las cuatro restricciones S3 Block Public Access y revisar ACLs, políticas y exposición previa de objetos.",
                AWS_LIST_BUCKETS_COMMAND,
                resource=name,
            )
        )
    return findings


def _aws_s3_findings(document: Any, source: str) -> list[_Finding]:
    data = _decoded(document)
    if not isinstance(data, Mapping):
        return []
    findings: list[_Finding] = []
    for grant in _items(data.get("Grants", [])):
        if not isinstance(grant, Mapping):
            continue
        grantee = grant.get("Grantee")
        if not isinstance(grantee, Mapping):
            continue
        uri = str(grantee.get("URI", "")).strip().lower()
        if uri not in _PUBLIC_S3_GROUPS:
            continue
        audience = "AllUsers" if uri.endswith("allusers") else "AuthenticatedUsers"
        permission = str(grant.get("Permission", "UNKNOWN"))
        findings.append(
            _Finding(
                "AWS_PUBLIC_S3_BUCKET",
                85.0,
                f"corp-public-backups concede {permission} al grupo público {audience} mediante su ACL.",
                "Eliminar los grants AllUsers/AuthenticatedUsers, activar S3 Block Public Access y revisar los accesos y la exposición de objetos.",
                source,
            )
        )
    return findings


def _aws_security_group_findings(document: Any, source: str) -> list[_Finding]:
    data = _decoded(document)
    if not isinstance(data, Mapping):
        return []
    findings: list[_Finding] = []
    for group in _items(data.get("SecurityGroups", [])):
        if not isinstance(group, Mapping):
            continue
        group_label = f"{group.get('GroupId', 'sg-unknown')} ({group.get('GroupName', 'sin nombre')})"
        for permission in _items(group.get("IpPermissions", [])):
            if not isinstance(permission, Mapping):
                continue
            sources = [
                str(item.get("CidrIp"))
                for item in _items(permission.get("IpRanges", []))
                if isinstance(item, Mapping) and _is_open_source(item.get("CidrIp"))
            ]
            sources.extend(
                str(item.get("CidrIpv6"))
                for item in _items(permission.get("Ipv6Ranges", []))
                if isinstance(item, Mapping) and _is_open_source(item.get("CidrIpv6"))
            )
            if not sources:
                continue
            protocol = str(permission.get("IpProtocol", "tcp"))
            all_protocols = protocol == "-1"
            from_port = permission.get("FromPort")
            to_port = permission.get("ToPort")
            if from_port is not None and to_port is not None:
                port_spec = (
                    str(from_port)
                    if str(from_port) == str(to_port)
                    else f"{from_port}-{to_port}"
                )
            else:
                port_spec = ""
            port_label, weight = _port_assessment(
                port_spec,
                all_ports=all_protocols,
            )
            findings.append(
                _Finding(
                    "AWS_OPEN_SECURITY_GROUP",
                    weight,
                    f"Security Group {group_label} permite {port_label}/{protocol} desde {', '.join(sources)}.",
                    "Restringir el ingress a CIDRs corporativos o Security Groups internos; usar VPN/SSM para administración y cerrar protocolos innecesarios.",
                    source,
                    resource=str(group.get("GroupId") or ""),
                    port_spec=port_spec,
                    protocol=protocol,
                    open_sources=tuple(sources),
                )
            )
    return findings


def _azure_role_findings(document: Any, source: str) -> list[_Finding]:
    findings: list[_Finding] = []
    decoded = _decoded(document)
    roles = _items(decoded)
    if isinstance(decoded, Mapping) and "permissions" in decoded:
        roles = [decoded]
    for role in roles:
        if not isinstance(role, Mapping):
            continue
        role_name = str(role.get("roleName") or role.get("name") or "rol-sin-nombre")
        scopes = ", ".join(str(scope) for scope in _items(role.get("assignableScopes", [])))
        for permission in _items(role.get("permissions", [])):
            if not isinstance(permission, Mapping):
                continue
            action_star = _has_star(permission.get("actions"))
            data_star = _has_star(permission.get("dataActions"))
            if not action_star and not data_star:
                continue
            findings.append(
                _Finding(
                    "AZURE_WILDCARD_ROLE",
                    100.0 if action_star and data_star else 90.0,
                    f"Rol {role_name} usa comodines (actions={'*' if action_star else 'restringidas'}, dataActions={'*' if data_star else 'restringidas'}) en {scopes or 'un ámbito no declarado'}.",
                    "Reemplazar los comodines RBAC por acciones explícitas, reducir assignableScopes y revisar las asignaciones del rol.",
                    source,
                )
            )
    return findings


def _azure_storage_findings(
    accounts_document: Any,
    containers_document: Any,
    accounts_source: str,
    containers_source: str,
) -> list[_Finding]:
    findings: list[_Finding] = []
    for account in _items(accounts_document):
        if not isinstance(account, Mapping):
            continue
        if account.get("allowBlobPublicAccess") is not True:
            continue
        name = str(account.get("name", "storage-desconocido"))
        resource_group = str(account.get("resourceGroup", "rg-desconocido"))
        findings.append(
            _Finding(
                "AZURE_STORAGE_PUBLIC_ACCESS_ALLOWED",
                70.0,
                f"Storage Account {resource_group}/{name} tiene allowBlobPublicAccess=true.",
                "Desactivar allowBlobPublicAccess en la cuenta y revisar contenedores, SAS y registros de acceso.",
                accounts_source,
            )
        )

    for container in _items(containers_document):
        if not isinstance(container, Mapping):
            continue
        public_access = str(container.get("publicAccess") or "").strip().lower()
        if public_access in {"", "none", "off", "private"}:
            continue
        name = str(container.get("name", "contenedor-desconocido"))
        findings.append(
            _Finding(
                "AZURE_PUBLIC_STORAGE_CONTAINER",
                85.0,
                f"Contenedor stpublicprod/{name} tiene publicAccess={public_access}.",
                "Configurar publicAccess=None, desactivar acceso anónimo y revisar los blobs expuestos.",
                containers_source,
            )
        )
    return findings


def _azure_nsg_findings(document: Any, source: str) -> list[_Finding]:
    findings: list[_Finding] = []
    for nsg in _items(document):
        if not isinstance(nsg, Mapping):
            continue
        nsg_name = str(nsg.get("name", "nsg-desconocido"))
        resource_group = str(nsg.get("resourceGroup", "rg-desconocido"))
        for rule in _items(nsg.get("securityRules", [])):
            if not isinstance(rule, Mapping):
                continue
            properties = rule.get("properties")
            if isinstance(properties, Mapping):
                rule = {**rule, **properties}
            if str(rule.get("direction", "")).lower() != "inbound":
                continue
            if str(rule.get("access", "")).lower() != "allow":
                continue
            sources = [rule.get("sourceAddressPrefix"), *_items(rule.get("sourceAddressPrefixes", []))]
            open_sources = [str(item) for item in sources if _is_open_source(item)]
            if not open_sources:
                continue
            destinations = [rule.get("destinationPortRange"), *_items(rule.get("destinationPortRanges", []))]
            port_spec = ",".join(str(item) for item in destinations if item not in (None, ""))
            port_label, weight = _port_assessment(port_spec, all_ports=port_spec == "*")
            rule_name = str(rule.get("name", "regla-sin-nombre"))
            findings.append(
                _Finding(
                    "AZURE_OPEN_NSG",
                    weight,
                    f"NSG {resource_group}/{nsg_name}/{rule_name} permite {port_label} desde {', '.join(open_sources)}.",
                    "Eliminar o restringir la regla NSG entrante a orígenes autorizados y usar acceso administrativo privado/JIT.",
                    source,
                )
            )
    return findings


def _gcp_binding_findings(
    document: Any,
    source: str,
    *,
    resource: str,
    public_only: bool,
) -> list[_Finding]:
    data = _decoded(document)
    if not isinstance(data, Mapping):
        return []
    findings: list[_Finding] = []
    for binding in _items(data.get("bindings", [])):
        if not isinstance(binding, Mapping):
            continue
        role = str(binding.get("role", "roles/unknown"))
        members = [str(member) for member in _items(binding.get("members", []))]
        public_members = [
            member for member in members if member.strip().lower() in _PUBLIC_GCP_MEMBERS
        ]
        if public_members:
            findings.append(
                _Finding(
                    "GCP_PUBLIC_IAM_BINDING",
                    95.0 if role in {"roles/owner", "roles/editor"} or role.endswith("Admin") else 85.0,
                    f"{resource} concede {role} a {', '.join(public_members)}.",
                    "Eliminar allUsers/allAuthenticatedUsers del binding, limitar identidades y revisar el acceso anónimo a los recursos.",
                    source,
                )
            )
        if not public_only and role == "roles/owner":
            findings.append(
                _Finding(
                    "GCP_OWNER_IAM_BINDING",
                    95.0,
                    f"{resource} mantiene un binding roles/owner para {', '.join(members) or 'un principal no declarado'}.",
                    "Sustituir roles/owner por roles predefinidos o personalizados de mínimo privilegio y revisar los principales propietarios.",
                    source,
                )
            )
    return findings


def _gcp_firewall_findings(document: Any, source: str) -> list[_Finding]:
    findings: list[_Finding] = []
    for rule in _items(document):
        if not isinstance(rule, Mapping) or rule.get("disabled") is True:
            continue
        if str(rule.get("direction", "INGRESS")).upper() != "INGRESS":
            continue
        sources = [str(item) for item in _items(rule.get("sourceRanges", [])) if _is_open_source(item)]
        if not sources:
            continue
        rule_name = str(rule.get("name", "firewall-sin-nombre"))
        for allowed in _items(rule.get("allowed", [])):
            if not isinstance(allowed, Mapping):
                continue
            protocol = str(allowed.get("IPProtocol", "all"))
            ports = [str(port) for port in _items(allowed.get("ports", []))]
            all_protocols = protocol.lower() == "all"
            port_label, weight = _port_assessment(
                ",".join(ports),
                all_ports=all_protocols or not ports,
            )
            findings.append(
                _Finding(
                    "GCP_OPEN_FIREWALL",
                    weight,
                    f"Firewall {rule_name} permite {port_label}/{protocol} desde {', '.join(sources)}.",
                    "Restringir sourceRanges a redes autorizadas, limitar puertos y preferir IAP/VPN para administración.",
                    source,
                )
            )
    return findings


def _custom_outputs(provider: str, raw_outputs: Mapping[str, Any]) -> dict[str, Any]:
    """Permite probar JSON CLI real sin mezclarlo con los fixtures vulnerables."""
    outputs: dict[str, Any] = {}
    selected = _PROVIDERS if provider == "ALL" else (provider,)
    for name in selected:
        section = raw_outputs.get(name)
        if isinstance(section, Mapping):
            outputs.update({str(command): value for command, value in section.items()})
    # También se acepta un mapa plano command -> JSON para uno o varios providers.
    known_commands = {command for name in selected for command in CLI_COMMANDS[name]}
    for command, value in raw_outputs.items():
        if str(command) in known_commands:
            outputs[str(command)] = value
    if provider != "ALL" and not outputs:
        outputs.update({str(command): value for command, value in raw_outputs.items()})
    return outputs


def _audit_outputs(provider: str, outputs: Mapping[str, Any]) -> list[_Finding]:
    findings: list[_Finding] = []
    selected = _PROVIDERS if provider == "ALL" else (provider,)
    for name in selected:
        if name == "AWS":
            findings.extend(
                _wildcard_policy_findings(
                    outputs.get(AWS_IAM_COMMAND, {}),
                    AWS_IAM_COMMAND,
                )
            )
            findings.extend(
                _aws_s3_findings(outputs.get(AWS_S3_COMMAND, {}), AWS_S3_COMMAND)
            )
            findings.extend(
                _aws_public_block_findings(
                    outputs.get(AWS_LIST_BUCKETS_COMMAND, {})
                )
            )
            findings.extend(
                _aws_security_group_findings(
                    outputs.get(AWS_EC2_COMMAND, {}),
                    AWS_EC2_COMMAND,
                )
            )
        elif name == "AZURE":
            findings.extend(
                _azure_role_findings(outputs.get(AZURE_ROLE_COMMAND, []), AZURE_ROLE_COMMAND)
            )
            findings.extend(
                _azure_storage_findings(
                    outputs.get(AZURE_STORAGE_COMMAND, []),
                    outputs.get(AZURE_CONTAINER_COMMAND, []),
                    AZURE_STORAGE_COMMAND,
                    AZURE_CONTAINER_COMMAND,
                )
            )
            findings.extend(
                _azure_nsg_findings(outputs.get(AZURE_NSG_COMMAND, []), AZURE_NSG_COMMAND)
            )
        else:
            findings.extend(
                _gcp_binding_findings(
                    outputs.get(GCP_PROJECT_POLICY_COMMAND, {}),
                    GCP_PROJECT_POLICY_COMMAND,
                    resource="Proyecto hermes-prod",
                    public_only=False,
                )
            )
            findings.extend(
                _gcp_binding_findings(
                    outputs.get(GCP_BUCKET_POLICY_COMMAND, {}),
                    GCP_BUCKET_POLICY_COMMAND,
                    resource="Bucket gs://corp-public-data",
                    public_only=True,
                )
            )
            findings.extend(
                _gcp_firewall_findings(
                    outputs.get(GCP_FIREWALL_COMMAND, []),
                    GCP_FIREWALL_COMMAND,
                )
            )
    return findings


def _policy_json_findings(provider: str, raw_policy: Any) -> list[_Finding]:
    if raw_policy is None or raw_policy == "":
        return []
    policy = _decoded(raw_policy)
    findings = _wildcard_policy_findings(policy, "policy_json")
    if provider in {"AZURE", "ALL"}:
        findings.extend(_azure_role_findings(policy, "policy_json"))
    if provider in {"GCP", "ALL"} and isinstance(policy, Mapping):
        findings.extend(
            _gcp_binding_findings(
                policy,
                "policy_json",
                resource="policy_json",
                public_only=False,
            )
        )
    return findings


def _ranked_findings(findings: list[_Finding]) -> list[_Finding]:
    unique: dict[tuple[str, str, str], _Finding] = {}
    for finding in findings:
        key = (finding.attack_type, finding.message, finding.source)
        current = unique.get(key)
        if current is None or finding.weight > current.weight:
            unique[key] = finding
    return sorted(unique.values(), key=lambda finding: finding.weight, reverse=True)


def _safe_bucket_name(value: str) -> str:
    return (
        value
        if re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", value)
        else "corp-public-backups"
    )


def _aws_security_group_remediation_artifact(finding: _Finding) -> str:
    """Conserva el servicio cuando es posible, pero solo desde un bastión /32."""
    group_id = (
        finding.resource
        if re.fullmatch(r"sg-[A-Za-z0-9]+", finding.resource)
        else "sg-0123456789abcdef0"
    )
    original_protocol = finding.protocol or "tcp"
    corrected_protocol = (
        original_protocol.lower()
        if original_protocol.lower() in {"tcp", "udp"}
        else "tcp"
    )
    port_match = re.fullmatch(r"(\d+)(?:-(\d+))?", finding.port_spec)
    if port_match:
        from_port = int(port_match.group(1))
        to_port = int(port_match.group(2) or from_port)
    else:
        from_port = to_port = 22
    if not (1 <= from_port <= 65535 and 1 <= to_port <= 65535):
        from_port = to_port = 22

    corrected_rule: dict[str, Any] = {
        "IpProtocol": corrected_protocol,
        "FromPort": from_port,
        "ToPort": to_port,
        "IpRanges": [
            {
                "CidrIp": "10.0.0.10/32",
                "Description": "Approved bastion only - Hermes least privilege",
            }
        ],
    }
    original_rule: dict[str, Any] = {"IpProtocol": original_protocol}
    if original_protocol != "-1":
        original_rule["FromPort"] = from_port
        original_rule["ToPort"] = to_port
    sources = finding.open_sources or ("0.0.0.0/0",)
    ipv4_sources = [source for source in sources if ":" not in source]
    ipv6_sources = [source for source in sources if ":" in source]
    if ipv4_sources:
        original_rule["IpRanges"] = [{"CidrIp": source} for source in ipv4_sources]
    if ipv6_sources:
        original_rule["Ipv6Ranges"] = [
            {"CidrIpv6": source} for source in ipv6_sources
        ]

    return f"""### Regla Security Group corregida: hermes-hardened-ingress.json
```json
{json.dumps(corrected_rule, indent=2, ensure_ascii=False)}
```

### Regla pública que debe revocarse: hermes-revoke-open-ingress.json
```json
{json.dumps(original_rule, indent=2, ensure_ascii=False)}
```

### Reemplazar el ingress público
```bash
aws ec2 revoke-security-group-ingress \\
  --group-id {group_id} \\
  --ip-permissions file://hermes-revoke-open-ingress.json
aws ec2 authorize-security-group-ingress \\
  --group-id {group_id} \\
  --ip-permissions file://hermes-hardened-ingress.json
```"""


def _cloud_remediation_artifact(finding: _Finding) -> str:
    """Artefactos válidos de mínimo privilegio para cada familia de hallazgos."""
    if finding.attack_type == "CLOUD_IAM_WILDCARD_POLICY":
        return """### Política IAM de solo lectura: hermes-read-only-audit.json
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadControlPlaneInventory",
      "Effect": "Allow",
      "Action": [
        "iam:GetAccountAuthorizationDetails",
        "ec2:DescribeSecurityGroups",
        "s3:ListAllMyBuckets"
      ],
      "Resource": "*"
    },
    {
      "Sid": "ReadOnlyNamedBucketAcl",
      "Effect": "Allow",
      "Action": [
        "s3:GetBucketAcl",
        "s3:GetBucketPublicAccessBlock"
      ],
      "Resource": "arn:aws:s3:::corp-public-backups"
    }
  ]
}
```

### Aplicar la política corregida
```bash
aws iam create-policy \\
  --policy-name HermesReadOnlyAudit \\
  --policy-document file://hermes-read-only-audit.json
```"""
    if finding.attack_type == "AWS_S3_PUBLIC_BLOCK_MISSING":
        bucket = _safe_bucket_name(finding.resource)
        configuration = {flag: True for flag in _PUBLIC_BLOCK_FLAGS}
        return f"""### Bloqueo público S3 corregido: s3-public-access-block.json
```json
{json.dumps(configuration, indent=2)}
```

### Aplicar el bloqueo a {bucket}
```bash
aws s3api put-public-access-block \\
  --bucket {bucket} \\
  --public-access-block-configuration file://s3-public-access-block.json
```"""
    if finding.attack_type == "AWS_PUBLIC_S3_BUCKET":
        return """### S3 privado con bloqueo público completo
```bash
aws s3api put-bucket-acl \\
  --bucket corp-public-backups \\
  --acl private
aws s3api put-public-access-block \\
  --bucket corp-public-backups \\
  --public-access-block-configuration \\
  BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
```"""
    if finding.attack_type == "AWS_OPEN_SECURITY_GROUP":
        return _aws_security_group_remediation_artifact(finding)
    if finding.attack_type == "AZURE_WILDCARD_ROLE":
        return """### Rol Azure RBAC de solo lectura: hermes-read-only-role.json
```json
{
  "roleName": "Hermes ReadOnly Auditor",
  "description": "Inventario IAM, Storage y red sin permisos de escritura",
  "type": "CustomRole",
  "assignableScopes": [
    "/subscriptions/00000000-0000-0000-0000-000000000000"
  ],
  "permissions": [
    {
      "actions": [
        "Microsoft.Authorization/roleAssignments/read",
        "Microsoft.Authorization/roleDefinitions/read",
        "Microsoft.Storage/storageAccounts/read",
        "Microsoft.Network/networkSecurityGroups/read"
      ],
      "notActions": [],
      "dataActions": [],
      "notDataActions": []
    }
  ]
}
```

### Aplicar el rol corregido
```bash
az role definition create --role-definition hermes-read-only-role.json
```"""
    if finding.attack_type == "AZURE_STORAGE_PUBLIC_ACCESS_ALLOWED":
        return """### Desactivar acceso anónimo en Storage Account
```bash
az storage account update \\
  --name stpublicprod \\
  --resource-group rg-prod \\
  --allow-blob-public-access false
```"""
    if finding.attack_type == "AZURE_PUBLIC_STORAGE_CONTAINER":
        return """### Contenedor sin acceso anónimo
```bash
az storage container set-permission \\
  --name public-backups \\
  --account-name stpublicprod \\
  --public-access off
```"""
    if finding.attack_type == "AZURE_OPEN_NSG":
        return """### Regla NSG corregida: RDP solo desde el bastión
```bash
az network nsg rule update \\
  --resource-group rg-prod \\
  --nsg-name nsg-web-prod \\
  --name Allow-RDP-Internet \\
  --access Allow \\
  --direction Inbound \\
  --protocol Tcp \\
  --source-address-prefixes 10.0.0.10/32 \\
  --destination-port-ranges 3389
```"""
    if finding.attack_type == "GCP_OWNER_IAM_BINDING":
        return """### Rol GCP mínimo: hermes-read-only.yaml
```yaml
title: Hermes ReadOnly Audit
description: Inventario IAM, buckets y firewall sin mutaciones
stage: GA
includedPermissions:
  - resourcemanager.projects.get
  - resourcemanager.projects.getIamPolicy
  - storage.buckets.getIamPolicy
  - compute.firewalls.list
```

### Sustituir roles/owner por el rol mínimo
```bash
gcloud iam roles create hermesReadOnlyAudit \\
  --project=hermes-prod \\
  --file=hermes-read-only.yaml
gcloud projects remove-iam-policy-binding hermes-prod \\
  --member=user:legacy-owner@example.com \\
  --role=roles/owner
gcloud projects add-iam-policy-binding hermes-prod \\
  --member=user:legacy-owner@example.com \\
  --role=projects/hermes-prod/roles/hermesReadOnlyAudit
```"""
    if finding.attack_type == "GCP_PUBLIC_IAM_BINDING":
        role_match = re.search(r"concede (\S+) a", finding.message)
        role = role_match.group(1) if role_match else "roles/storage.objectViewer"
        member = (
            "allAuthenticatedUsers"
            if "allAuthenticatedUsers" in finding.message
            else "allUsers"
        )
        if finding.source == GCP_PROJECT_POLICY_COMMAND:
            command = (
                "gcloud projects remove-iam-policy-binding hermes-prod \\\n"
                f"  --member={member} --role={role}"
            )
        else:
            command = (
                "gcloud storage buckets remove-iam-policy-binding gs://corp-public-data \\\n"
                f"  --member={member} --role={role}"
            )
        return f"""### Eliminar el binding IAM público
```bash
{command}
```"""
    if finding.attack_type == "GCP_OPEN_FIREWALL":
        return """### Regla firewall corregida: SSH solo desde el bastión
```bash
gcloud compute firewall-rules update legacy-ssh-world \\
  --source-ranges=10.0.0.10/32 \\
  --allow=tcp:22
```"""
    return """### Política mínima defensiva
```json
{
  "Effect": "Deny",
  "Action": "*",
  "Resource": "*",
  "Condition": {"Bool": {"aws:SecureTransport": "false"}}
}
```"""


def _build_cloud_remediation(findings: list[_Finding]) -> str:
    explanations = list(dict.fromkeys(finding.remediation for finding in findings))
    artifacts = list(
        dict.fromkeys(_cloud_remediation_artifact(finding) for finding in findings)
    )
    return (
        "### Explicación y solución\n- "
        + "\n- ".join(explanations)
        + "\n\n"
        + "\n\n".join(artifacts)
    )


async def audit_cloud(
    payload: Mapping[str, Any] | str | None = None,
    **options: Any,
) -> dict[str, Any]:
    """Audita fixtures o AWS CLI real y devuelve exactamente siete campos."""
    if isinstance(payload, str):
        params: dict[str, Any] = {"provider": payload}
    else:
        params = dict(payload or {})
    params.update(options)
    provider = str(params.get("provider") or "ALL").strip().upper()
    simulated = _as_bool(params.get("simulated", True))
    execution_label = "JSON CLI emulado"

    try:
        if provider not in {"AWS", "AZURE", "GCP", "ALL"}:
            raise ValueError("provider debe ser AWS, AZURE, GCP o ALL.")
        if not simulated and provider not in {"AWS", "ALL"}:
            raise ValueError("simulated=False solo está soportado para provider AWS o ALL.")
        raw_outputs = params.get("cli_outputs", params.get("snapshot"))
        if raw_outputs is not None and not isinstance(raw_outputs, Mapping):
            raise ValueError("cli_outputs/snapshot debe ser un objeto command -> JSON.")

        if not simulated:
            if raw_outputs is not None:
                raise ValueError("cli_outputs/snapshot solo puede usarse con simulated=True.")
            profile = _validated_aws_profile(
                params.get("profile") or params.get("aws_profile")
            )
            aws_outputs = await _live_aws_outputs(profile)
            if provider == "AWS":
                outputs = aws_outputs
                execution_label = "AWS CLI real"
            else:
                outputs = emulate_cloud_cli("ALL")
                for command in CLI_COMMANDS["AWS"]:
                    outputs.pop(command, None)
                outputs.update(aws_outputs)
                execution_label = "AWS CLI real + Azure/GCP emulados"
        else:
            outputs = (
                _custom_outputs(provider, raw_outputs)
                if isinstance(raw_outputs, Mapping)
                else emulate_cloud_cli(provider)
            )

        findings = _audit_outputs(provider, outputs)
        findings.extend(_policy_json_findings(provider, params.get("policy_json")))
        ranked = _ranked_findings(findings)
    except _AWSOperationalError as exc:
        return _operational_result(f"CLOUD_AUDIT: error operativo AWS: {exc}")
    except (ValueError, TypeError, json.JSONDecodeError) as exc:
        return _invalid_result(f"CLOUD_AUDIT no pudo interpretar la entrada: {exc}")
    except Exception as exc:
        logger.exception("Fallo inesperado durante CLOUD_AUDIT.")
        return _invalid_result(
            f"CLOUD_AUDIT falló de forma controlada: {str(exc)[:240]}"
        )

    if not ranked:
        return _contract_result(
            decision="ALLOW",
            risk_score=0.0,
            attack_detected=False,
            attack_type=None,
            ai_diagnosis=(
                f"CLOUD_AUDIT {provider} ({execution_label}): {len(outputs)} salidas "
                "JSON sin políticas *:*, almacenamiento público ni ingress abierto a Internet."
            ),
            remediation=None,
        )

    try:
        owasp_chunks = await search_owasp_context(
            owasp_query(
                ranked[0].attack_type,
                ranked[0].message,
                ranked[0].remediation,
            ),
            top_k=2,
        )
    except Exception:
        logger.warning(
            "Falló la recuperación OWASP para %s; se usará la referencia local.",
            ranked[0].attack_type,
            exc_info=True,
        )
        owasp_chunks = []
    owasp_diagnosis_suffix = owasp_diagnosis(ranked[0].attack_type, owasp_chunks)
    owasp_guidance = owasp_remediation(ranked[0].attack_type, owasp_chunks)

    # El hallazgo principal determina el riesgo; evidencias adicionales aumentan
    # la confianza sin permitir que el score supere 100.
    risk_score = min(100.0, ranked[0].weight + min(15.0, (len(ranked) - 1) * 5.0))
    decision: Decision = "BLOCK_AND_REVOKE" if risk_score >= 70.0 else "REQUIRE_MFA"
    diagnosis_items = [
        f"[{finding.source}] {finding.message}" for finding in ranked[:10]
    ]
    if len(ranked) > 10:
        diagnosis_items.append(f"y {len(ranked) - 10} hallazgos adicionales")
    return _contract_result(
        decision=decision,
        risk_score=risk_score,
        attack_detected=True,
        attack_type=ranked[0].attack_type,
        ai_diagnosis=(
            f"CLOUD_AUDIT {provider} sobre {execution_label}: {len(ranked)} hallazgos. "
            + " ".join(diagnosis_items)
            + owasp_diagnosis_suffix
        ),
        remediation=_build_cloud_remediation(ranked)
        + (f"\n\n{owasp_guidance}" if owasp_guidance else ""),
    )


# Nombre explícito para integraciones externas; conserva la misma firma flexible.
audit_cloud_cli = audit_cloud


__all__ = [
    "CLI_COMMANDS",
    "audit_cloud",
    "audit_cloud_cli",
    "emulate_cloud_cli",
    "simulate_cloud_cli",
]
