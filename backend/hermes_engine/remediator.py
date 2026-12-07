"""Remediaciones Purple Team acotadas para Linux SSH y AWS IAM.

Las operaciones reales requieren una conexión disponible. En ausencia de una,
o cuando ``simulated=True``, se devuelve el artefacto exacto sin ejecutarlo.
"""

from __future__ import annotations

import json
import logging
import os
import re
import shlex
import subprocess
from typing import Any

logger = logging.getLogger(__name__)

ADMINISTRATOR_ACCESS_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
_FORBIDDEN_SHELL_CHARS = frozenset(";&|$`")
_LINUX_USER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,31}$")
_LINUX_PATH_RE = re.compile(r"^/[A-Za-z0-9_./+=,@:-]*$")
_AWS_NAME_RE = re.compile(r"^[\w+=,.@-]{1,128}$")
_SSH_DESTINATION_RE = re.compile(r"^[A-Za-z0-9_.@:%+\[\]-]+$")


class _RemediationRejected(ValueError):
    """Entrada fuera de la lista blanca de remediación."""


def _response(status: str, command: str, details: str) -> dict:
    spoken = {
        "applied": (
            "JARVIS Purple Team: remediación aplicada y superficie de riesgo "
            "reducida. Mantengo la telemetría bajo observación."
        ),
        "simulated": (
            "JARVIS Purple Team: simulación preparada. No ejecuté cambios; el "
            "comando exacto queda listo para revisión del operador."
        ),
        "rejected": (
            "JARVIS Purple Team: remediación detenida por los guardarraíles de "
            "seguridad. No se ha modificado el objetivo."
        ),
    }[status]
    return {
        "status": status,
        "command_executed": command,
        "details": details,
        "spoken_reply": spoken,
    }


def _required_text(params: dict, *names: str, label: str) -> str:
    value: Any = None
    for name in names:
        if params.get(name) is not None:
            value = params[name]
            break
    if not isinstance(value, str) or not value.strip():
        raise _RemediationRejected(f"Falta el parámetro obligatorio {label}.")
    return value.strip()


def _reject_shell_injection(value: str, label: str) -> None:
    if any(char in value for char in _FORBIDDEN_SHELL_CHARS):
        raise _RemediationRejected(
            f"El parámetro {label} contiene metacaracteres de shell prohibidos."
        )
    if any(char in value for char in ("\x00", "\n", "\r")):
        raise _RemediationRejected(
            f"El parámetro {label} contiene caracteres de control prohibidos."
        )


def _linux_plan(params: dict) -> str:
    action = _required_text(params, "action", label="action").lower().replace("-", "_")

    if action in {"revoke_sudo", "remove_sudo", "revoke_sudo_access"}:
        username = _required_text(
            params, "user", "username", "user_name", label="user"
        )
        _reject_shell_injection(username, "user")
        if not _LINUX_USER_RE.fullmatch(username):
            raise _RemediationRejected("El usuario Linux no supera la lista blanca.")
        return f"sudo gpasswd -d {username} sudo"

    if action in {
        "restrict_permissions",
        "restrict_file_permissions",
        "secure_permissions",
        "chmod_600",
    }:
        path = _required_text(params, "path", "file_path", label="path")
        _reject_shell_injection(path, "path")
        if (
            not _LINUX_PATH_RE.fullmatch(path)
            or path == "/"
            or any(char.isspace() for char in path)
            or any(part == ".." for part in path.split("/"))
        ):
            raise _RemediationRejected(
                "path debe ser una ruta absoluta, canónica y sin espacios."
            )
        return f"chmod 600 {path}"

    raise _RemediationRejected(f"Acción linux_ssh no permitida: {action}.")


def _short_error(value: Any) -> str:
    text = " ".join(str(value).split())
    return text[:400] if text else "sin detalle adicional"


def _run_injected_ssh(connection: Any, command: str, timeout: float) -> tuple[int, str]:
    if hasattr(connection, "exec_command"):
        try:
            _, stdout, stderr = connection.exec_command(command, timeout=timeout)
        except TypeError:
            _, stdout, stderr = connection.exec_command(command)
        exit_code = int(stdout.channel.recv_exit_status())
        error = stderr.read() if stderr is not None else ""
        if isinstance(error, bytes):
            error = error.decode("utf-8", errors="replace")
        return exit_code, _short_error(error)

    if hasattr(connection, "run"):
        completed = connection.run(command, hide=True, warn=True)
        exit_code = getattr(
            completed, "return_code", getattr(completed, "exited", 0)
        )
        return int(exit_code), _short_error(
            getattr(completed, "stderr", "")
        )

    raise _RemediationRejected(
        "La conexión SSH debe ofrecer exec_command() o run()."
    )


def _run_subprocess_ssh(
    params: dict, command: str, timeout: float
) -> tuple[int | None, str]:
    destination = _required_text(
        params, "ssh_host", "host", "destination", label="ssh_host"
    )
    _reject_shell_injection(destination, "ssh_host")
    if (
        destination.startswith("-")
        or not _SSH_DESTINATION_RE.fullmatch(destination)
    ):
        raise _RemediationRejected("El destino SSH no supera la lista blanca.")

    try:
        completed = subprocess.run(
            [
                "ssh",
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=5",
                destination,
                command,
            ],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        logger.info("SSH no disponible; se devuelve la remediación simulada: %s", exc)
        return None, "No hay una conexión SSH activa."

    # OpenSSH reserva 255 para errores propios de conexión/autenticación.
    if completed.returncode == 255:
        return None, _short_error(completed.stderr)
    return completed.returncode, _short_error(completed.stderr)


def _apply_linux(params: dict) -> dict:
    command = _linux_plan(params)
    if params.get("simulated") is True:
        return _response(
            "simulated", command, "Modo simulado: comando Linux no ejecutado."
        )

    try:
        timeout = float(params.get("timeout", 10))
    except (TypeError, ValueError) as exc:
        raise _RemediationRejected("timeout debe ser numérico.") from exc
    if not 1 <= timeout <= 30:
        raise _RemediationRejected("timeout debe estar entre 1 y 30 segundos.")

    connection = params.get("ssh_client") or params.get("connection")
    has_host = any(params.get(key) for key in ("ssh_host", "host", "destination"))
    if connection is None and not has_host:
        return _response(
            "simulated",
            command,
            "No hay una conexión SSH activa; comando generado sin ejecutar.",
        )

    try:
        if connection is not None:
            exit_code, error = _run_injected_ssh(connection, command, timeout)
        else:
            exit_code, error = _run_subprocess_ssh(params, command, timeout)
    except (OSError, ConnectionError, TimeoutError) as exc:
        logger.info("Conexión SSH inactiva; se simula la remediación: %s", exc)
        return _response(
            "simulated",
            command,
            "La conexión SSH no está activa; comando generado sin ejecutar.",
        )

    if exit_code is None:
        details = "No hay una conexión SSH activa; comando generado sin ejecutar."
        if error:
            details = f"{details} Respuesta: {error}"
        return _response("simulated", command, details)
    if exit_code != 0:
        return _response(
            "rejected",
            command,
            f"El comando remoto terminó con código {exit_code}. {error}".strip(),
        )
    return _response(
        "applied", command, "Remediación Linux ejecutada correctamente por SSH."
    )


def _policy_json(params: dict) -> str:
    document = params.get("policy_document", params.get("policy"))
    if document is None and params.get("actions") is not None:
        document = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "HermesLeastPrivilege",
                    "Effect": "Allow",
                    "Action": params["actions"],
                    "Resource": params.get("resources"),
                }
            ],
        }
    if isinstance(document, str):
        try:
            document = json.loads(document)
        except json.JSONDecodeError as exc:
            raise _RemediationRejected("policy_document no es JSON válido.") from exc
    if not isinstance(document, dict):
        raise _RemediationRejected("Se requiere policy_document como objeto JSON.")

    statements = document.get("Statement")
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list) or not statements:
        raise _RemediationRejected("La política debe contener Statement.")

    for statement in statements:
        if not isinstance(statement, dict):
            raise _RemediationRejected("Cada Statement debe ser un objeto JSON.")
        if any(key in statement for key in ("NotAction", "NotResource", "Principal")):
            raise _RemediationRejected(
                "NotAction, NotResource y Principal no están permitidos."
            )
        if statement.get("Effect") not in {"Allow", "Deny"}:
            raise _RemediationRejected("Effect debe ser Allow o Deny.")

        actions = statement.get("Action")
        resources = statement.get("Resource")
        if isinstance(actions, str):
            actions = [actions]
        if isinstance(resources, str):
            resources = [resources]
        if not isinstance(actions, list) or not actions:
            raise _RemediationRejected("Cada Statement requiere Action explícita.")
        if not isinstance(resources, list) or not resources:
            raise _RemediationRejected("Cada Statement requiere Resource explícito.")
        if any(
            not isinstance(action, str)
            or not action.strip()
            or "*" in action
            or "?" in action
            for action in actions
        ):
            raise _RemediationRejected(
                "Las acciones con comodines no cumplen mínimo privilegio."
            )
        if any(
            not isinstance(resource, str)
            or not resource.strip()
            or resource.strip() == "*"
            for resource in resources
        ):
            raise _RemediationRejected(
                "Resource='*' no cumple la política de mínimo privilegio."
            )

    return json.dumps(document, ensure_ascii=False, separators=(",", ":"))


def _aws_principal(params: dict) -> tuple[str, str]:
    entity_type = str(params.get("entity_type") or params.get("principal_type") or "")
    role_name = params.get("role_name") or params.get("role")
    user_name = params.get("user_name") or params.get("username") or params.get("user")

    if not entity_type:
        entity_type = "role" if role_name is not None else "user"
    entity_type = entity_type.strip().lower()
    if entity_type not in {"user", "role"}:
        raise _RemediationRejected("entity_type debe ser user o role.")
    if entity_type == "role":
        name = _required_text(params, "role_name", "role", label="role_name")
    else:
        name = _required_text(
            params, "user_name", "username", "user", label="user_name"
        )
    if not _AWS_NAME_RE.fullmatch(name):
        raise _RemediationRejected("El nombre IAM no supera la lista blanca.")
    return entity_type, name


def _aws_plan(params: dict) -> tuple[str, str, str, str, str | None]:
    action = _required_text(params, "action", label="action").lower().replace("-", "_")
    entity_type, name = _aws_principal(params)

    if action in {
        "detach_admin",
        "detach_administrator_access",
        "remove_administrator_access",
        "revoke_admin",
    }:
        requested_arn = params.get("policy_arn", ADMINISTRATOR_ACCESS_ARN)
        if requested_arn != ADMINISTRATOR_ACCESS_ARN:
            raise _RemediationRejected(
                "Solo se puede desacoplar la política AdministratorAccess."
            )
        operation = f"detach_{entity_type}_policy"
        cli_operation = f"detach-{entity_type}-policy"
        name_argument = f"--{entity_type}-name"
        command = shlex.join(
            [
                "aws",
                "iam",
                cli_operation,
                name_argument,
                name,
                "--policy-arn",
                ADMINISTRATOR_ACCESS_ARN,
            ]
        )
        return action, operation, name, command, None

    if action in {
        "apply_least_privilege",
        "least_privilege",
        "put_least_privilege_policy",
    }:
        policy_name = params.get("policy_name", "HermesLeastPrivilege")
        if not isinstance(policy_name, str) or not _AWS_NAME_RE.fullmatch(policy_name):
            raise _RemediationRejected("policy_name no supera la lista blanca.")
        policy_document = _policy_json(params)
        operation = f"put_{entity_type}_policy"
        cli_operation = f"put-{entity_type}-policy"
        name_argument = f"--{entity_type}-name"
        command = shlex.join(
            [
                "aws",
                "iam",
                cli_operation,
                name_argument,
                name,
                "--policy-name",
                policy_name,
                "--policy-document",
                policy_document,
            ]
        )
        return action, operation, name, command, policy_name + "\n" + policy_document

    raise _RemediationRejected(f"Acción aws_iam no permitida: {action}.")


def _aws_connection_configured(params: dict) -> bool:
    if params.get("connect") is True:
        return True
    if params.get("endpoint_url") or params.get("region_name"):
        return True
    return any(
        os.getenv(name)
        for name in (
            "AWS_ENDPOINT_URL",
            "AWS_PROFILE",
            "AWS_ACCESS_KEY_ID",
            "AWS_ROLE_ARN",
            "AWS_WEB_IDENTITY_TOKEN_FILE",
            "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
            "AWS_CONTAINER_CREDENTIALS_FULL_URI",
        )
    )


def _new_iam_client(params: dict) -> Any:
    import boto3

    kwargs: dict[str, Any] = {}
    endpoint_url = params.get("endpoint_url") or os.getenv("AWS_ENDPOINT_URL")
    region_name = params.get("region_name") or os.getenv(
        "AWS_REGION", os.getenv("AWS_DEFAULT_REGION")
    )
    if endpoint_url:
        kwargs["endpoint_url"] = str(endpoint_url)
    if region_name:
        kwargs["region_name"] = str(region_name)
    for source, target in (
        ("aws_access_key_id", "aws_access_key_id"),
        ("aws_secret_access_key", "aws_secret_access_key"),
        ("aws_session_token", "aws_session_token"),
    ):
        if params.get(source) is not None:
            kwargs[target] = str(params[source])
    return boto3.client("iam", **kwargs)


def _is_connection_failure(exc: Exception) -> bool:
    name = type(exc).__name__
    return name in {
        "NoCredentialsError",
        "PartialCredentialsError",
        "NoRegionError",
        "EndpointConnectionError",
        "ConnectTimeoutError",
        "ReadTimeoutError",
        "SSLError",
        "ConnectionError",
        "ProxyConnectionError",
    }


def _apply_aws(params: dict) -> dict:
    _, operation, principal_name, command, inline_policy = _aws_plan(params)
    if params.get("simulated") is True:
        return _response(
            "simulated", command, "Modo simulado: operación AWS IAM no ejecutada."
        )

    client = params.get("iam_client") or params.get("boto3_client")
    if client is None:
        client = params.get("client")
    if client is None and not _aws_connection_configured(params):
        return _response(
            "simulated",
            command,
            "No hay una conexión AWS/LocalStack activa; comando generado sin ejecutar.",
        )
    if client is None:
        try:
            client = _new_iam_client(params)
        except Exception as exc:
            if _is_connection_failure(exc) or isinstance(exc, (OSError, ImportError)):
                return _response(
                    "simulated",
                    command,
                    "No hay una conexión AWS/LocalStack activa; comando generado sin ejecutar.",
                )
            logger.exception("No se pudo inicializar el cliente IAM.")
            return _response(
                "rejected", command, "No se pudo inicializar el cliente AWS IAM."
            )

    method = getattr(client, operation, None)
    if not callable(method):
        raise _RemediationRejected(
            f"El cliente IAM no implementa la operación {operation}."
        )

    kwargs: dict[str, Any]
    if operation.startswith("detach_"):
        kwargs = {
            "PolicyArn": ADMINISTRATOR_ACCESS_ARN,
            "UserName" if operation == "detach_user_policy" else "RoleName": principal_name,
        }
    else:
        assert inline_policy is not None
        policy_name, policy_document = inline_policy.split("\n", 1)
        kwargs = {
            "PolicyName": policy_name,
            "PolicyDocument": policy_document,
            "UserName" if operation == "put_user_policy" else "RoleName": principal_name,
        }

    try:
        method(**kwargs)
    except Exception as exc:
        if _is_connection_failure(exc) or isinstance(exc, (ConnectionError, TimeoutError)):
            return _response(
                "simulated",
                command,
                "La conexión AWS/LocalStack no está activa; comando generado sin ejecutar.",
            )
        logger.warning("AWS IAM rechazó la remediación: %s", _short_error(exc))
        return _response(
            "rejected",
            command,
            f"AWS IAM no aplicó la operación: {_short_error(exc)}",
        )

    return _response(
        "applied", command, "Remediación AWS IAM aplicada correctamente con boto3."
    )


def apply_remediation(target_type: str, params: dict) -> dict:
    """Aplica o simula una remediación incluida explícitamente en la lista blanca."""
    if not isinstance(params, dict):
        return _response(
            "rejected", "", "params debe ser un diccionario de parámetros."
        )
    try:
        normalized_target = str(target_type).strip().lower()
        if normalized_target == "linux_ssh":
            return _apply_linux(params)
        if normalized_target == "aws_iam":
            return _apply_aws(params)
        raise _RemediationRejected(
            f"Objetivo de remediación no permitido: {normalized_target or '[vacío]'}."
        )
    except _RemediationRejected as exc:
        return _response("rejected", "", str(exc))
    except Exception:
        logger.exception("Fallo inesperado durante la remediación.")
        return _response(
            "rejected",
            "",
            "Fallo interno; la remediación fue detenida sin aplicar cambios.",
        )


__all__ = ["ADMINISTRATOR_ACCESS_ARN", "apply_remediation"]
