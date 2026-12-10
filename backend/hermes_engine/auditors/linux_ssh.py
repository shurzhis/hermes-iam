"""Auditoría Linux de solo lectura por SSH y simulación determinista."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import re
import shlex
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

try:  # Dependencia opcional: el backend también puede usar OpenSSH del sistema.
    import paramiko
except ImportError:  # pragma: no cover - depende del entorno de despliegue.
    paramiko = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)

SSH_TIMEOUT_SECONDS = 5.0
#: La aplicación de un parche puede tardar más que una lectura de auditoría:
#: incluye respaldo, ejecución del script, ``sshd -t``, recarga y comprobante.
PATCH_TIMEOUT_SECONDS = float(os.getenv("HERMES_PATCH_TIMEOUT", "60"))
Decision = Literal["ALLOW", "REQUIRE_MFA", "BLOCK_AND_REVOKE"]

#: Rutas fijas del hardening SSH. Ningún valor procede del payload.
SSHD_CONFIG_PATH = "/etc/ssh/sshd_config"
SSHD_CONFIG_BACKUP_PATH = "/etc/ssh/sshd_config.hermes.bak"
SSHD_HARDENING_PATH = "/etc/ssh/sshd_config.d/99-hermes-hardening.conf"
SSHD_HARDENING_BACKUP_PATH = f"{SSHD_HARDENING_PATH}.hermes.bak"
HITL_PROOF_PATH = "/tmp/hermes_hitl_proof.txt"
HITL_ROOT_PROOF_PATH = "/root/HERMES_HITL_PROOF.txt"
# Alias conservados para consumidores del comprobante anterior. Las ejecuciones
# nuevas devuelven tanto proof_* como receipt_*, ambos con HITL_PROOF_PATH.
HARDENING_RECEIPT_PATH = HITL_PROOF_PATH
HARDENING_RECEIPT_HOME = "~/HERMES_HITL_PROOF.txt"

#: La remediación del motor llega en Markdown; los bloques shell solo se leen
#: para reconocer acciones permitidas. Nunca se ejecutan como texto arbitrario.
_FENCED_SHELL_BLOCK_RE = re.compile(
    r"```(?:bash|sh|shell)\s*\n(.*?)```",
    re.IGNORECASE | re.DOTALL,
)

# Comandos fijos: ningún fragmento procede del payload o de un LLM.
READONLY_SSH_COMMANDS: dict[str, str] = {
    "sshd_config": (
        'grep -E "PermitRootLogin|PasswordAuthentication" /etc/ssh/sshd_config'
    ),
    "shadow_mode": 'stat -c "%a" /etc/shadow',
    "listeners": "ss -tulpn",
    "suid_binaries": "find / -perm -4000 2>/dev/null | head -n 15",
    "uid0_accounts": "awk -F: '($3 == 0) {print $1}' /etc/passwd",
    "nopasswd_rules": (
        'grep -rn "NOPASSWD" /etc/sudoers /etc/sudoers.d/ 2>/dev/null'
    ),
    "privileged_groups": "getent group sudo wheel docker",
}

# Excepción explícita y acotada a la política de solo lectura. Nunca forma parte
# de READONLY_SSH_COMMANDS ni admite rutas, contenido o hosts aportados por el chat.
DEMO_PROOF_COMMAND = (
    "printf 'hola soy hermes\\n' > /tmp/hola_hermes.txt && "
    "cat /tmp/hola_hermes.txt"
)

_SIMULATED_OUTPUTS: dict[str, str] = {
    "sshd_config": (
        "# Snapshot de laboratorio: prod-web-02.corp.local\n"
        "PermitRootLogin yes\n"
        "PasswordAuthentication yes"
    ),
    "shadow_mode": "644",
    "listeners": (
        'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1021,fd=3))\n'
        'tcp LISTEN 0 32 0.0.0.0:23 0.0.0.0:* users:(("inetd",pid=875,fd=4))\n'
        'tcp LISTEN 0 128 127.0.0.1:5432 0.0.0.0:* users:(("postgres",pid=1100,fd=7))'
    ),
    "suid_binaries": (
        "/usr/bin/sudo\n"
        "/usr/bin/passwd\n"
        "/usr/local/bin/find\n"
        "/opt/legacy/bin/python3"
    ),
    "uid0_accounts": "root\nlegacy-admin",
    "nopasswd_rules": (
        "/etc/sudoers.d/90-legacy:1:legacy-admin ALL=(ALL) NOPASSWD: ALL"
    ),
    "privileged_groups": (
        "sudo:x:27:legacy-admin\n"
        "wheel:x:10:\n"
        "docker:x:999:legacy-admin,www-data"
    ),
}

_OUTPUT_ALIASES: dict[str, tuple[str, ...]] = {
    "sshd_config": ("sshd_config", "ssh_config", "sshd"),
    "shadow_mode": ("shadow_mode", "shadow_permissions", "shadow_perms"),
    "listeners": ("listeners", "ss", "network_listeners"),
    "suid_binaries": ("suid_binaries", "suid_files", "suid"),
    "uid0_accounts": ("uid0_accounts", "uid0", "uid_zero_accounts"),
    "nopasswd_rules": ("nopasswd_rules", "nopasswd", "sudo_nopasswd"),
    "privileged_groups": (
        "privileged_groups",
        "privileged_group_members",
        "groups",
    ),
}

_ACCEPTED_EXIT_CODES: dict[str, set[int]] = {
    "sshd_config": {0, 1},  # grep devuelve 1 cuando no hay coincidencias.
    "shadow_mode": {0},
    "listeners": {0},
    "suid_binaries": {0},
    "uid0_accounts": {0},
    "nopasswd_rules": {0, 1},  # Sin coincidencias también es un resultado válido.
    # getent devuelve 2 si alguno de los grupos consultados no existe.
    "privileged_groups": {0, 2},
    "demo_proof": {0},
}

_RISKY_LISTENING_PORTS: dict[int, str] = {
    21: "FTP",
    23: "Telnet",
    69: "TFTP",
    111: "RPC portmapper",
    513: "rlogin",
    514: "rsh",
    873: "rsync sin autenticación potencial",
    2049: "NFS",
    3389: "RDP",
    5900: "VNC",
    6379: "Redis",
    27017: "MongoDB",
}

_DANGEROUS_SUID_NAMES = {
    "awk",
    "bash",
    "busybox",
    "chmod",
    "cp",
    "dash",
    "env",
    "find",
    "gdb",
    "less",
    "more",
    "mv",
    "nano",
    "nc",
    "ncat",
    "node",
    "perl",
    "php",
    "python",
    "python2",
    "python3",
    "ruby",
    "sed",
    "sh",
    "socat",
    "tar",
    "vim",
    "vi",
    "zip",
    "zsh",
}


@dataclass(frozen=True, slots=True)
class _Credentials:
    host: str
    port: int
    username: str
    password: str
    key_filename: str
    passphrase: str
    known_hosts: str


@dataclass(frozen=True, slots=True)
class _Snapshot:
    outputs: dict[str, str]
    target: str
    simulated: bool
    errors: tuple[str, ...] = ()
    demo_proof_note: str = ""


@dataclass(frozen=True, slots=True)
class _Finding:
    attack_type: str
    weight: float
    message: str
    remediation: str
    resource: str = ""


class _AuditUnavailable(RuntimeError):
    """La auditoría real no pudo obtener telemetría suficiente."""


def _contract_result(
    *,
    decision: Decision,
    risk_score: float,
    attack_detected: bool,
    attack_type: str | None,
    ai_diagnosis: str,
    remediation: str | None,
) -> dict[str, Any]:
    """Construye exactamente las siete llaves del contrato público."""
    return {
        "decision": decision,
        "risk_score": float(risk_score),
        "attack_detected": attack_detected,
        "attack_type": attack_type,
        "ai_diagnosis": ai_diagnosis,
        "remediation": remediation,
        "alert_dispatched": False,
    }


def _unavailable_result(message: str, remediation: str) -> dict[str, Any]:
    return _contract_result(
        decision="REQUIRE_MFA",
        risk_score=50.0,
        attack_detected=False,
        attack_type=None,
        ai_diagnosis=message,
        remediation=remediation,
    )


def _clean_error(error: BaseException | str) -> str:
    text = " ".join(str(error).splitlines()).strip()
    return (text or "error sin detalle")[:300]


def _as_bool(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on"}
    return bool(value)


def _demo_proof_host_allowed(host: str) -> bool:
    """Limita la única escritura a loopback o IP privada, sin resolver DNS."""
    candidate = host.strip().strip("[]").rstrip(".").lower()
    if candidate == "localhost" or candidate.endswith(".localhost"):
        return True
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        # Un hostname no acreditado como loopback nunca se resuelve para eludir
        # la restricción mediante DNS o rebinding.
        return False
    return address.is_loopback or address.is_private


def _collection_commands(
    host: str,
    demo_proof: bool,
) -> tuple[dict[str, str], str]:
    commands = dict(READONLY_SSH_COMMANDS)
    if not demo_proof:
        return commands, ""
    if not _demo_proof_host_allowed(host):
        return commands, (
            "demo_proof omitido: el host no es loopback ni una IP privada; "
            "no se creó /tmp/hola_hermes.txt."
        )
    commands["demo_proof"] = DEMO_PROOF_COMMAND
    return commands, ""


def _demo_proof_result_note(
    *,
    scheduled: bool,
    skipped_note: str,
    output: str | None,
    errors: tuple[str, ...] | list[str],
    target: str,
) -> str:
    if not scheduled:
        return skipped_note
    proof_errors = [error for error in errors if error.startswith("demo_proof:")]
    if output is not None and not proof_errors:
        return (
            f"demo_proof ejecutado en {target}: se creó y leyó "
            f"/tmp/hola_hermes.txt; salida={_clean_error(output)!r}."
        )
    if proof_errors:
        return "demo_proof falló de forma controlada: " + "; ".join(proof_errors)
    return (
        "demo_proof no se ejecutó porque la recolección SSH se interrumpió "
        "antes de ejecutar el comando de prueba."
    )


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        return "\n".join(str(item) for item in value)
    return str(value)


def _simulated_snapshot(payload: Mapping[str, Any]) -> _Snapshot:
    explicit_snapshot = payload.get("snapshot")
    if isinstance(explicit_snapshot, Mapping):
        source: Mapping[str, Any] = explicit_snapshot
    elif "commands" in payload or any(
        alias in payload
        for aliases in _OUTPUT_ALIASES.values()
        for alias in aliases
    ):
        source = payload
    else:
        source = _SIMULATED_OUTPUTS

    raw_commands = source.get("commands")
    commands = raw_commands if isinstance(raw_commands, Mapping) else {}
    outputs: dict[str, str] = {}
    for label, aliases in _OUTPUT_ALIASES.items():
        value: Any = None
        for alias in aliases:
            if alias in source:
                value = source[alias]
                break
        if value is None:
            value = commands.get(label, commands.get(READONLY_SSH_COMMANDS[label], ""))
        outputs[label] = _text(value)

    target = str(
        source.get("hostname")
        or source.get("target")
        or payload.get("hostname")
        or payload.get("host")
        or "prod-web-02.corp.local (simulado)"
    ).strip()
    demo_proof_note = ""
    if _as_bool(payload.get("demo_proof", False)):
        demo_proof_note = (
            "demo_proof omitido: simulated=True; la escritura de prueba exige "
            "simulated=False y un host loopback o IP privada."
        )
    return _Snapshot(
        outputs=outputs,
        target=target,
        simulated=True,
        demo_proof_note=demo_proof_note,
    )


def _nested_value(payload: Mapping[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        value = payload.get(key)
        if value is not None and value != "":
            return value
    for section_name in ("ssh", "credentials"):
        section = payload.get(section_name)
        if isinstance(section, Mapping):
            for key in keys:
                value = section.get(key)
                if value is not None and value != "":
                    return value
    return None


def _credentials(payload: Mapping[str, Any]) -> _Credentials:
    host = str(
        _nested_value(payload, ("host", "ssh_host", "hostname"))
        or os.getenv("LINUX_AUDIT_HOST", "")
    ).strip()
    username = str(
        _nested_value(payload, ("username", "ssh_username"))
        or os.getenv("LINUX_AUDIT_USERNAME", "")
    ).strip()
    raw_password = _nested_value(payload, ("password", "ssh_password"))
    password = str(
        raw_password
        if raw_password is not None
        else os.getenv("LINUX_AUDIT_PASSWORD", "")
    )
    key_filename = str(
        _nested_value(
            payload,
            ("key_filename", "key_path", "ssh_key_path", "private_key_path"),
        )
        or os.getenv("LINUX_AUDIT_KEY_PATH", "")
    ).strip()
    raw_passphrase = _nested_value(payload, ("passphrase", "key_passphrase"))
    passphrase = str(
        raw_passphrase
        if raw_passphrase is not None
        else os.getenv("LINUX_AUDIT_KEY_PASSPHRASE", "")
    )
    known_hosts = str(
        _nested_value(payload, ("known_hosts", "known_hosts_path"))
        or os.getenv("LINUX_AUDIT_KNOWN_HOSTS", "")
    ).strip()
    raw_port = (
        _nested_value(payload, ("port", "ssh_port"))
        or os.getenv("LINUX_AUDIT_PORT", "22")
    )

    try:
        port = int(raw_port)
    except (TypeError, ValueError) as exc:
        raise ValueError("El puerto SSH debe ser un entero entre 1 y 65535.") from exc
    if not 1 <= port <= 65535:
        raise ValueError("El puerto SSH debe estar entre 1 y 65535.")
    if not host or not username:
        raise ValueError(
            "LINUX_AUDIT real requiere host y username, además de password o llave."
        )
    if not password and not key_filename:
        raise ValueError(
            "LINUX_AUDIT real requiere password o key_filename/key_path; "
            "también puede usar simulated=true."
        )
    if any(character in host for character in "\x00\r\n") or host.startswith("-"):
        raise ValueError("El host SSH contiene caracteres no válidos.")
    if any(character in username for character in "\x00\r\n") or username.startswith("-"):
        raise ValueError("El usuario SSH contiene caracteres no válidos.")

    return _Credentials(
        host=host,
        port=port,
        username=username,
        password=password,
        key_filename=key_filename,
        passphrase=passphrase,
        known_hosts=known_hosts,
    )


def _connect_paramiko(credentials: _Credentials) -> Any:
    if paramiko is None:  # Protege también llamadas directas en pruebas.
        raise _AuditUnavailable("Paramiko no está disponible.")

    client = paramiko.SSHClient()
    try:
        if credentials.known_hosts:
            client.load_host_keys(
                str(Path(credentials.known_hosts).expanduser().resolve())
            )
        else:
            client.load_system_host_keys()
        # Nunca se acepta automáticamente una huella desconocida (prevención MITM).
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
        connect_kwargs: dict[str, Any] = {
            "hostname": credentials.host,
            "port": credentials.port,
            "username": credentials.username,
            "timeout": SSH_TIMEOUT_SECONDS,
            "banner_timeout": SSH_TIMEOUT_SECONDS,
            "auth_timeout": SSH_TIMEOUT_SECONDS,
            "allow_agent": False,
            "look_for_keys": False,
        }
        if credentials.key_filename:
            connect_kwargs["key_filename"] = str(
                Path(credentials.key_filename).expanduser()
            )
        if credentials.password:
            connect_kwargs["password"] = credentials.password
        if credentials.passphrase:
            connect_kwargs["passphrase"] = credentials.passphrase
        client.connect(**connect_kwargs)
        return client
    except Exception:
        client.close()
        raise


def _exec_paramiko(
    client: Any,
    command: str,
    timeout: float = SSH_TIMEOUT_SECONDS,
) -> tuple[int, str, str]:
    _, stdout, stderr = client.exec_command(command, timeout=timeout)
    output = stdout.read().decode("utf-8", errors="replace")
    error = stderr.read().decode("utf-8", errors="replace")
    exit_code = int(stdout.channel.recv_exit_status())
    return exit_code, output, error


async def _collect_paramiko(
    credentials: _Credentials,
    demo_proof: bool = False,
) -> _Snapshot:
    target = f"{credentials.host}:{credentials.port}"
    try:
        client = await asyncio.wait_for(
            asyncio.to_thread(_connect_paramiko, credentials),
            timeout=SSH_TIMEOUT_SECONDS,
        )
    except TimeoutError as exc:
        raise _AuditUnavailable(
            f"La conexión SSH con {target} superó el timeout de 5 segundos."
        ) from exc
    except Exception as exc:
        raise _AuditUnavailable(
            f"No se pudo conectar por SSH con {target}: {_clean_error(exc)}"
        ) from exc

    outputs: dict[str, str] = {}
    errors: list[str] = []
    commands, skipped_proof_note = _collection_commands(
        credentials.host,
        demo_proof,
    )
    try:
        for label, command in commands.items():
            try:
                exit_code, output, error = await asyncio.wait_for(
                    asyncio.to_thread(_exec_paramiko, client, command),
                    timeout=SSH_TIMEOUT_SECONDS,
                )
            except TimeoutError:
                errors.append(f"{label}: comando excedió el timeout de 5 segundos")
                break
            except Exception as exc:
                errors.append(f"{label}: {_clean_error(exc)}")
                break
            outputs[label] = output
            if exit_code not in _ACCEPTED_EXIT_CODES[label]:
                detail = _clean_error(error or f"exit_code={exit_code}")
                errors.append(f"{label}: {detail}")
    finally:
        try:
            await asyncio.wait_for(
                asyncio.to_thread(client.close),
                timeout=SSH_TIMEOUT_SECONDS,
            )
        except Exception:
            logger.warning("No se pudo cerrar limpiamente la sesión SSH de %s", target)

    demo_proof_note = _demo_proof_result_note(
        scheduled="demo_proof" in commands,
        skipped_note=skipped_proof_note,
        output=outputs.get("demo_proof"),
        errors=errors,
        target=target,
    )
    return _Snapshot(
        outputs=outputs,
        target=target,
        simulated=False,
        errors=tuple(errors),
        demo_proof_note=demo_proof_note,
    )


def _openssh_arguments(
    credentials: _Credentials,
    command: str,
    *,
    askpass_enabled: bool,
) -> list[str]:
    uses_password = bool(credentials.password)
    if credentials.key_filename and uses_password:
        preferred = "publickey,password,keyboard-interactive"
    elif uses_password:
        preferred = "password,keyboard-interactive"
    else:
        preferred = "publickey"

    arguments = [
        "ssh",
        "-F",
        os.devnull,
        "-T",
        "-n",
        "-o",
        f"BatchMode={'no' if askpass_enabled else 'yes'}",
        "-o",
        "ConnectionAttempts=1",
        "-o",
        "ConnectTimeout=5",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "UpdateHostKeys=no",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        f"PreferredAuthentications={preferred}",
        "-o",
        f"PasswordAuthentication={'yes' if uses_password else 'no'}",
        "-o",
        f"KbdInteractiveAuthentication={'yes' if uses_password else 'no'}",
        "-o",
        f"NumberOfPasswordPrompts={'1' if uses_password else '0'}",
        "-o",
        f"PubkeyAuthentication={'yes' if credentials.key_filename else 'no'}",
        "-p",
        str(credentials.port),
        "-l",
        credentials.username,
    ]
    if credentials.key_filename:
        arguments.extend(("-i", str(Path(credentials.key_filename).expanduser())))
    if credentials.known_hosts:
        arguments.extend(
            (
                "-o",
                f"UserKnownHostsFile={Path(credentials.known_hosts).expanduser()}",
            )
        )
    arguments.extend(("--", credentials.host, command))
    return arguments


def _create_askpass_helper(directory: str) -> str:
    """Crea un helper sin secretos en disco; el secreto viaja solo en el entorno."""
    helper = Path(directory) / "askpass.sh"
    helper.write_text(
        "#!/bin/sh\nprintf '%s\\n' \"$HERMES_SSH_ASKPASS_SECRET\"\n",
        encoding="utf-8",
    )
    helper.chmod(0o700)
    return str(helper)


async def _collect_openssh_commands(
    credentials: _Credentials,
    askpass_helper: str,
    demo_proof: bool = False,
) -> _Snapshot:
    target = f"{credentials.host}:{credentials.port}"
    outputs: dict[str, str] = {}
    errors: list[str] = []
    commands, skipped_proof_note = _collection_commands(
        credentials.host,
        demo_proof,
    )
    environment: dict[str, str] | None = None
    if askpass_helper:
        environment = dict(os.environ)
        environment["SSH_ASKPASS"] = askpass_helper
        environment["SSH_ASKPASS_REQUIRE"] = "force"
        environment["DISPLAY"] = environment.get("DISPLAY") or "hermes-iam:0"
        environment["HERMES_SSH_ASKPASS_SECRET"] = (
            credentials.password or credentials.passphrase
        )

    for label, command in commands.items():
        try:
            process = await asyncio.create_subprocess_exec(
                *_openssh_arguments(
                    credentials,
                    command,
                    askpass_enabled=bool(askpass_helper),
                ),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=environment,
            )
        except FileNotFoundError as exc:
            raise _AuditUnavailable(
                "No hay Paramiko ni un cliente OpenSSH disponible para la auditoría."
            ) from exc
        except OSError as exc:
            raise _AuditUnavailable(
                f"No se pudo iniciar OpenSSH para {target}: {_clean_error(exc)}"
            ) from exc

        timed_out = False
        try:
            raw_output, raw_error = await asyncio.wait_for(
                process.communicate(),
                timeout=SSH_TIMEOUT_SECONDS,
            )
        except TimeoutError:
            timed_out = True
            process.kill()
            raw_output, raw_error = await process.communicate()

        output = raw_output.decode("utf-8", errors="replace")
        error = raw_error.decode("utf-8", errors="replace")
        outputs[label] = output
        if timed_out:
            errors.append(f"{label}: conexión/comando excedió el timeout de 5 segundos")
            break
        if process.returncode not in _ACCEPTED_EXIT_CODES[label]:
            detail = _clean_error(error or f"exit_code={process.returncode}")
            errors.append(f"{label}: {detail}")
            # Un fallo de autenticación o de red se repetiría en cada comando.
            if process.returncode == 255:
                break

    demo_proof_note = _demo_proof_result_note(
        scheduled="demo_proof" in commands,
        skipped_note=skipped_proof_note,
        output=outputs.get("demo_proof"),
        errors=errors,
        target=target,
    )
    return _Snapshot(
        outputs=outputs,
        target=target,
        simulated=False,
        errors=tuple(errors),
        demo_proof_note=demo_proof_note,
    )


async def _collect_openssh(
    credentials: _Credentials,
    demo_proof: bool = False,
) -> _Snapshot:
    """Fallback OpenSSH con askpass temporal y verificación estricta de huellas."""
    if not credentials.password and not credentials.passphrase:
        return await _collect_openssh_commands(credentials, "", demo_proof)
    with tempfile.TemporaryDirectory(prefix="hermes-ssh-askpass-") as temp_dir:
        return await _collect_openssh_commands(
            credentials,
            _create_askpass_helper(temp_dir),
            demo_proof,
        )


def _effective_sshd_directives(raw_config: str) -> dict[str, str]:
    effective: dict[str, str] = {}
    for raw_line in raw_config.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 2)
        if len(parts) < 2:
            continue
        directive = parts[0].lower()
        if directive not in {"permitrootlogin", "passwordauthentication"}:
            continue
        # OpenSSH usa el primer valor obtenido para estas directivas.
        if directive not in effective:
            effective[directive] = parts[1].strip().strip("\"'").lower()
    return effective


def _sshd_findings(raw_config: str) -> list[_Finding]:
    directives = _effective_sshd_directives(raw_config)
    findings: list[_Finding] = []

    root_login = directives.get("permitrootlogin")
    if root_login is None:
        findings.append(
            _Finding(
                "SSH_ROOT_LOGIN_UNVERIFIED",
                35.0,
                "No se encontró una directiva activa PermitRootLogin en sshd_config.",
                "Configurar explícitamente PermitRootLogin no y revisar los Includes de sshd.",
            )
        )
    elif root_login != "no":
        enabled = root_login == "yes"
        findings.append(
            _Finding(
                "SSH_ROOT_LOGIN_ENABLED" if enabled else "SSH_ROOT_LOGIN_WEAK",
                45.0 if enabled else 35.0,
                f"PermitRootLogin está configurado como {root_login!r} en lugar de 'no'.",
                "Configurar PermitRootLogin no y administrar el host con una cuenta sin privilegios y sudo.",
            )
        )

    password_auth = directives.get("passwordauthentication")
    if password_auth is None:
        findings.append(
            _Finding(
                "SSH_PASSWORD_AUTH_UNVERIFIED",
                35.0,
                "No se encontró una directiva activa PasswordAuthentication; su valor efectivo no está confirmado.",
                "Configurar PasswordAuthentication no y autenticar SSH únicamente con llaves o certificados.",
            )
        )
    elif password_auth != "no":
        findings.append(
            _Finding(
                "SSH_PASSWORD_AUTH_ENABLED",
                35.0,
                f"PasswordAuthentication está configurado como {password_auth!r}.",
                "Desactivar PasswordAuthentication, rotar credenciales expuestas y exigir llaves SSH.",
            )
        )
    return findings


def _shadow_findings(raw_mode: str) -> list[_Finding]:
    match = re.search(r"(?m)^\s*([0-7]{1,4})\s*$", raw_mode)
    if match is None:
        return [
            _Finding(
                "SHADOW_PERMISSIONS_UNVERIFIED",
                35.0,
                "No se obtuvo un modo octal válido para /etc/shadow.",
                "Verificar manualmente que /etc/shadow tenga modo 0640 o más restrictivo.",
            )
        ]

    mode = int(match.group(1), 8)
    # Se permite lectura de grupo (0640), pero no escritura/ejecución de grupo,
    # ningún permiso para otros ni bits especiales.
    if mode & 0o7037:
        return [
            _Finding(
                "SHADOW_PERMISSIONS_TOO_OPEN",
                45.0,
                f"/etc/shadow tiene permisos excesivos ({match.group(1)}).",
                "Restringir /etc/shadow a root con modo 0640 o 0600 y revisar accesos previos.",
            )
        ]
    return []


def _listener_findings(raw_listeners: str) -> list[_Finding]:
    findings: list[_Finding] = []
    seen_ports: set[int] = set()
    wildcard = re.compile(r"(?:0\.0\.0\.0|\*|\[::\]|::):(?P<port>\d+)")
    process_pattern = re.compile(r'users:\(\("([^"]+)"')

    for line in raw_listeners.splitlines():
        for match in wildcard.finditer(line):
            port = int(match.group("port"))
            service = _RISKY_LISTENING_PORTS.get(port)
            if service is None or port in seen_ports:
                continue
            seen_ports.add(port)
            process_match = process_pattern.search(line)
            process_name = process_match.group(1) if process_match else "proceso desconocido"
            findings.append(
                _Finding(
                    "INSECURE_NETWORK_SERVICE_EXPOSED",
                    40.0,
                    f"{service} escucha en todas las interfaces (puerto {port}, {process_name}).",
                    f"Deshabilitar el servicio del puerto {port} o limitarlo por interfaz y firewall tras validar su necesidad.",
                    resource=str(port),
                )
            )
    return findings


def _suid_findings(raw_suid: str) -> list[_Finding]:
    findings: list[_Finding] = []
    seen_paths: set[str] = set()
    for raw_line in raw_suid.splitlines():
        path = raw_line.strip()
        if not path or path in seen_paths:
            continue
        seen_paths.add(path)
        binary_name = Path(path).name.lower()
        volatile_path = path.startswith(("/tmp/", "/var/tmp/", "/dev/shm/", "/home/"))
        if binary_name not in _DANGEROUS_SUID_NAMES and not volatile_path:
            continue
        findings.append(
            _Finding(
                "DANGEROUS_SUID_BINARY",
                40.0,
                f"Binario SUID con potencial de escalada de privilegios: {path}.",
                f"Retirar el bit SUID de {path} si no está estrictamente justificado y verificar su integridad.",
                resource=path,
            )
        )
    return findings


def _uid0_findings(raw_accounts: str) -> list[_Finding]:
    accounts = list(
        dict.fromkeys(
            line.strip() for line in raw_accounts.splitlines() if line.strip()
        )
    )
    unexpected = [account for account in accounts if account != "root"]
    if unexpected:
        shown = ", ".join(unexpected[:8])
        if len(unexpected) > 8:
            shown += f" y {len(unexpected) - 8} más"
        return [
            _Finding(
                "UID0_NON_ROOT_ACCOUNT",
                80.0,
                f"Cuentas distintas de root con UID 0: {shown}.",
                "Validar el propósito de cada cuenta, revocar las no autorizadas y asignar un UID único no privilegiado tras preservar evidencias.",
            )
        ]
    if not accounts:
        return [
            _Finding(
                "UID0_ACCOUNTS_UNVERIFIED",
                35.0,
                "No se obtuvo ninguna cuenta con UID 0 desde /etc/passwd.",
                "Verificar la integridad de /etc/passwd y repetir la consulta de solo lectura con privilegios suficientes.",
            )
        ]
    return []


def _nopasswd_findings(raw_rules: str) -> list[_Finding]:
    rules: list[str] = []
    for raw_line in raw_rules.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        match = re.match(r"^.*?:(?P<line>\d+):(?P<rule>.*)$", line)
        rule = match.group("rule").strip() if match else line
        # grep también puede encontrar ejemplos comentados; no son reglas activas.
        if rule.startswith("#"):
            continue
        rules.append(_clean_error(line))
    if not rules:
        return []
    shown = "; ".join(rules[:3])
    if len(rules) > 3:
        shown += f"; y {len(rules) - 3} reglas adicionales"
    return [
        _Finding(
            "SUDO_NOPASSWD_ENABLED",
            65.0,
            f"Reglas sudo con NOPASSWD detectadas: {shown}.",
            "Revisar cada regla con visudo, sustituir NOPASSWD por autenticación interactiva y limitar usuario, host y comandos permitidos.",
        )
    ]


def _privileged_group_findings(raw_groups: str) -> list[_Finding]:
    findings: list[_Finding] = []
    seen: set[tuple[str, str]] = set()
    for raw_line in raw_groups.splitlines():
        parts = raw_line.strip().split(":")
        if len(parts) < 4:
            continue
        group = parts[0].strip()
        if group not in {"sudo", "wheel", "docker"}:
            continue
        for raw_member in parts[3].split(","):
            member = raw_member.strip()
            if not member or member == "root" or (group, member) in seen:
                continue
            seen.add((group, member))
            docker_note = (
                ", cuyo acceso al daemon equivale normalmente a root"
                if group == "docker"
                else ""
            )
            findings.append(
                _Finding(
                    "PRIVILEGED_GROUP_MEMBERSHIP",
                    50.0 if group == "docker" else 30.0,
                    f"La cuenta {member} pertenece al grupo privilegiado {group}{docker_note}.",
                    f"Confirmar la necesidad de {member} en {group}; si no está justificada, retirarla con gpasswd -d y revisar sus accesos recientes.",
                    resource=f"{group}:{member}",
                )
            )
    return findings


def _linux_remediation_artifact(finding: _Finding) -> str:
    """Genera hardening aplicable y evita interpolar rutas remotas sin quoting."""
    if finding.attack_type.startswith("SSH_"):
        return """### sshd_config endurecido: /etc/ssh/sshd_config.d/99-hermes-hardening.conf
```ini
PermitRootLogin no
PasswordAuthentication no
```

### Aplicar y validar OpenSSH
```bash
sudo tee /etc/ssh/sshd_config.d/99-hermes-hardening.conf >/dev/null <<'EOF'
PermitRootLogin no
PasswordAuthentication no
EOF
sudo chown root:root /etc/ssh/sshd_config.d/99-hermes-hardening.conf
sudo chmod 0644 /etc/ssh/sshd_config.d/99-hermes-hardening.conf
sudo sshd -t
sudo systemctl reload sshd 2>/dev/null || sudo systemctl reload ssh
```"""
    if finding.attack_type.startswith("SHADOW_"):
        return """### Permisos mínimos para /etc/shadow
```bash
sudo chown root:root /etc/shadow
sudo chmod 0600 /etc/shadow
sudo stat -c '%a %U:%G %n' /etc/shadow
```"""
    if finding.attack_type == "INSECURE_NETWORK_SERVICE_EXPOSED":
        try:
            port = int(finding.resource)
        except ValueError:
            port = 23
        if not 1 <= port <= 65535:
            port = 23
        return f"""### Bloqueo del servicio expuesto en el puerto {port}
```bash
sudo ufw deny {port}
sudo ss -tulpn | grep -E ':{port}\\b'
```"""
    if finding.attack_type == "DANGEROUS_SUID_BINARY":
        path = shlex.quote(finding.resource or "/usr/local/bin/find")
        return f"""### Retirar SUID y verificar integridad de {path}
```bash
sudo chmod u-s -- {path}
sudo stat -c '%a %U:%G %n' -- {path}
sha256sum -- {path}
```"""
    if finding.attack_type == "UID0_NON_ROOT_ACCOUNT":
        return """### Contener y corregir cuentas UID 0 no autorizadas
Sustituye los identificadores de ejemplo solo después de confirmar la cuenta y elegir un UID libre.
```bash
sudo passwd -l cuenta_uid0_no_autorizada
sudo usermod -u uid_unico_no_privilegiado cuenta_uid0_no_autorizada
awk -F: '($3 == 0) {print $1}' /etc/passwd
```"""
    if finding.attack_type == "SUDO_NOPASSWD_ENABLED":
        return """### Eliminar NOPASSWD y validar sudoers
Edita cada archivo señalado por el hallazgo; por ejemplo, cambia `NOPASSWD: ALL` por `ALL` y reduce los comandos permitidos.
```bash
sudo visudo -f /etc/sudoers
sudo visudo -f /etc/sudoers.d/archivo_reportado
sudo visudo -c
```"""
    if finding.attack_type == "PRIVILEGED_GROUP_MEMBERSHIP":
        group, _, account = finding.resource.partition(":")
        if group not in {"sudo", "wheel", "docker"}:
            group = "sudo"
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}\$?", account) is None:
            account = "cuenta_no_autorizada"
        quoted_account = shlex.quote(account)
        quoted_group = shlex.quote(group)
        return f"""### Retirar {quoted_account} del grupo {quoted_group} si no está autorizado
```bash
sudo gpasswd -d {quoted_account} {quoted_group}
getent group {quoted_group}
```"""
    return """### Validación defensiva posterior al hardening
```bash
sudo sshd -t
sudo stat -c '%a %U:%G %n' /etc/shadow
sudo ss -tulpn
awk -F: '($3 == 0) {print $1}' /etc/passwd
sudo visudo -c
getent group sudo wheel docker
```"""


def _build_linux_remediation(findings: list[_Finding]) -> str:
    explanations = list(dict.fromkeys(finding.remediation for finding in findings))
    artifacts = list(
        dict.fromkeys(_linux_remediation_artifact(finding) for finding in findings)
    )
    return (
        "### Explicación y solución\n- "
        + "\n- ".join(explanations)
        + "\n\n"
        + "\n\n".join(artifacts)
    )


def _evaluate_snapshot(snapshot: _Snapshot) -> dict[str, Any]:
    parsers = (
        ("sshd_config", _sshd_findings),
        ("shadow_mode", _shadow_findings),
        ("listeners", _listener_findings),
        ("suid_binaries", _suid_findings),
        ("uid0_accounts", _uid0_findings),
        ("nopasswd_rules", _nopasswd_findings),
        ("privileged_groups", _privileged_group_findings),
    )
    findings: list[_Finding] = []
    for label, parser in parsers:
        if label not in snapshot.outputs:
            continue
        raw_output = snapshot.outputs[label]
        # Una salida vacía de un comando fallido no es evidencia de una
        # configuración insegura: se reporta como auditoría incompleta.
        command_failed = any(
            error.startswith(f"{label}:") for error in snapshot.errors
        )
        if command_failed and not raw_output.strip():
            continue
        findings.extend(parser(raw_output))
    findings.sort(key=lambda finding: finding.weight, reverse=True)

    if snapshot.simulated:
        mode = "simulada"
    elif "demo_proof" in snapshot.outputs:
        mode = "SSH con demo_proof acotado"
    else:
        mode = "SSH de solo lectura"

    if not findings:
        if snapshot.errors:
            details = "; ".join(snapshot.errors[:4])
            result = _unavailable_result(
                f"Auditoría {mode} de {snapshot.target} incompleta: {details}.",
                "Revisar conectividad, autenticación, huella known_hosts y permisos de solo lectura antes de repetir la auditoría.",
            )
        else:
            result = _contract_result(
                decision="ALLOW",
                risk_score=0.0,
                attack_detected=False,
                attack_type=None,
                ai_diagnosis=(
                    f"Auditoría {mode} de {snapshot.target} sin hallazgos en SSH, "
                    "/etc/shadow, servicios expuestos, binarios SUID o privilegios "
                    "de usuarios revisados."
                ),
                remediation=None,
            )
    else:
        risk_score = min(100.0, sum(finding.weight for finding in findings))
        decision: Decision = (
            "BLOCK_AND_REVOKE" if risk_score >= 70.0 else "REQUIRE_MFA"
        )
        diagnosis_items = [finding.message for finding in findings[:10]]
        if len(findings) > 10:
            diagnosis_items.append(f"y {len(findings) - 10} hallazgos adicionales")
        if snapshot.errors:
            diagnosis_items.append(
                "telemetría parcial: " + "; ".join(snapshot.errors[:3])
            )
        result = _contract_result(
            decision=decision,
            risk_score=risk_score,
            attack_detected=True,
            attack_type=findings[0].attack_type,
            ai_diagnosis=(
                f"Auditoría {mode} de {snapshot.target} con {len(findings)} hallazgos: "
                + " ".join(diagnosis_items)
            ),
            remediation=_build_linux_remediation(findings),
        )

    if snapshot.demo_proof_note:
        result["ai_diagnosis"] += " " + snapshot.demo_proof_note
    return result


def _patch_credentials(
    host: str | None,
    port: int | None,
    username: str | None,
    password: str | None,
) -> _Credentials:
    """Valida credenciales efímeras, con respaldo local solo desde el entorno.

    Los secretos nunca se incluyen en el objeto devuelto al cliente ni en logs.
    Las variables de entorno permiten repetir el laboratorio sin persistir la
    contraseña en PostgreSQL; el cuerpo de aprobación tiene siempre prioridad.
    """
    target_host = str(host or os.getenv("LINUX_AUDIT_HOST", "")).strip()
    target_user = str(
        username or os.getenv("LINUX_AUDIT_USERNAME", "")
    ).strip()
    secret = str(
        password if password else os.getenv("LINUX_AUDIT_PASSWORD", "")
    )
    raw_port = port or os.getenv("LINUX_AUDIT_PORT", "22")
    try:
        target_port = int(raw_port)
    except (TypeError, ValueError) as exc:
        raise ValueError("El puerto SSH debe ser un entero entre 1 y 65535.") from exc
    if not 1 <= target_port <= 65535:
        raise ValueError("El puerto SSH debe estar entre 1 y 65535.")
    if not target_host or not target_user or not secret:
        raise ValueError(
            "Aplicar el parche SSH requiere host, username y password."
        )
    if any(character in target_host for character in "\x00\r\n") or target_host.startswith("-"):
        raise ValueError("El host SSH contiene caracteres no válidos.")
    if any(character in target_user for character in "\x00\r\n") or target_user.startswith("-"):
        raise ValueError("El usuario SSH contiene caracteres no válidos.")
    return _Credentials(
        host=target_host,
        port=target_port,
        username=target_user,
        password=secret,
        key_filename="",
        passphrase="",
        known_hosts=str(os.getenv("LINUX_AUDIT_KNOWN_HOSTS", "")).strip(),
    )


def _prepare_patch_script(patch_script: str) -> str:
    """Devuelve el script ejecutable; acepta Markdown con bloques shell."""
    text = str(patch_script or "").replace("\x00", "")
    blocks = _FENCED_SHELL_BLOCK_RE.findall(text)
    if blocks:
        return "\n".join(block.strip() for block in blocks if block.strip())
    return text


def _patch_failure(
    message: str,
    stdout: str = "",
    stderr: str = "",
) -> dict[str, Any]:
    return {
        "applied": False,
        "proof_path": None,
        "proof_content": None,
        "root_proof_path": None,
        "receipt_path": None,
        "receipt_content": None,
        "stdout": stdout,
        "stderr": stderr,
        "error": message,
        "spoken_reply": (
            "La remediación no quedó confirmada ni generé una evidencia de "
            "éxito. Revisa el error controlado y el estado del servidor."
        ),
    }


_PROOF_SECRET_ASSIGNMENT_RE = re.compile(
    r"(?i)\b(password|passwd|passphrase|contraseña|contrasena|secret)"
    r"(\s*[:=]\s*)([^\s,;]+)"
)


def _redact_secret_text(value: Any, secret: str = "") -> str:
    """Redacta el secreto exacto y asignaciones antes de exponer cualquier texto."""
    text = str(value or "")
    if secret:
        text = text.replace(secret, "[REDACTED]")
    return _PROOF_SECRET_ASSIGNMENT_RE.sub(
        lambda match: f"{match.group(1)}{match.group(2)}[REDACTED]",
        text,
    )


def _redact_patch_result(value: Any, secret: str) -> Any:
    """Aplica defensa en profundidad a toda la salida, incluidos errores y stdout."""
    if isinstance(value, Mapping):
        return {
            str(key): _redact_patch_result(item, secret)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_redact_patch_result(item, secret) for item in value]
    if isinstance(value, tuple):
        return tuple(_redact_patch_result(item, secret) for item in value)
    if isinstance(value, str):
        return _redact_secret_text(value, secret)
    return value


def _proof_metadata(
    value: Any,
    secret: str,
    fallback: str,
    *,
    limit: int = 240,
) -> str:
    """Convierte metadatos a una sola línea sin controles ni credenciales."""
    text = _redact_secret_text(value or fallback, secret)
    return " ".join(text.split()).strip()[:limit] or fallback


def _controlled_patch_actions(patch_script: str) -> tuple[list[str], bool]:
    """Selecciona acciones propias; jamás ejecuta el shell aportado por el LLM.

    El texto aprobado actúa únicamente como declaración de intención. Los
    comandos reales se construyen abajo con rutas y valores fijos.
    """
    script = _prepare_patch_script(patch_script).replace("\r", "")
    directives: list[str] = []
    for directive in ("PermitRootLogin", "PasswordAuthentication"):
        if re.search(
            rf"(?im)^\s*{directive}\s+no\s*(?:#.*)?$",
            script,
        ):
            directives.append(f"{directive} no")
    harden_shadow = bool(
        re.search(
            r"(?i)\bchmod\s+(?:0?600)\s+(?:--\s+)?/etc/shadow\b",
            script,
        )
    )
    return directives, harden_shadow


def _privileged_command(command: str) -> str:
    """Usa sudo no interactivo para no transmitir ni registrar la contraseña."""
    quoted = shlex.quote(command)
    return (
        'if [ "$(id -u)" -eq 0 ]; then '
        f"sh -c {quoted}; "
        f"else sudo -n sh -c {quoted}; fi"
    )


def _reload_sshd_command() -> str:
    return 'set -eu; if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet sshd 2>/dev/null; then systemctl reload sshd; elif command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet ssh 2>/dev/null; then systemctl reload ssh; elif command -v service >/dev/null 2>&1 && service ssh status >/dev/null 2>&1; then service ssh reload; elif command -v service >/dev/null 2>&1 && service sshd status >/dev/null 2>&1; then service sshd reload; elif [ -f /var/run/sshd.pid ]; then kill -HUP $(cat /var/run/sshd.pid); else MASTER_PID=$(ps -ef | awk \'!/awk/ && /sshd:.*\\[listener\\]/ {print $1; exit}\'); if [ -n "$MASTER_PID" ]; then kill -HUP "$MASTER_PID"; fi; fi'

def _restore_sshd_hardening(
    client: Any,
    stdout_parts: list[str],
    stderr_parts: list[str],
) -> None:
    """Revierte el drop-in y recarga la última configuración válida."""
    restore = (
        "set -eu; "
        f"if [ -f {SSHD_HARDENING_BACKUP_PATH} ]; then "
        f"cp -p {SSHD_HARDENING_BACKUP_PATH} {SSHD_HARDENING_PATH}; "
        f"else rm -f {SSHD_HARDENING_PATH}; fi; "
        f"rm -f {SSHD_HARDENING_PATH}.tmp; "
        "sshd -t"
    )
    try:
        _, output, error = _exec_paramiko(
            client,
            _privileged_command(restore),
            timeout=PATCH_TIMEOUT_SECONDS,
        )
        stdout_parts.append(output)
        stderr_parts.append(error)
        _, output, error = _exec_paramiko(
            client,
            _privileged_command(_reload_sshd_command()),
            timeout=PATCH_TIMEOUT_SECONDS,
        )
        stdout_parts.append(output)
        stderr_parts.append(error)
    except Exception as exc:
        # No se registra el texto de la excepción: podría contener datos del payload.
        stderr_parts.append(f"rollback: {type(exc).__name__}")


def _proof_finding_lines(
    findings: Any,
    directives: list[str],
    harden_shadow: bool,
    secret: str,
) -> list[str]:
    """Normaliza hallazgos sin copiar scripts ni valores sensibles a la nota."""
    if isinstance(findings, Mapping) or isinstance(findings, str):
        raw_items = [findings]
    elif findings is None:
        raw_items = []
    else:
        try:
            raw_items = list(findings)
        except TypeError:
            raw_items = [str(findings)]

    lines: list[str] = []
    for item in raw_items[:20]:
        if isinstance(item, Mapping):
            attack_type = _proof_metadata(
                item.get("attack_type") or item.get("type"),
                secret,
                "SECURITY_FINDING",
                limit=100,
            )
            message = _proof_metadata(
                item.get("message") or item.get("ai_diagnosis"),
                secret,
                "Hallazgo revisado en la auditoría.",
                limit=300,
            )
            candidate = f"{attack_type}: {message}"
        else:
            candidate = _proof_metadata(
                item, secret, "Hallazgo revisado.", limit=400
            )
        searchable = candidate.lower()
        covered_ssh = bool(directives) and any(
            marker in searchable
            for marker in ("ssh", "permitrootlogin", "passwordauthentication")
        )
        covered_shadow = harden_shadow and "shadow" in searchable
        if covered_ssh or covered_shadow:
            lines.append(candidate)
    if not lines:
        if directives:
            lines.append("Configuración insegura de OpenSSH en sshd_config.")
        if harden_shadow:
            lines.append("Permisos excesivos detectados en /etc/shadow.")
    return lines or ["Hallazgos de la remediación aprobada."]


def _build_hitl_proof(
    credentials: _Credentials,
    *,
    audit_id: str | None,
    operator: str | None,
    findings: Any,
    directives: list[str],
    harden_shadow: bool,
) -> tuple[str, list[str], list[str]]:
    """Genera evidencia autocontenida sin incluir el script ni la contraseña."""
    finding_lines = _proof_finding_lines(
        findings,
        directives,
        harden_shadow,
        credentials.password,
    )
    actions = [
        f"Directiva endurecida en {SSHD_HARDENING_PATH}: {directive}."
        for directive in directives
    ]
    if directives:
        actions.append(
            "Respaldo del drop-in, validación sshd -t/sshd -T y recarga sin detener sshd."
        )
    if harden_shadow:
        actions.append("Permisos de /etc/shadow restringidos a 0600.")
    actions.append("Comandos arbitrarios del texto de remediación no ejecutados.")

    lines = [
        "¡Hola, jurado! Soy Hermes — Remediación Human-in-the-Loop ejecutada en vivo",
        f"Timestamp UTC: {datetime.now(timezone.utc).isoformat()}",
        "audit_id: "
        + _proof_metadata(
            audit_id,
            credentials.password,
            "NO_PROPORCIONADO_POR_EL_ENDPOINT",
            limit=128,
        ),
        "Operador autenticado: "
        + _proof_metadata(
            operator,
            credentials.password,
            "NO_PROPORCIONADO_POR_EL_ENDPOINT",
            limit=160,
        ),
        "Usuario SSH: "
        + _proof_metadata(
            credentials.username,
            credentials.password,
            "NO_DISPONIBLE",
            limit=100,
        ),
        f"Host: {credentials.host}:{credentials.port}",
        "Hallazgos mitigados:",
        *(f"- {line}" for line in finding_lines),
        "Acciones aplicadas:",
        *(f"- {action}" for action in actions),
    ]
    content = "\n".join(lines) + "\n"
    # La nota remota también queda saneada aunque un metadato contenga el secreto.
    return _redact_secret_text(content, credentials.password), finding_lines, actions


def _apply_linux_patch_ssh_sync(
    credentials: _Credentials,
    patch_script: str,
    *,
    audit_id: str | None = None,
    operator: str | None = None,
    findings: Any = None,
) -> dict[str, Any]:
    """Aplica solo una lista blanca y verifica la nota leyéndola por SSH."""
    directives, harden_shadow = _controlled_patch_actions(patch_script)
    if not directives and not harden_shadow:
        return _patch_failure(
            "La remediación no contiene acciones HITL permitidas. Se admiten "
            "PermitRootLogin no, PasswordAuthentication no y chmod 0600 /etc/shadow."
        )

    stdout_parts: list[str] = []
    stderr_parts: list[str] = []
    try:
        client = _connect_paramiko(credentials)
    except Exception as exc:
        return _patch_failure(
            f"No se pudo conectar por SSH con "
            f"{credentials.host}:{credentials.port}: {_clean_error(exc)}"
        )

    ssh_change_attempted = False

    def run(command: str, *, privileged: bool = True) -> tuple[int, str, str]:
        actual = _privileged_command(command) if privileged else command
        code, output, error = _exec_paramiko(
            client,
            actual,
            timeout=PATCH_TIMEOUT_SECONDS,
        )
        stdout_parts.append(output)
        stderr_parts.append(error)
        return code, output, error

    def rollback() -> None:
        if ssh_change_attempted:
            _restore_sshd_hardening(client, stdout_parts, stderr_parts)

    try:
        if directives:
            hardening_content = "\n".join(directives) + "\n"
            write_hardening = (
                "set -eu; "
                "mkdir -p /etc/ssh/sshd_config.d; "
                f"if [ -f {SSHD_HARDENING_PATH} ]; then "
                f"cp -p {SSHD_HARDENING_PATH} {SSHD_HARDENING_BACKUP_PATH}; "
                f"else rm -f {SSHD_HARDENING_BACKUP_PATH}; fi; "
                f"printf '%s' {shlex.quote(hardening_content)} "
                f"> {SSHD_HARDENING_PATH}.tmp; "
                f"chown root:root {SSHD_HARDENING_PATH}.tmp; "
                f"chmod 0644 {SSHD_HARDENING_PATH}.tmp; "
                f"mv {SSHD_HARDENING_PATH}.tmp {SSHD_HARDENING_PATH}"
            )
            # Marca antes de ejecutar: incluso un fallo a mitad exige rollback.
            ssh_change_attempted = True
            code, _, error = run(write_hardening)
            if code != 0:
                rollback()
                return _patch_failure(
                    f"No se pudo escribir el hardening SSH (exit_code={code}): "
                    f"{_clean_error(error)}. Se intentó restaurar la configuración.",
                    "".join(stdout_parts),
                    "".join(stderr_parts),
                )

            code, _, error = run("sshd -t")
            if code != 0:
                rollback()
                return _patch_failure(
                    f"sshd -t rechazó la configuración (exit_code={code}): "
                    f"{_clean_error(error)}. Se restauró el drop-in anterior.",
                    "".join(stdout_parts),
                    "".join(stderr_parts),
                )

            code, effective_output, error = run("sshd -T")
            effective: dict[str, str] = {}
            for raw_line in effective_output.splitlines():
                parts = raw_line.strip().split(None, 1)
                if len(parts) == 2:
                    effective[parts[0].lower()] = parts[1].strip().lower()
            expected = {
                directive.split(None, 1)[0].lower(): "no"
                for directive in directives
            }
            not_effective = [
                directive
                for directive, value in expected.items()
                if effective.get(directive) != value
            ]
            if code != 0 or not_effective:
                rollback()
                detail = _clean_error(error) if code != 0 else (
                    "directivas no efectivas: " + ", ".join(not_effective)
                )
                return _patch_failure(
                    "La configuración endurecida no quedó efectiva; se restauró "
                    f"el drop-in anterior. {detail}",
                    "".join(stdout_parts),
                    "".join(stderr_parts),
                )

            code, _, error = run(_reload_sshd_command())
            if code != 0:
                rollback()
                return _patch_failure(
                    f"No se pudo recargar sshd sin detenerlo (exit_code={code}): "
                    f"{_clean_error(error)}. Se restauró el drop-in anterior.",
                    "".join(stdout_parts),
                    "".join(stderr_parts),
                )

        if harden_shadow:
            code, _, error = run(
                "set -eu; chmod 0600 /etc/shadow; "
                "stat -c '%a %U:%G %n' /etc/shadow"
            )
            if code != 0:
                rollback()
                return _patch_failure(
                    f"No se pudieron restringir los permisos de /etc/shadow "
                    f"(exit_code={code}): {_clean_error(error)}",
                    "".join(stdout_parts),
                    "".join(stderr_parts),
                )

        proof, finding_lines, actions = _build_hitl_proof(
            credentials,
            audit_id=audit_id,
            operator=operator,
            findings=findings,
            directives=directives,
            harden_shadow=harden_shadow,
        )
        write_proof = (
            f"printf '%s' {shlex.quote(proof)} > {HITL_PROOF_PATH} && "
            f"chmod 0644 {HITL_PROOF_PATH}"
        )
        code, _, error = run(write_proof)
        if code != 0:
            rollback()
            return _patch_failure(
                f"No se pudo escribir {HITL_PROOF_PATH} (exit_code={code}): "
                f"{_clean_error(error)}",
                "".join(stdout_parts),
                "".join(stderr_parts),
            )

        # La respuesta nunca reutiliza la copia local: debe leerse del contenedor.
        code, proof_content, error = run(
            f"cat {HITL_PROOF_PATH}",
            privileged=False,
        )
        if code != 0 or proof_content != proof:
            rollback()
            detail = (
                _clean_error(error)
                if code != 0
                else "el contenido leído no coincide con el contenido aprobado"
            )
            return _patch_failure(
                f"No se pudo verificar la evidencia HITL: {detail}",
                "".join(stdout_parts),
                "".join(stderr_parts),
            )

        root_proof_path: str | None = None
        try:
            root_code, root_output, _ = run(
                f"if [ -d /root ]; then cp {HITL_PROOF_PATH} "
                f"{HITL_ROOT_PROOF_PATH} && chmod 0600 {HITL_ROOT_PROOF_PATH} "
                "&& printf 'hermes-root-proof-created'; fi"
            )
            if root_code == 0 and "hermes-root-proof-created" in root_output:
                root_proof_path = HITL_ROOT_PROOF_PATH
        except Exception:
            # /root es una copia opcional; /tmp ya fue escrito y leído con éxito.
            root_proof_path = None

        return {
            "applied": True,
            "proof_path": HITL_PROOF_PATH,
            "proof_content": proof_content,
            "root_proof_path": root_proof_path,
            "receipt_path": HITL_PROOF_PATH,
            "receipt_content": proof_content,
            "audit_id": _proof_metadata(
                audit_id,
                credentials.password,
                "NO_PROPORCIONADO_POR_EL_ENDPOINT",
                limit=128,
            ),
            "operator": _proof_metadata(
                operator,
                credentials.password,
                "NO_PROPORCIONADO_POR_EL_ENDPOINT",
                limit=160,
            ),
            "findings_mitigated": finding_lines,
            "actions_applied": actions,
            "stdout": "".join(stdout_parts),
            "stderr": "".join(stderr_parts),
            "spoken_reply": (
                "Remediación Human-in-the-Loop aplicada y validada. La evidencia "
                f"real fue escrita y leída en {HITL_PROOF_PATH}."
            ),
        }
    except Exception as exc:
        rollback()
        return _patch_failure(
            "La aplicación HITL falló de forma controlada "
            f"({type(exc).__name__}): {_clean_error(exc)}",
            "".join(stdout_parts),
            "".join(stderr_parts),
        )
    finally:
        try:
            client.close()
        except Exception:
            logger.warning(
                "No se pudo cerrar limpiamente la sesión SSH de %s:%s",
                credentials.host,
                credentials.port,
            )


async def apply_linux_patch_ssh(
    host: str | None = None,
    port: int | None = None,
    username: str | None = None,
    password: str | None = None,
    patch_script: str = "",
    *,
    approved: bool = True,
    audit_id: str | None = None,
    operator: str | None = None,
    findings: Any = None,
) -> dict[str, Any]:
    """Ejecuta hardening HITL sin persistir ni reflejar la contraseña.

    ``approved=True`` por defecto conserva el contrato del router histórico,
    que ya exige aprobación antes de invocar esta función. Integraciones nuevas
    deben usar :func:`apply_linux_hitl_ssh`, cuya aprobación y metadatos son
    obligatorios. ``approved=False`` siempre cancela antes de abrir SSH.
    """
    if approved is not True:
        return _patch_failure(
            "Se requiere approved=true; no se abrió ninguna conexión SSH."
        )
    try:
        credentials = _patch_credentials(host, port, username, password)
    except ValueError as exc:
        return _patch_failure(f"Configuración SSH inválida: {_clean_error(exc)}")

    try:
        result = await asyncio.to_thread(
            _apply_linux_patch_ssh_sync,
            credentials,
            patch_script,
            audit_id=audit_id,
            operator=operator,
            findings=findings,
        )
    except _AuditUnavailable as exc:
        result = _patch_failure(_clean_error(exc))
    except Exception as exc:
        # El tipo basta para depurar; el mensaje podría arrastrar credenciales.
        logger.error(
            "Fallo inesperado aplicando el parche SSH (%s).",
            type(exc).__name__,
        )
        result = _patch_failure(
            "La aplicación del parche falló de forma controlada "
            f"({type(exc).__name__})."
        )
    return _redact_patch_result(result, credentials.password)


async def apply_linux_hitl_ssh(
    host: str | None = None,
    port: int | None = None,
    username: str | None = None,
    password: str | None = None,
    patch_script: str = "",
    *,
    approved: bool,
    audit_id: str,
    operator: str,
    findings: Any = None,
) -> dict[str, Any]:
    """API HITL estricta para endpoints nuevos con JWT y operador autenticado."""
    if approved is not True:
        return _patch_failure(
            "Se requiere approved=true; no se abrió ninguna conexión SSH."
        )
    if not str(audit_id or "").strip() or not str(operator or "").strip():
        return _patch_failure(
            "La aprobación HITL requiere audit_id y operador autenticado."
        )
    return await apply_linux_patch_ssh(
        host,
        port,
        username,
        password,
        patch_script,
        approved=True,
        audit_id=audit_id,
        operator=operator,
        findings=findings,
    )


async def audit_linux(
    payload: Mapping[str, Any] | None = None,
    demo_proof: bool = False,
) -> dict[str, Any]:
    """Audita un host o snapshot y devuelve exactamente el contrato IAM.

    ``simulated`` vale ``True`` por defecto para una demostración segura. En modo
    real se exigen host, usuario y contraseña/llave. La auditoría usa únicamente
    ``READONLY_SSH_COMMANDS``; ``demo_proof`` habilita una única escritura fija en
    /tmp solo cuando el modo es real y el host es loopback o una IP privada.
    """
    params = dict(payload or {})
    raw_secret = _nested_value(params, ("password", "ssh_password"))
    audit_secret = str(
        raw_secret
        if raw_secret is not None
        else os.getenv("LINUX_AUDIT_PASSWORD", "")
    )
    simulated = _as_bool(params.get("simulated", True))
    proof_requested = _as_bool(demo_proof) or _as_bool(
        params.get("demo_proof", False)
    )
    params["demo_proof"] = proof_requested
    try:
        if simulated:
            snapshot = _simulated_snapshot(params)
        else:
            credentials = _credentials(params)
            if paramiko is not None:
                snapshot = await _collect_paramiko(
                    credentials,
                    demo_proof=proof_requested,
                )
            else:
                snapshot = await _collect_openssh(
                    credentials,
                    demo_proof=proof_requested,
                )
    except ValueError as exc:
        result = _unavailable_result(
            f"Configuración LINUX_AUDIT inválida: {_clean_error(exc)}",
            "Aportar host, username y password/key_filename, o ejecutar con simulated=true.",
        )
    except _AuditUnavailable as exc:
        result = _unavailable_result(
            f"No se completó la auditoría SSH de solo lectura: {_clean_error(exc)}",
            "Validar credenciales, red, known_hosts y disponibilidad de Paramiko/OpenSSH; no reintentar con comandos fuera de la lista blanca.",
        )
    except Exception as exc:
        logger.error(
            "Fallo inesperado durante la auditoría Linux (%s).",
            type(exc).__name__,
        )
        result = _unavailable_result(
            "La auditoría Linux falló de forma controlada "
            f"({type(exc).__name__}).",
            "Revisar la telemetría del motor y repetir con una configuración SSH válida.",
        )
    else:
        result = _evaluate_snapshot(snapshot)
    return _redact_patch_result(result, audit_secret)


async def audit_linux_ssh(
    payload: Mapping[str, Any] | None = None,
    **credentials: Any,
) -> dict[str, Any]:
    """Alias explícito que también acepta credenciales como argumentos."""
    params = dict(payload or {})
    params.update(credentials)
    return await audit_linux(params)


__all__ = [
    "DEMO_PROOF_COMMAND",
    "HARDENING_RECEIPT_PATH",
    "HITL_PROOF_PATH",
    "HITL_ROOT_PROOF_PATH",
    "PATCH_TIMEOUT_SECONDS",
    "READONLY_SSH_COMMANDS",
    "SSHD_CONFIG_BACKUP_PATH",
    "SSHD_HARDENING_PATH",
    "SSH_TIMEOUT_SECONDS",
    "apply_linux_hitl_ssh",
    "apply_linux_patch_ssh",
    "audit_linux",
    "audit_linux_ssh",
]
