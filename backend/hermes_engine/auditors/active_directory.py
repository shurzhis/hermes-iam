"""Auditoría determinista de Active Directory con snapshot simulado seguro."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

Decision = Literal["ALLOW", "REQUIRE_MFA", "BLOCK_AND_REVOKE"]

_DEFAULT_SNAPSHOT: dict[str, Any] = {
    "kerberoastable_accounts": [
        {
            "name": "svc-sql",
            "spn": "MSSQLSvc/sql01.corp.local:1433",
            "encryption": "RC4",
            "password_age_days": 428,
        }
    ],
    "asrep_accounts": [
        {
            "name": "legacy-report",
            "does_not_require_preauth": True,
        }
    ],
    "smb_signing": {
        "server_required": False,
        "client_required": False,
    },
    "dangerous_acls": [
        {
            "identity": "CORP\\helpdesk",
            "object": "OU=Tier0,DC=corp,DC=local",
            "rights": ["GenericAll", "WriteDacl"],
        }
    ],
}

_DANGEROUS_ACL_RIGHTS = {
    "genericall",
    "writedacl",
    "writeowner",
    "forcechangepassword",
    "extendedright",
    "writeproperty",
}
_PRIVILEGED_ACL_PRINCIPALS = {
    "builtin\\administrators",
    "domain admins",
    "enterprise admins",
    "nt authority\\system",
}


@dataclass(frozen=True, slots=True)
class _Finding:
    attack_type: str
    weight: float
    message: str
    explanation: str
    powershell_patch: str


def _as_bool(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on", "simulated"}
    return bool(value)


def _optional_bool(value: Any) -> bool | None:
    if value is None:
        return None
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in {"1", "true", "yes", "on", "enabled", "required"}:
            return True
        if normalized in {"0", "false", "no", "off", "disabled", "not_required"}:
            return False
        return None
    return bool(value)


def _records(value: Any) -> list[Mapping[str, Any]]:
    if isinstance(value, Mapping):
        return [value]
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes, bytearray)):
        return []
    return [item for item in value if isinstance(item, Mapping)]


def _ps_literal(value: Any, fallback: str) -> str:
    """Genera un literal PowerShell limitado para los artefactos de laboratorio."""
    text = str(value or "").strip()
    if re.fullmatch(r"[A-Za-z0-9_.@\\=, -]{1,180}", text) is None:
        text = fallback
    return "'" + text.replace("'", "''") + "'"


def _contract_result(
    *,
    decision: Decision,
    risk_score: float,
    attack_detected: bool,
    attack_type: str | None,
    ai_diagnosis: str,
    remediation: str | None,
) -> dict[str, Any]:
    # Importación local: el copiloto importa este auditor para despachar AD_AUDIT.
    from hermes_engine.auditors.chat_copilot import build_spoken_reply

    return {
        "decision": decision,
        "risk_score": float(risk_score),
        "attack_detected": attack_detected,
        "attack_type": attack_type,
        "ai_diagnosis": ai_diagnosis,
        "remediation": remediation,
        "alert_dispatched": False,
        "spoken_reply": build_spoken_reply(
            decision=decision,
            risk_score=risk_score,
            attack_detected=attack_detected,
            attack_type=attack_type,
            remediation=remediation,
        ),
    }


def _unavailable_result(message: str) -> dict[str, Any]:
    return _contract_result(
        decision="REQUIRE_MFA",
        risk_score=50.0,
        attack_detected=False,
        attack_type=None,
        ai_diagnosis=message,
        remediation=(
            "No se ejecutó ninguna consulta ni cambio en Active Directory. "
            "Usa simulated=true para el laboratorio o incorpora telemetría autorizada."
        ),
    )


def _kerberoasting_findings(snapshot: Mapping[str, Any]) -> list[_Finding]:
    raw_accounts = snapshot.get(
        "kerberoastable_accounts",
        snapshot.get("service_accounts", []),
    )
    findings: list[_Finding] = []
    for account in _records(raw_accounts):
        if account.get("enabled", True) is False:
            continue
        spn = account.get("spn") or account.get("servicePrincipalName")
        if not spn:
            continue
        name = str(account.get("name") or account.get("samaccountname") or "svc-unknown")
        encryption = str(
            account.get("encryption") or account.get("encryption_type") or "UNKNOWN"
        ).upper()
        weak_encryption = (
            encryption in {"RC4", "RC4_HMAC", "DES", "NONE", "UNKNOWN"}
            or _optional_bool(account.get("rc4_enabled")) is True
        )
        identity = _ps_literal(name, "svc-cuenta")
        patch = f"""### Kerberoasting: AES y rotación de la cuenta de servicio
```powershell
$securePassword = Read-Host 'Nueva contraseña robusta para la cuenta de servicio' -AsSecureString
Set-ADAccountPassword -Identity {identity} -Reset -NewPassword $securePassword
Set-ADUser -Identity {identity} -KerberosEncryptionType AES256
Get-ADUser -Identity {identity} -Properties ServicePrincipalName,msDS-SupportedEncryptionTypes
```"""
        findings.append(
            _Finding(
                "KERBEROASTING",
                95.0 if weak_encryption else 75.0,
                f"Kerberoasting: la cuenta {name} expone el SPN {spn} con cifrado {encryption}.",
                "Migrar la cuenta a gMSA cuando sea posible, exigir AES y rotar su secreto; retirar cualquier SPN que no sea necesario.",
                patch,
            )
        )
    return findings


def _asrep_findings(snapshot: Mapping[str, Any]) -> list[_Finding]:
    raw_accounts = snapshot.get(
        "asrep_accounts",
        snapshot.get("accounts_without_preauth", []),
    )
    findings: list[_Finding] = []
    for account in _records(raw_accounts):
        requires_no_preauth = _optional_bool(
            account.get(
                "does_not_require_preauth",
                account.get("DONT_REQ_PREAUTH", False),
            )
        )
        if requires_no_preauth is not True:
            continue
        name = str(account.get("name") or account.get("samaccountname") or "legacy-unknown")
        identity = _ps_literal(name, "cuenta-legacy")
        patch = f"""### AS-REP Roasting: restaurar preautenticación Kerberos
```powershell
Set-ADAccountControl -Identity {identity} -DoesNotRequirePreAuth $false
Set-ADUser -Identity {identity} -ChangePasswordAtLogon $true
Get-ADUser -Identity {identity} -Properties DoesNotRequirePreAuth,PasswordLastSet
```"""
        findings.append(
            _Finding(
                "ASREP_ROASTING",
                85.0,
                f"AS-REP Roasting: {name} no exige preautenticación Kerberos.",
                "Exigir preautenticación, rotar la contraseña y revisar solicitudes AS-REP previas de la cuenta afectada.",
                patch,
            )
        )
    return findings


def _smb_findings(snapshot: Mapping[str, Any]) -> list[_Finding]:
    raw_smb = snapshot.get("smb_signing", snapshot.get("smb"))
    if isinstance(raw_smb, Mapping):
        server = _optional_bool(
            raw_smb.get(
                "server_required",
                raw_smb.get("RequireSecuritySignature", raw_smb.get("require_security_signature")),
            )
        )
        client = _optional_bool(
            raw_smb.get(
                "client_required",
                raw_smb.get("clientRequireSecuritySignature"),
            )
        )
    elif raw_smb is not None:
        server = client = _optional_bool(raw_smb)
    else:
        return []
    if server is not False and client is not False:
        return []
    disabled = [
        side
        for side, required in (("servidor", server), ("cliente", client))
        if required is False
    ]
    patch = """### SMB Signing: exigir firma en servidor y cliente
```powershell
Set-SmbServerConfiguration -RequireSecuritySignature $true -EnableSecuritySignature $true -Force
Set-SmbClientConfiguration -RequireSecuritySignature $true -Force
Get-SmbServerConfiguration | Select-Object EnableSecuritySignature,RequireSecuritySignature
Get-SmbClientConfiguration | Select-Object RequireSecuritySignature
```"""
    return [
        _Finding(
            "SMB_SIGNING_DISABLED",
            70.0,
            "SMB Signing deshabilitado o no obligatorio en " + " y ".join(disabled) + ".",
            "Exigir firma SMB en clientes y servidores tras validar compatibilidad; investigar posibles retransmisiones NTLM.",
            patch,
        )
    ]


def _acl_findings(snapshot: Mapping[str, Any]) -> list[_Finding]:
    raw_acls = snapshot.get("dangerous_acls", snapshot.get("acls", []))
    findings: list[_Finding] = []
    for acl in _records(raw_acls):
        identity_name = str(
            acl.get("identity") or acl.get("principal") or acl.get("account") or ""
        ).strip()
        if not identity_name or identity_name.lower() in _PRIVILEGED_ACL_PRINCIPALS:
            continue
        raw_rights = acl.get("rights", acl.get("ActiveDirectoryRights", []))
        if isinstance(raw_rights, str):
            rights = {part.strip().lower() for part in re.split(r"[,\s]+", raw_rights) if part.strip()}
        elif isinstance(raw_rights, Sequence):
            rights = {str(right).strip().lower() for right in raw_rights}
        else:
            rights = set()
        dangerous = sorted(rights & _DANGEROUS_ACL_RIGHTS)
        if not dangerous:
            continue
        target = str(
            acl.get("object") or acl.get("target") or acl.get("distinguishedName") or "objeto AD"
        )
        principal = _ps_literal(identity_name, "CORP\\cuenta-a-revisar")
        target_path = _ps_literal(target, "OU=Objetos,DC=corp,DC=local")
        patch = f"""### ACL peligrosa: retirar delegación excesiva revisada
```powershell
$principal = {principal}
$targetPath = {target_path}
$acl = Get-Acl -Path \"AD:\\$targetPath\"
$rules = @($acl.Access | Where-Object {{
    $_.IdentityReference -eq $principal -and
    $_.ActiveDirectoryRights -match 'GenericAll|WriteDacl|WriteOwner|ExtendedRight'
}})
foreach ($rule in $rules) {{ [void]$acl.RemoveAccessRule($rule) }}
if ($rules.Count -gt 0) {{ Set-Acl -Path \"AD:\\$targetPath\" -AclObject $acl }}
```"""
        findings.append(
            _Finding(
                "DANGEROUS_AD_ACL",
                90.0,
                f"ACL peligrosa: {identity_name} posee {', '.join(dangerous)} sobre {target}.",
                "Retirar los derechos innecesarios, delegar solo grupos y permisos concretos, y revisar el uso previo de la ACL.",
                patch,
            )
        )
    return findings


def _build_remediation(findings: list[_Finding]) -> str:
    explanations = list(dict.fromkeys(finding.explanation for finding in findings))
    patches = list(dict.fromkeys(finding.powershell_patch for finding in findings))
    return (
        "### Explicación y solución\n- "
        + "\n- ".join(explanations)
        + "\n\n"
        + "\n\n".join(patches)
    )


def _evaluate_snapshot(snapshot: Mapping[str, Any]) -> dict[str, Any]:
    findings = (
        _kerberoasting_findings(snapshot)
        + _asrep_findings(snapshot)
        + _smb_findings(snapshot)
        + _acl_findings(snapshot)
    )
    findings.sort(key=lambda finding: finding.weight, reverse=True)
    if not findings:
        return _contract_result(
            decision="ALLOW",
            risk_score=0.0,
            attack_detected=False,
            attack_type=None,
            ai_diagnosis=(
                "Auditoría Active Directory simulada sin hallazgos en Kerberoasting, "
                "AS-REP Roasting, SMB Signing o ACLs revisadas."
            ),
            remediation=None,
        )

    risk_score = min(100.0, findings[0].weight + min(15.0, (len(findings) - 1) * 5.0))
    decision: Decision = "BLOCK_AND_REVOKE" if risk_score >= 70.0 else "REQUIRE_MFA"
    diagnosis = "; ".join(finding.message for finding in findings)
    return _contract_result(
        decision=decision,
        risk_score=risk_score,
        attack_detected=True,
        attack_type=findings[0].attack_type,
        ai_diagnosis=(
            f"Auditoría Active Directory simulada con {len(findings)} hallazgos: "
            + diagnosis
        ),
        remediation=_build_remediation(findings),
    )


async def audit_active_directory(
    payload: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Evalúa un snapshot AD seguro; ``simulated`` es True por defecto."""
    params = dict(payload or {})
    if not _as_bool(params.get("simulated", True)):
        return _unavailable_result(
            "AD_AUDIT real no tiene un colector autorizado configurado; no se sustituyó evidencia real por simulación."
        )
    snapshot = params.get("snapshot")
    source = snapshot if isinstance(snapshot, Mapping) else _DEFAULT_SNAPSHOT
    try:
        return _evaluate_snapshot(source)
    except Exception as exc:
        return _unavailable_result(
            "La auditoría Active Directory simulada falló de forma controlada: "
            + " ".join(str(exc).splitlines())[:240]
        )


audit_ad = audit_active_directory

__all__ = ["audit_ad", "audit_active_directory"]
