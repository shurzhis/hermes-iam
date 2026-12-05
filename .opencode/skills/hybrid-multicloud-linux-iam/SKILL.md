---
name: hybrid-multicloud-linux-iam
description: Auditoría multi-nube (AWS, Azure Entra/RBAC, GCP IAM) y postura de identidades Linux.
---
1. `cloud_auditor.py`: unifica AWS (`boto3`), Azure (`Owner` en raíz, falta de MFA, secretos expirados) y GCP (`roles/owner`, `allUsers`, llaves sin rotar) evaluando `policy_json` o escenarios sandbox cuando no haya credenciales externas.
2. `linux_auditor.py`: ejecuta en `asyncio.to_thread` revisando `UID 0` con `pwd.getpwall()`, permisos en `~/.ssh/id_*` (`mode & 0o077`) y `PermitRootLogin yes` en `/etc/ssh/sshd_config` verificando siempre `os.access(..., os.R_OK)`. NUNCA mutes archivos reales del host.
