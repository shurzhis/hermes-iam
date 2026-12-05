---
name: aws-iam-ciel-auditor
description: Auditoría asíncrona de AWS IAM y EC2 con boto3 compatible con Moto/LocalStack.
---
1. Envuelve `boto3` en `await asyncio.to_thread(...)` con `endpoint_url=os.getenv("AWS_ENDPOINT_URL") or None`.
2. Audita usuarios sin MFA (captura `ClientError` `NoSuchEntity`), Access Keys > 90 días, políticas `Action: "*"`, Security Groups con puertos `22`/`3389` abiertos a `0.0.0.0/0`, instancias EC2 con IMDSv1 (`HttpTokens != 'required'`), permisos excesivos en `IamInstanceProfile` y usuarios con `AmazonEC2FullAccess`/`AdministratorAccess`.
