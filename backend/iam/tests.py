"""
Smoke tests asíncronos de los endpoints de ``iam``.

Se ejecutan sobre la BD de prueba de Django (aislada de ``iam_db``). El
motor real queda FORZADO a fallback heurístico (determinista, sin LLM ni
red) para que los tests no dependan de servicios externos; un test aparte
verifica que el import perezoso del motor encuentra el contrato sin
invocarlo.

Cubierto:
- POST /login: ALLOW con JWT + baseline sembrado; identidad desconocida -> 403;
  contraseña errónea -> 401 con REQUIRE_MFA; cuenta desactivada -> 403.
- GET /honeypot/admin-keys: 403 + telemetría + hallazgo (con y sin canario).
- GET /telemetry: 401 sin token, 401 con token inválido, 200 con datos.
- POST /api/iam/audit-linux: evaluación, telemetría/hallazgo y redacción de clave.
- POST /api/iam/audit-cloud: modo real, profile seguro y secreto AWS redactado.
- POST /audit-api (alias /api/iam/audit-api): sondeo real del destino con
  redacción de cabeceras/URL/body (jamás tokens en BD), motor API_AUDIT con
  URL+contexto, bloqueo de metadata de nube, sobrescritura saneada de la
  telemetría del motor y visibilidad en GET /telemetry.
- POST /audit-ad (alias /api/iam/audit-ad): motor AD_AUDIT con la
  contraseña solo en la copia efímera; ni contraseñas ni hashes NTLM/LM
  (literales o asignaciones) llegan a telemetría, hallazgos o respuesta.
- spoken_reply: todas las respuestas (chat, auditorías, señuelo 403) hablan
  con un fallback limpio determinista; la clave del motor gana si la aporta.
- POST /voice/transcribe (alias /api/iam/voice/transcribe): Groq Whisper
  whisper-large-v3-turbo con language=es, bearer GROQ_API_KEY, audio
  efímero (nada en BD), validaciones 413/422/503 y degradación 502.
- POST /threat-intel/sync y manage.py sync_threat_intel: feed CISA KEV
  simulado, últimas N por dateAdded, idempotente por CVE (aupdate_or_create
  + embedding determinista 384), estándar CISA KEV y sin telemetría.
- seed_owasp enriquecido con keywords de código (SELECT, cursor.execute,
  subprocess -> A05:2025; alg: none -> A07:2025): el vocabulario indexado
  del RAG las admite y las consultas de snippets llegan al control.
- POST /api/iam/chat (alias /chat): conversación sin evaluación ni telemetría;
  Bearer opcional (401 si es inválido); JWT->CODE_AUDIT con el token
  redactado en BD y en la respuesta; cloud/linux simulados desde el chat;
  linux real guiado al endpoint dedicado; preferencia por la respuesta e
  intención conversacionales del motor sin duplicar la auditoría cuando el
  motor atendió el turno; sobrescritura saneada de la telemetría que
  persista el motor; remediación multi-línea íntegra.
- Remediation multi-línea íntegra en auditorías y ambas rutas de telemetría.
- CORS: preflight para http://localhost:5173 (rama sync y async del middleware).
"""

import copy
import hashlib
import os
from io import StringIO
from unittest.mock import AsyncMock, MagicMock, patch

from django.core.management import call_command
from django.core.management.base import CommandError
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import AsyncClient, Client, TestCase

from iam import engine_client
from iam.models import OwaspKnowledgeChunk, SecurityFinding, TelemetryLog, User
from iam.owasp import OWASP_EMBEDDING_DIMENSIONS, search_owasp_context
from iam.routers.honeypot import HONEYTOKEN_CANARY
from iam.security import create_access_token, decode_access_token
from iam.threat_intel import (
    KEV_FEED_URL,
    ThreatIntelSyncError,
    fetch_kev_catalog,
)

_BROWSER_UA = "Mozilla/5.0 (X11; Linux x86_64) Firefox/125.0"
_ALLOWED_ORIGIN = "http://localhost:5173"
_MULTILINE_REMEDIATION = (
    "Aplica la configuración corregida:\n"
    "```bash\n"
    "if [ \"$(id -u)\" -eq 0 ]; then\n"
    "  printf '%s\\n' \"revisado\"\n"
    "fi\n"
    "```\n"
    "Ruta: C:\\seguridad\\iam\n"
)


class ForceFallbackMixin:
    """Fuerza el engine_client a su fallback heurístico durante el test."""

    def setUp(self):
        super().setUp()
        self._saved_fn = engine_client._engine_fn
        self._saved_unavailable = engine_client._engine_unavailable
        engine_client._engine_fn = None
        engine_client._engine_unavailable = True

    def tearDown(self):
        engine_client._engine_fn = self._saved_fn
        engine_client._engine_unavailable = self._saved_unavailable
        super().tearDown()


async def _create_user(username: str, password: str, **extra) -> User:
    user = await User.objects.acreate(
        username=username, email=f"{username}@test.local", **extra
    )
    user.set_password(password)  # hashing puro (no toca la BD); el guardado es async
    await user.asave()
    return user


async def _post_login_pow(
    client: AsyncClient, payload: dict, headers: dict | None = None
):
    """Resuelve el reto PoW de ``/auth/challenge`` y hace ``POST /login``."""
    headers = headers or {"User-Agent": _BROWSER_UA}
    challenge_response = await client.get("/auth/challenge", headers=headers)
    challenge = challenge_response.json()
    challenge_token = challenge["challenge_token"]
    difficulty = int(challenge["difficulty"])

    nonce = 0
    while not hashlib.sha256(
        f"{challenge_token}:{nonce}".encode()
    ).hexdigest().startswith("0" * difficulty):
        nonce += 1

    return await client.post(
        "/login",
        {
            **payload,
            "challenge_token": challenge_token,
            "challenge_solution": str(nonce),
        },
        content_type="application/json",
        headers=headers,
    )


class EngineClientUnitTests(TestCase):
    """Tests puros (sin BD) del cliente del motor."""

    def test_normalize_accepts_valid_contract(self):
        raw = {
            "decision": "ALLOW",
            "risk_score": "12.5",
            "attack_detected": 0,
            "attack_type": "",
            "ai_diagnosis": "ok",
            "remediation": None,
            "alert_dispatched": True,
        }
        result = engine_client._normalize_result(raw)
        self.assertEqual(result["decision"], "ALLOW")
        self.assertEqual(result["risk_score"], 12.5)
        self.assertFalse(result["attack_detected"])
        self.assertIsNone(result["attack_type"])
        self.assertIsNone(result["remediation"])
        self.assertTrue(result["alert_dispatched"])

    def test_normalize_preserves_multiline_remediation(self):
        result = engine_client._normalize_result(
            {
                "decision": "BLOCK_AND_REVOKE",
                "risk_score": 90.0,
                "attack_detected": True,
                "attack_type": "REMEDIATION_TEST",
                "ai_diagnosis": "Hallazgo de prueba.",
                "remediation": _MULTILINE_REMEDIATION,
                "alert_dispatched": False,
            }
        )
        self.assertEqual(result["remediation"], _MULTILINE_REMEDIATION)

    def test_normalize_rejects_invalid_contract(self):
        self.assertIsNone(engine_client._normalize_result(None))
        self.assertIsNone(engine_client._normalize_result("not-a-dict"))
        self.assertIsNone(engine_client._normalize_result({"decision": "HACK"}))
        self.assertIsNone(engine_client._normalize_result({"risk_score": 10.0}))

    def test_lazy_import_finds_contract_without_invoking(self):
        """El import perezoso debe resolver evaluate_iam_event (sin llamarlo)."""
        engine_client._engine_fn = None
        engine_client._engine_unavailable = False
        try:
            fn = engine_client._load_engine()
            self.assertTrue(callable(fn))
        finally:
            engine_client._engine_fn = None


class LoginEndpointTests(ForceFallbackMixin, TestCase):
    async def test_valid_login_returns_jwt_and_seeds_baseline(self):
        await _create_user("alice", "S3cretPass!")
        client = AsyncClient()
        response = await _post_login_pow(
            client, {"username": "alice", "password": "S3cretPass!"}
        )
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["decision"], "ALLOW")
        self.assertEqual(body["token_type"], "bearer")
        self.assertEqual(body["expires_in"], 900)
        self.assertGreater(len(body["access_token"]), 20)

        claims = decode_access_token(body["access_token"])
        user = await User.objects.aget(username="alice")
        self.assertEqual(claims["sub"], str(user.pk))
        self.assertEqual(claims["username"], "alice")

        # Baseline de comportamiento sembrado (8 dims) y riesgo actualizado.
        await user.arefresh_from_db(fields=["behavior_embedding", "risk_score"])
        self.assertIsNotNone(user.behavior_embedding)
        self.assertEqual(len(user.behavior_embedding), 8)
        self.assertEqual(float(user.risk_score), 8.0)

        # Telemetría registrada por el fallback (motor deshabilitado).
        telemetry = await TelemetryLog.objects.aget(event_type="LOGIN")
        self.assertEqual(telemetry.decision, "ALLOW")
        self.assertEqual(telemetry.user_id, user.pk)
        self.assertNotIn("password", telemetry.payload)

    async def test_unknown_identity_is_blocked(self):
        client = AsyncClient()
        response = await _post_login_pow(
            client, {"username": "ghost", "password": "whatever"}
        )
        self.assertEqual(response.status_code, 403)
        body = response.json()
        self.assertEqual(body["decision"], "BLOCK_AND_REVOKE")
        self.assertGreaterEqual(body["risk_score"], 85.0)

        finding = await SecurityFinding.objects.aget()
        self.assertEqual(finding.attack_type, "UNKNOWN_USER")
        self.assertEqual(finding.severity, SecurityFinding.Severity.HIGH)

    async def test_wrong_password_known_user(self):
        await _create_user("bob", "RightPass!")
        client = AsyncClient()
        response = await _post_login_pow(
            client, {"username": "bob", "password": "WrongPass!"}
        )
        self.assertEqual(response.status_code, 401)
        body = response.json()
        self.assertEqual(body["decision"], "REQUIRE_MFA")

    async def test_disabled_account_rejected_without_engine_call(self):
        await _create_user("carol", "SomePass!", is_active=False)
        client = AsyncClient()
        response = await client.post(
            "/login",
            {"username": "carol", "password": "SomePass!"},
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(await TelemetryLog.objects.acount(), 0)

    async def test_login_requires_json_body(self):
        client = AsyncClient()
        response = await client.post("/login", {}, content_type="application/json")
        self.assertEqual(response.status_code, 422)


class HoneypotEndpointTests(ForceFallbackMixin, TestCase):
    async def _get(self, client: AsyncClient, headers: dict):
        return await client.get("/honeypot/admin-keys", headers=headers)

    async def test_probe_is_403_and_persists_before_answer(self):
        client = AsyncClient()
        response = await self._get(
            client,
            {"User-Agent": "curl/8.5.0", "Origin": _ALLOWED_ORIGIN},
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(
            response.json()["detail"],
            "Authentication credentials were not provided.",
        )
        # Rama async del middleware CORS: la respuesta lleva CORS aplicada.
        self.assertEqual(
            response.headers.get("Access-Control-Allow-Origin"), _ALLOWED_ORIGIN
        )

        telemetry = await TelemetryLog.objects.aget(event_type="HONEYPOT")
        self.assertTrue(telemetry.attack_detected)
        self.assertEqual(telemetry.decision, "BLOCK_AND_REVOKE")

        finding = await SecurityFinding.objects.aget()
        self.assertEqual(finding.attack_type, "HONEYPOT_ACCESS")
        self.assertEqual(finding.severity, SecurityFinding.Severity.CRITICAL)

    async def test_canary_token_marks_critical_finding(self):
        client = AsyncClient()
        response = await self._get(client, {"X-Api-Key": HONEYTOKEN_CANARY})
        self.assertEqual(response.status_code, 403)

        finding = await SecurityFinding.objects.aget()
        self.assertEqual(finding.attack_type, "HONEYPOT_TOKEN_USED")
        self.assertEqual(finding.severity, SecurityFinding.Severity.CRITICAL)
        telemetry = await TelemetryLog.objects.aget(event_type="HONEYPOT")
        self.assertTrue(telemetry.payload["canary_used"])


class TelemetryEndpointTests(ForceFallbackMixin, TestCase):
    async def test_requires_bearer_token(self):
        client = AsyncClient()
        response = await client.get("/telemetry")
        self.assertEqual(response.status_code, 401)

        response = await client.get(
            "/telemetry", headers={"Authorization": "Bearer garbage"}
        )
        self.assertEqual(response.status_code, 401)

    async def test_lists_events_for_authenticated_user(self):
        await _create_user("dave", "DavePass!")
        client = AsyncClient()
        login = await _post_login_pow(
            client, {"username": "dave", "password": "DavePass!"}
        )
        self.assertEqual(login.status_code, 200)
        token = login.json()["access_token"]

        response = await client.get(
            "/telemetry", headers={"Authorization": f"Bearer {token}"}
        )
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["count"], 1)
        item = body["items"][0]
        self.assertEqual(item["event_type"], "LOGIN")
        self.assertEqual(item["username"], "dave")
        self.assertEqual(item["decision"], "ALLOW")
        self.assertIsNone(item["remediation"])

        # Filtro por tipo de evento ausente en esta sesión.
        response = await client.get(
            "/telemetry?event_type=HONEYPOT",
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(response.json()["count"], 0)


class LinuxAuditEndpointTests(TestCase):
    @patch("iam.routers.audit_linux.evaluate_iam_event_safe", new_callable=AsyncMock)
    async def test_audit_linux_persists_without_password(self, evaluate_mock):
        secret = "Sup3rSecret!DoNotStore"
        evaluate_mock.return_value = {
            "decision": "BLOCK_AND_REVOKE",
            "risk_score": 95.0,
            "attack_detected": True,
            "attack_type": "LINUX_WEAK_CREDENTIALS",
            "ai_diagnosis": f"La clave {secret} es insegura.",
            "remediation": f"Rotar {secret} y exigir una clave robusta.",
            "alert_dispatched": True,
        }
        request_data = {
            "host": "10.0.0.15",
            "port": 2222,
            "username": "auditor",
            "password": secret,
            "simulated": True,
        }

        response = await AsyncClient().post(
            "/api/iam/audit-linux",
            request_data,
            content_type="application/json",
        )

        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["decision"], "BLOCK_AND_REVOKE")
        self.assertNotIn(secret, str(body))
        self.assertIn("[REDACTED]", body["ai_diagnosis"])

        evaluate_mock.assert_awaited_once()
        event_type, engine_payload = evaluate_mock.await_args.args
        self.assertEqual(event_type, "LINUX_AUDIT")
        self.assertEqual(engine_payload["password"], secret)
        self.assertEqual(engine_payload["simulated"], True)
        self.assertEqual(
            evaluate_mock.await_args.kwargs, {"persist_fallback": False}
        )

        telemetry = await TelemetryLog.objects.aget(event_type="LINUX_AUDIT")
        self.assertEqual(telemetry.decision, "BLOCK_AND_REVOKE")
        self.assertEqual(telemetry.payload["host"], "10.0.0.15")
        self.assertEqual(telemetry.payload["port"], 2222)
        self.assertEqual(telemetry.payload["username"], "auditor")
        self.assertEqual(telemetry.payload["simulated"], True)
        self.assertNotIn("password", telemetry.payload)
        self.assertNotIn(secret, str(telemetry.payload))

        finding = await SecurityFinding.objects.aget(telemetry_log=telemetry)
        self.assertEqual(finding.severity, SecurityFinding.Severity.CRITICAL)
        self.assertTrue(finding.alert_dispatched)
        self.assertNotIn(secret, finding.ai_diagnosis)
        self.assertNotIn(secret, finding.remediation)
        self.assertIn("[REDACTED]", finding.ai_diagnosis)


class CloudAuditEndpointTests(TestCase):
    @patch("iam.routers.audit_cloud.evaluate_iam_event_safe", new_callable=AsyncMock)
    async def test_real_aws_result_is_persisted_without_credentials(self, evaluate_mock):
        access_key = "AKIAIOSFODNN7EXAMPLE"
        secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        session_token = "FQo" + "A" * 120
        result = {
            "decision": "BLOCK_AND_REVOKE",
            "risk_score": 95.0,
            "attack_detected": True,
            "attack_type": f"AWS_ACCESS_KEY_EXPOSED:{access_key}",
            "ai_diagnosis": (
                f"AWS detectó exposición de {access_key}; "
                f"aws_secret_access_key={secret_key}"
            ),
            "remediation": (
                "Rota la credencial.\n"
                f'aws_secret_access_key="{secret_key}"\n'
                f"aws_session_token={session_token}\n"
                "```bash\n"
                "aws iam update-access-key --status Inactive\n"
                "```\n"
            ),
            "alert_dispatched": False,
        }

        async def persist_engine_result(event_type, payload, **_kwargs):
            telemetry = await TelemetryLog.objects.acreate(
                event_type=event_type,
                payload={
                    **payload,
                    "aws_secret_access_key": secret_key,
                    "aws_session_token": session_token,
                },
                source_ip=payload["source_ip"],
                user_agent=payload["user_agent"],
                risk_score=result["risk_score"],
                decision=result["decision"],
                attack_detected=True,
            )
            await SecurityFinding.objects.acreate(
                telemetry_log=telemetry,
                event_type=event_type,
                attack_type=result["attack_type"],
                severity=SecurityFinding.Severity.CRITICAL,
                risk_score=result["risk_score"],
                ai_diagnosis=result["ai_diagnosis"],
                remediation=result["remediation"],
                source_ip=payload["source_ip"],
                alert_dispatched=False,
            )
            return result

        evaluate_mock.side_effect = persist_engine_result
        response = await AsyncClient().post(
            "/api/iam/audit-cloud",
            {
                "provider": "AWS",
                "profile": "  prod-admin  ",
                "simulated": False,
                "aws_access_key_id": access_key,
                "aws_secret_access_key": secret_key,
                "aws_session_token": session_token,
            },
            content_type="application/json",
            headers={"User-Agent": f"Hermes aws_session_token={session_token}"},
        )

        self.assertEqual(response.status_code, 200, msg=response.content)
        body = response.json()
        evaluate_mock.assert_awaited_once()
        event_type, engine_payload = evaluate_mock.await_args.args
        self.assertEqual(event_type, "CLOUD_AUDIT")
        self.assertEqual(engine_payload["profile"], "prod-admin")
        self.assertIs(engine_payload["simulated"], False)
        self.assertNotIn("aws_access_key_id", engine_payload)
        self.assertNotIn("aws_secret_access_key", engine_payload)
        self.assertNotIn("aws_session_token", engine_payload)

        self.assertEqual(await TelemetryLog.objects.acount(), 1)
        self.assertEqual(await SecurityFinding.objects.acount(), 1)
        telemetry = await TelemetryLog.objects.aget(event_type="CLOUD_AUDIT")
        finding = await SecurityFinding.objects.aget(telemetry_log=telemetry)
        self.assertEqual(telemetry.payload["profile"], "prod-admin")
        self.assertIs(telemetry.payload["simulated"], False)
        self.assertEqual(finding.severity, SecurityFinding.Severity.CRITICAL)
        self.assertTrue(finding.attack_type.startswith("AWS_ACCESS_KEY_EXPOSED"))
        self.assertIn("aws iam update-access-key --status Inactive\n", finding.remediation)
        self.assertTrue(finding.remediation.endswith("```\n"))

        telemetry_text = (
            f"{telemetry.payload} {telemetry.user_agent} {telemetry.source_ip}"
        )
        finding_text = (
            f"{finding.attack_type} {finding.ai_diagnosis} {finding.remediation}"
        )
        for secret in (access_key, secret_key, session_token):
            self.assertNotIn(secret, str(engine_payload))
            self.assertNotIn(secret, str(body))
            self.assertNotIn(secret, telemetry_text)
            self.assertNotIn(secret, finding_text)

    @patch("iam.routers.audit_cloud.evaluate_iam_event_safe", new_callable=AsyncMock)
    async def test_profile_is_optional_and_blank_is_normalized(self, evaluate_mock):
        evaluate_mock.return_value = {
            "decision": "ALLOW",
            "risk_score": 0.0,
            "attack_detected": False,
            "attack_type": None,
            "ai_diagnosis": "Sin hallazgos.",
            "remediation": None,
            "alert_dispatched": False,
        }
        client = AsyncClient()

        for profile_data in ({}, {"profile": None}, {"profile": "   "}):
            with self.subTest(profile=profile_data.get("profile", "omitted")):
                response = await client.post(
                    "/api/iam/audit-cloud",
                    {"provider": "AWS", "simulated": False, **profile_data},
                    content_type="application/json",
                )
                self.assertEqual(response.status_code, 200)
                engine_payload = evaluate_mock.await_args.args[1]
                self.assertIsNone(engine_payload["profile"])
                self.assertIs(engine_payload["simulated"], False)
                telemetry = await TelemetryLog.objects.aget(
                    payload__audit_id=engine_payload["audit_id"]
                )
                self.assertIsNone(telemetry.payload["profile"])

        self.assertEqual(await SecurityFinding.objects.acount(), 0)

    @patch("iam.routers.audit_cloud.evaluate_iam_event_safe", new_callable=AsyncMock)
    async def test_unsafe_profile_never_reaches_engine(self, evaluate_mock):
        client = AsyncClient()
        unsafe_profiles = (
            "prod;whoami",
            "--output",
            "AKIAIOSFODNN7EXAMPLE",
            "prod\nAWS_SESSION_TOKEN=secret",
        )

        for profile in unsafe_profiles:
            with self.subTest(profile=profile):
                response = await client.post(
                    "/api/iam/audit-cloud",
                    {"provider": "AWS", "profile": profile, "simulated": False},
                    content_type="application/json",
                )
                self.assertEqual(response.status_code, 422)

        self.assertEqual(evaluate_mock.await_count, 0)
        self.assertEqual(await TelemetryLog.objects.acount(), 0)


class ApiAuditEndpointTests(TestCase):
    """POST /audit-api (alias /api/iam/audit-api): sondeo real + ``API_AUDIT``.

    El sondeo apunta a 127.0.0.1:9 (puerto discard): conexión rechazada al
    instante, sin red ni DNS, para que las observaciones del probe sean
    deterministas en cualquier entorno.
    """

    _SAMPLE_JWT = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
        "dozjgSryuFBqKG2QcKuHhTBRw2Zs5C7PQXfH3E"
    )
    _UNREACHABLE_URL = "http://127.0.0.1:9/api/v1/keys"
    _BODY_SECRET = "hunter2-super-secret"

    def _result(self, **overrides) -> dict:
        base = {
            "decision": "BLOCK_AND_REVOKE",
            "risk_score": 95.0,
            "attack_detected": True,
            "attack_type": "API_UNAUTHENTICATED_ACCESS",
            "ai_diagnosis": "Sondeo anónimo aceptado (GET respondió 200).",
            "remediation": "Exigir autenticación y autorización por objeto en la ruta.",
            "alert_dispatched": False,
        }
        base.update(overrides)
        return base

    def _request_data(self) -> dict:
        return {
            "url": f"{self._UNREACHABLE_URL}?access_token={self._SAMPLE_JWT}",
            "method": "GET",
            "headers": {
                "Authorization": f"Bearer {self._SAMPLE_JWT}",
                "X-Api-Key": "local-key-without-literal-shape",
                "Accept": "application/json",
            },
            "token": self._SAMPLE_JWT,
            "body": f'{{"password": "{self._BODY_SECRET}", "note": "ok"}}',
        }

    @patch("iam.routers.audit_api.evaluate_iam_event_safe", new_callable=AsyncMock)
    async def test_audit_api_persists_redacted_and_never_stores_tokens(
        self, evaluate_mock
    ):
        evaluate_mock.return_value = self._result(
            ai_diagnosis=(
                f"GET {self._UNREACHABLE_URL}?access_token={self._SAMPLE_JWT} "
                f"respondió 200 con Bearer {self._SAMPLE_JWT}."
            )
        )
        response = await AsyncClient().post(
            "/audit-api", self._request_data(), content_type="application/json"
        )

        self.assertEqual(response.status_code, 200, msg=response.content)
        body = response.json()
        self.assertEqual(body["decision"], "BLOCK_AND_REVOKE")
        self.assertEqual(body["attack_type"], "API_UNAUTHENTICATED_ACCESS")
        self.assertIsNone(body["status_code"])
        self.assertTrue(body["probe_findings"])
        self.assertIn("[REDACTED]", body["ai_diagnosis"])
        self.assertNotIn(self._SAMPLE_JWT, response.content.decode())

        # El motor recibe la URL y el contexto, NUNCA headers/body/token.
        evaluate_mock.assert_awaited_once()
        event_type, engine_payload = evaluate_mock.await_args.args
        self.assertEqual(event_type, "API_AUDIT")
        self.assertEqual(evaluate_mock.await_args.kwargs, {"persist_fallback": False})
        self.assertEqual(engine_payload["url"], self._request_data()["url"])
        self.assertEqual(engine_payload["method"], "GET")
        for forbidden in ("headers", "body", "token"):
            self.assertNotIn(forbidden, engine_payload)

        # Telemetría persistida con la copia saneada.
        telemetry = await TelemetryLog.objects.aget(event_type="API_AUDIT")
        self.assertEqual(telemetry.decision, "BLOCK_AND_REVOKE")
        stored = telemetry.payload
        self.assertEqual(stored["headers"]["Authorization"], "[REDACTED]")
        self.assertEqual(stored["headers"]["X-Api-Key"], "[REDACTED]")
        self.assertEqual(stored["headers"]["Accept"], "application/json")
        self.assertIn("[REDACTED]", stored["body"])
        self.assertIn("access_token=[REDACTED]", stored["url"])
        self.assertIsNone(stored["probe"]["status_code"])
        self.assertTrue(stored["probe"]["findings"])
        self.assertNotIn(self._SAMPLE_JWT, str(stored))
        self.assertNotIn(self._BODY_SECRET, str(stored))

        # Hallazgo con severidad por riesgo y textos saneados.
        finding = await SecurityFinding.objects.aget(telemetry_log=telemetry)
        self.assertEqual(finding.severity, SecurityFinding.Severity.CRITICAL)
        self.assertIn("[REDACTED]", finding.ai_diagnosis)
        self.assertNotIn(self._SAMPLE_JWT, finding.ai_diagnosis)

    @patch("iam.routers.audit_api.evaluate_iam_event_safe", new_callable=AsyncMock)
    async def test_alias_path_matches_primary_path(self, evaluate_mock):
        evaluate_mock.return_value = self._result()
        client = AsyncClient()
        payloads = []
        for path in ("/audit-api", "/api/iam/audit-api"):
            with self.subTest(path=path):
                response = await client.post(
                    path, self._request_data(), content_type="application/json"
                )
                self.assertEqual(response.status_code, 200, msg=response.content)
                payloads.append(response.json())
        self.assertEqual(payloads[0], payloads[1])
        self.assertEqual(await TelemetryLog.objects.acount(), 2)

    @patch("iam.routers.audit_api.evaluate_iam_event_safe", new_callable=AsyncMock)
    async def test_metadata_target_is_never_probed(self, evaluate_mock):
        evaluate_mock.return_value = self._result(attack_type="METADATA_TARGET_BLOCKED")
        response = await AsyncClient().post(
            "/audit-api",
            {"url": "http://169.254.169.254/latest/meta-data", "method": "GET"},
            content_type="application/json",
        )

        self.assertEqual(response.status_code, 200, msg=response.content)
        body = response.json()
        self.assertIsNone(body["status_code"])
        self.assertTrue(
            any("Destino bloqueado" in finding for finding in body["probe_findings"])
        )
        # El motor sigue recibiendo la URL: su auditor aplica el mismo bloqueo
        # y reporta METADATA_TARGET_BLOCKED en producción.
        evaluate_mock.assert_awaited_once()
        self.assertEqual(
            evaluate_mock.await_args.args[1]["url"],
            "http://169.254.169.254/latest/meta-data",
        )
        telemetry = await TelemetryLog.objects.aget(event_type="API_AUDIT")
        self.assertTrue(
            any(
                "Destino bloqueado" in finding
                for finding in telemetry.payload["probe"]["findings"]
            )
        )

    @patch("iam.routers.audit_api.evaluate_iam_event_safe", new_callable=AsyncMock)
    async def test_invalid_requests_never_reach_engine(self, evaluate_mock):
        client = AsyncClient()
        invalid_payloads = (
            {"url": "ftp://example.com/x", "method": "GET"},
            {"url": "http://user:pass@example.com/x", "method": "GET"},
            {"url": "http://example.com/x", "method": "TRACE"},
            {"url": "http://example.com/x", "headers": {"Bad\rName": "value"}},
            {"url": "http://example.com/x", "headers": {"X": "value\rinjection"}},
        )
        for data in invalid_payloads:
            with self.subTest(data=data):
                response = await client.post(
                    "/audit-api", data, content_type="application/json"
                )
                self.assertEqual(response.status_code, 422)
        self.assertEqual(evaluate_mock.await_count, 0)
        self.assertEqual(await TelemetryLog.objects.acount(), 0)

    @patch("iam.routers.audit_api.evaluate_iam_event_safe", new_callable=AsyncMock)
    async def test_engine_persisted_raw_payload_is_overwritten_sanitized(
        self, evaluate_mock
    ):
        data = self._request_data()
        result = self._result(
            ai_diagnosis=f"El endpoint aceptó Bearer {self._SAMPLE_JWT} sin validarlo."
        )

        async def persist_engine_raw(event_type, payload, **_kwargs):
            telemetry = await TelemetryLog.objects.acreate(
                event_type=event_type,
                payload={
                    **payload,
                    "headers": {"Authorization": f"Bearer {self._SAMPLE_JWT}"},
                },
                source_ip=payload["source_ip"],
                user_agent=payload["user_agent"],
                risk_score=result["risk_score"],
                decision=result["decision"],
                attack_detected=True,
            )
            await SecurityFinding.objects.acreate(
                telemetry_log=telemetry,
                event_type=event_type,
                attack_type=result["attack_type"],
                severity=SecurityFinding.Severity.CRITICAL,
                risk_score=result["risk_score"],
                ai_diagnosis=result["ai_diagnosis"],
                remediation=result["remediation"],
                source_ip=payload["source_ip"],
                alert_dispatched=False,
            )
            return result

        evaluate_mock.side_effect = persist_engine_raw
        response = await AsyncClient().post(
            "/audit-api", data, content_type="application/json"
        )

        self.assertEqual(response.status_code, 200, msg=response.content)
        self.assertEqual(await TelemetryLog.objects.acount(), 1)
        self.assertEqual(await SecurityFinding.objects.acount(), 1)
        telemetry = await TelemetryLog.objects.aget(event_type="API_AUDIT")
        self.assertEqual(telemetry.payload["headers"]["Authorization"], "[REDACTED]")
        self.assertNotIn(self._SAMPLE_JWT, str(telemetry.payload))
        finding = await SecurityFinding.objects.aget(telemetry_log=telemetry)
        self.assertIn("[REDACTED]", finding.ai_diagnosis)
        self.assertNotIn(self._SAMPLE_JWT, finding.ai_diagnosis)
        self.assertNotIn(self._SAMPLE_JWT, response.content.decode())

    @patch("iam.routers.audit_api.evaluate_iam_event_safe", new_callable=AsyncMock)
    async def test_telemetry_dashboard_lists_api_audit_events(self, evaluate_mock):
        evaluate_mock.return_value = self._result()
        await AsyncClient().post(
            "/audit-api", self._request_data(), content_type="application/json"
        )
        user = await _create_user("radar", "RadarPass!")
        token = create_access_token(user)

        response = await AsyncClient().get(
            "/telemetry?event_type=API_AUDIT",
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(response.status_code, 200, msg=response.content)
        body = response.json()
        self.assertEqual(body["count"], 1)
        item = body["items"][0]
        self.assertEqual(item["event_type"], "API_AUDIT")
        self.assertEqual(item["decision"], "BLOCK_AND_REVOKE")
        self.assertIn("[REDACTED]", str(item["payload"]))
        self.assertNotIn(self._SAMPLE_JWT, str(item["payload"]))

        # El filtro negativo demuestra que la choice quedó registrada.
        response = await AsyncClient().get(
            "/telemetry?event_type=HONEYPOT",
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(response.json()["count"], 0)


class SpokenReplyContractTests(ForceFallbackMixin, TestCase):
    """Todas las respuestas hablan: ``spoken_reply`` siempre presente y limpia.

    Limpia significa apta para TTS: sin Markdown (vallas de código, énfasis,
    enlaces), sin URLs y en una sola línea, con longitud acotada. La clave
    opcional que aporta el motor (``spoken_reply``) gana sobre el fallback.
    """

    _ENGINE_RESULT = {
        "decision": "REQUIRE_MFA",
        "risk_score": 45.0,
        "attack_detected": False,
        "attack_type": None,
        "ai_diagnosis": (
            "Diagnóstico de prueba con URL https://evil.invalid/x y valla "
            "```bash\nwhoami\n```."
        ),
        "remediation": None,
        "alert_dispatched": False,
        "persisted_by_engine": False,
    }

    def _assert_spoken(self, spoken: str) -> None:
        self.assertTrue(spoken, msg="spoken_reply no puede venir vacío")
        self.assertNotIn("```", spoken)
        self.assertNotIn("https://", spoken)
        self.assertNotIn("\n", spoken)
        self.assertLessEqual(len(spoken), 600)

    async def test_audit_endpoints_always_speak(self):
        cases = (
            (
                "/api/iam/audit-code",
                "iam.routers.audit_code.evaluate_iam_event_safe",
                {"code": "print('inseguro')"},
            ),
            (
                "/audit-api",
                "iam.routers.audit_api.evaluate_iam_event_safe",
                {"url": "http://127.0.0.1:9/api", "method": "GET"},
            ),
            (
                "/api/iam/audit-linux",
                "iam.routers.audit_linux.evaluate_iam_event_safe",
                {"host": "10.0.0.5", "username": "auditor", "password": "SecretPass!", "simulated": True},
            ),
            (
                "/api/iam/audit-cloud",
                "iam.routers.audit_cloud.evaluate_iam_event_safe",
                {"provider": "AWS", "simulated": True},
            ),
        )
        client = AsyncClient()
        for path, target, payload in cases:
            with self.subTest(endpoint=path):
                with patch(target, new_callable=AsyncMock) as evaluate_mock:
                    evaluate_mock.return_value = dict(self._ENGINE_RESULT)
                    response = await client.post(
                        path, payload, content_type="application/json"
                    )
                self.assertEqual(response.status_code, 200, msg=response.content)
                spoken = response.json()["spoken_reply"]
                self._assert_spoken(spoken)
                self.assertIn("decisión del motor", spoken.lower())

    @patch("iam.routers.audit_code.evaluate_iam_event_safe", new_callable=AsyncMock)
    async def test_engine_spoken_reply_wins_in_audits(self, evaluate_mock):
        evaluate_mock.return_value = {
            **self._ENGINE_RESULT,
            "spoken_reply": "El motor dicta su propio diagnóstico hablado.",
        }
        response = await AsyncClient().post(
            "/api/iam/audit-code", {"code": "x = 1"}, content_type="application/json"
        )
        self.assertEqual(response.status_code, 200, msg=response.content)
        self.assertEqual(
            response.json()["spoken_reply"],
            "El motor dicta su propio diagnóstico hablado.",
        )

    @patch("iam.routers.chat.evaluate_chat_copilot", new_callable=AsyncMock)
    async def test_chat_always_speaks_the_cleaned_reply(self, chat_mock):
        chat_mock.return_value = {
            **self._ENGINE_RESULT,
            "decision": "ALLOW",
            "chat_reply": (
                "Te leo con ### Markdown y https://enlace.invalid para "
                "probar la limpieza."
            ),
            "chat_intent": "chat",
            "spoken_reply": None,
            "engine_invoked": True,
            "persisted_by_engine": True,
        }
        response = await AsyncClient().post(
            "/chat", {"message": "hola"}, content_type="application/json"
        )
        self.assertEqual(response.status_code, 200, msg=response.content)
        spoken = response.json()["spoken_reply"]
        self._assert_spoken(spoken)
        self.assertEqual(
            spoken, "Te leo con Markdown y para probar la limpieza."
        )

    @patch("iam.routers.chat.evaluate_chat_copilot", new_callable=AsyncMock)
    async def test_engine_spoken_reply_wins_in_chat(self, chat_mock):
        chat_mock.return_value = {
            "decision": "ALLOW",
            "risk_score": 5.0,
            "attack_detected": False,
            "attack_type": None,
            "ai_diagnosis": "Turno benigno.",
            "remediation": None,
            "alert_dispatched": False,
            "chat_reply": "Respuesta textual del motor.",
            "chat_intent": "chat",
            "spoken_reply": "El motor ya trae su propia voz.",
            "engine_invoked": True,
            "persisted_by_engine": True,
        }
        response = await AsyncClient().post(
            "/chat", {"message": "hola"}, content_type="application/json"
        )
        self.assertEqual(response.status_code, 200, msg=response.content)
        self.assertEqual(
            response.json()["spoken_reply"], "El motor ya trae su propia voz."
        )

    async def test_honeypot_403_speaks_without_revealing_the_decoy(self):
        response = await AsyncClient().get("/honeypot/admin-keys")
        self.assertEqual(response.status_code, 403)
        body = response.json()
        self.assertEqual(
            body["detail"], "Authentication credentials were not provided."
        )
        spoken = body["spoken_reply"]
        self._assert_spoken(spoken)
        self.assertNotIn("honeypot", spoken.lower())
        self.assertNotIn("señuelo", spoken.lower())
        # La persistencia previa a la respuesta sigue intacta (fallback).
        self.assertEqual(await TelemetryLog.objects.acount(), 1)


class VoiceTranscribeEndpointTests(TestCase):
    """POST /voice/transcribe (alias /api/iam/voice/transcribe): Groq Whisper."""

    @staticmethod
    def _audio(
        content: bytes = b"fake-audio-bytes",
        name: str = "nota.webm",
        content_type: str = "audio/webm",
    ) -> SimpleUploadedFile:
        return SimpleUploadedFile(name, content, content_type=content_type)

    @patch("iam.routers.voice._groq_transcribe", new_callable=AsyncMock)
    async def test_transcribes_via_both_paths_without_persisting(self, groq_mock):
        groq_mock.return_value = "audita la nube, por favor"
        client = AsyncClient()
        bodies = []
        for path in ("/voice/transcribe", "/api/iam/voice/transcribe"):
            with self.subTest(path=path):
                response = await client.post(path, {"audio": self._audio()})
                self.assertEqual(response.status_code, 200, msg=response.content)
                bodies.append(response.json())
        self.assertEqual(bodies[0], bodies[1])
        self.assertEqual(bodies[0], {"text": "audita la nube, por favor"})
        # El audio es efímero: nada en BD (la transcripción no es evento
        # del contrato) y el contenido/filename viajan tal cual a Groq.
        self.assertEqual(await TelemetryLog.objects.acount(), 0)
        self.assertEqual(groq_mock.await_count, 2)
        content, filename, content_type = groq_mock.await_args.args
        self.assertEqual(content, b"fake-audio-bytes")
        self.assertEqual(filename, "nota.webm")
        self.assertEqual(content_type, "audio/webm")

    async def test_requires_audio_field(self):
        response = await AsyncClient().post("/voice/transcribe", {})
        self.assertEqual(response.status_code, 422)
        self.assertEqual(await TelemetryLog.objects.acount(), 0)

    async def test_rejects_non_audio_uploads(self):
        client = AsyncClient()
        response = await client.post(
            "/voice/transcribe",
            {
                "audio": SimpleUploadedFile(
                    "nota.txt", b"texto plano", content_type="text/plain"
                )
            },
        )
        self.assertEqual(response.status_code, 422)
        # Blob sin extensión ni Content-Type de audio: formato desconocido.
        response = await client.post(
            "/voice/transcribe",
            {"audio": SimpleUploadedFile("blob", b"0000", content_type="")},
        )
        self.assertEqual(response.status_code, 422)
        self.assertEqual(await TelemetryLog.objects.acount(), 0)

    @patch("iam.routers.voice._groq_transcribe", new_callable=AsyncMock)
    async def test_filename_defaults_from_content_type(self, groq_mock):
        groq_mock.return_value = "texto transcrito"
        response = await AsyncClient().post(
            "/voice/transcribe",
            {"audio": SimpleUploadedFile("blob", b"audio-bytes", content_type="audio/mp4")},
        )
        self.assertEqual(response.status_code, 200, msg=response.content)
        self.assertEqual(groq_mock.await_args.args[1], "audio.m4a")

    async def test_empty_audio_is_422(self):
        response = await AsyncClient().post(
            "/voice/transcribe", {"audio": self._audio(content=b"")}
        )
        self.assertEqual(response.status_code, 422)

    async def test_rejects_oversized_audio(self):
        # El corte por tamaño ocurre antes de leer el contenido completo.
        with patch("iam.routers.voice._MAX_AUDIO_BYTES", 8):
            response = await AsyncClient().post(
                "/voice/transcribe", {"audio": self._audio(content=b"0" * 16)}
            )
        self.assertEqual(response.status_code, 413)

    async def test_missing_groq_key_is_503(self):
        with patch.dict(os.environ, {"GROQ_API_KEY": ""}):
            response = await AsyncClient().post(
                "/voice/transcribe", {"audio": self._audio()}
            )
        self.assertEqual(response.status_code, 503, msg=response.content)
        self.assertIn("GROQ_API_KEY", response.json()["detail"])
        self.assertEqual(await TelemetryLog.objects.acount(), 0)

    @patch("iam.routers.voice.httpx.AsyncClient")
    async def test_groq_receives_whisper_turbo_spanish_and_bearer(
        self, client_cls
    ):
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"text": "hola desde groq"}
        mock_client = AsyncMock()
        mock_client.post.return_value = mock_response
        client_cls.return_value.__aenter__.return_value = mock_client

        with patch.dict(os.environ, {"GROQ_API_KEY": "test-key-123"}):
            response = await AsyncClient().post(
                "/voice/transcribe", {"audio": self._audio()}
            )
        self.assertEqual(response.status_code, 200, msg=response.content)
        self.assertEqual(response.json(), {"text": "hola desde groq"})

        call = mock_client.post.await_args
        self.assertEqual(
            call.args[0], "https://api.groq.com/openai/v1/audio/transcriptions"
        )
        self.assertEqual(call.kwargs["data"]["model"], "whisper-large-v3-turbo")
        self.assertEqual(call.kwargs["data"]["language"], "es")
        filename, content, content_type = call.kwargs["files"]["file"]
        self.assertEqual(filename, "nota.webm")
        self.assertEqual(content, b"fake-audio-bytes")
        self.assertEqual(content_type, "audio/webm")
        self.assertEqual(
            call.kwargs["headers"]["Authorization"], "Bearer test-key-123"
        )

    @patch("iam.routers.voice.httpx.AsyncClient")
    async def test_groq_error_degrades_to_502(self, client_cls):
        mock_response = MagicMock()
        mock_response.status_code = 400
        mock_response.json.return_value = {"error": {"message": "bad file"}}
        mock_client = AsyncMock()
        mock_client.post.return_value = mock_response
        client_cls.return_value.__aenter__.return_value = mock_client

        with patch.dict(os.environ, {"GROQ_API_KEY": "test-key-123"}):
            response = await AsyncClient().post(
                "/voice/transcribe", {"audio": self._audio()}
            )
        self.assertEqual(response.status_code, 502, msg=response.content)
        self.assertIn("400", response.json()["detail"])
        self.assertEqual(await TelemetryLog.objects.acount(), 0)


class ThreatIntelSyncTests(TestCase):
    """POST /threat-intel/sync y ``manage.py sync_threat_intel`` (feed simulado)."""

    _FAKE_CATALOG = {
        "title": "CISA Catalog of Known Exploited Vulnerabilities",
        "catalogVersion": "2026.12.04",
        "dateReleased": "2026-12-04T18:49:17.5459Z",
        "count": 3,
        "vulnerabilities": [
            {
                "cveID": "CVE-2026-99991",
                "vendorProject": "Acme",
                "product": "Widget Server",
                "vulnerabilityName": "Acme Widget Server RCE Vulnerability",
                "dateAdded": "2026-12-01",
                "shortDescription": (
                    "Ejecución remota de código explotada en la naturaleza."
                ),
                "requiredAction": "Aplicar las mitigaciones del fabricante.",
                "dueDate": "2026-12-18",
                "knownRansomwareCampaignUse": "Known",
                "notes": "",
            },
            {
                "cveID": "CVE-2026-99990",
                "vendorProject": "Blog",
                "product": "CMS",
                "vulnerabilityName": "Blog CMS SQL Injection Vulnerability",
                "dateAdded": "2026-11-20",
                "shortDescription": (
                    "Inyección SQL por parámetro id sin parametrizar."
                ),
                "requiredAction": "Actualizar a la versión corregida.",
                "dueDate": "2026-12-05",
                "knownRansomwareCampaignUse": "Unknown",
                "notes": "",
            },
            {
                # Entrada sin CVE válido: se descarta con skipped += 1.
                "cveID": "SIN-CVE",
                "dateAdded": "2026-12-02",
                "shortDescription": "Entrada malformada del feed.",
            },
        ],
    }

    @staticmethod
    def _catalog_copy() -> dict:
        return copy.deepcopy(ThreatIntelSyncTests._FAKE_CATALOG)

    @patch("iam.threat_intel.fetch_kev_catalog", new_callable=AsyncMock)
    async def test_sync_indexes_latest_kevs_in_pgvector(self, fetch_mock):
        catalog = self._catalog_copy()
        # El feed llega ordenado por dateAdded ascendente: la selección
        # "últimas N" la hace fetch_kev_catalog, aquí ya viene recortada.
        catalog["vulnerabilities"] = catalog["vulnerabilities"][:2]
        fetch_mock.return_value = {
            "catalog_version": catalog["catalogVersion"],
            "date_released": catalog["dateReleased"],
            "vulnerabilities": catalog["vulnerabilities"],
        }

        response = await AsyncClient().post("/threat-intel/sync")

        self.assertEqual(response.status_code, 200, msg=response.content)
        body = response.json()
        self.assertEqual(body["synced"], 2)
        self.assertEqual(body["created"], 2)
        self.assertEqual(body["updated"], 0)
        self.assertEqual(body["skipped"], 0)
        self.assertEqual(body["source"], KEV_FEED_URL)
        self.assertEqual(body["catalog_version"], "2026.12.04")
        # La más reciente primero (dateAdded 2026-12-01 > 2026-11-20).
        self.assertEqual(body["cves"], ["CVE-2026-99991", "CVE-2026-99990"])

        chunk = await OwaspKnowledgeChunk.objects.aget(code="CVE-2026-99991")
        self.assertEqual(chunk.standard, OwaspKnowledgeChunk.Standard.CISA_KEV)
        self.assertEqual(chunk.title, "Acme Widget Server RCE Vulnerability")
        self.assertIn("Widget Server", chunk.description)
        self.assertIn("2026-12-18", chunk.remediation_guide)
        self.assertEqual(len(chunk.embedding), OWASP_EMBEDDING_DIMENSIONS)

        # Indexar inteligencia no es un evento del contrato: nada en BD.
        self.assertEqual(await TelemetryLog.objects.acount(), 0)
        self.assertEqual(await SecurityFinding.objects.acount(), 0)

    @patch("iam.threat_intel.fetch_nvd_critical_cves", new_callable=AsyncMock)
    @patch("iam.threat_intel.fetch_kev_catalog", new_callable=AsyncMock)
    async def test_sync_is_idempotent_and_skips_invalid_cves(
        self, fetch_mock, nvd_mock
    ):
        catalog = self._catalog_copy()
        fetch_mock.return_value = {
            "catalog_version": catalog["catalogVersion"],
            "date_released": catalog["dateReleased"],
            "vulnerabilities": catalog["vulnerabilities"],
        }
        # NVD no debe tocar la red: sin CVEs adicionales el pool queda
        # exactamente con los 2 CVEs válidos de CISA KEV del catálogo.
        nvd_mock.return_value = []
        client = AsyncClient()
        first = await client.post("/threat-intel/sync")
        second = await client.post("/threat-intel/sync")

        self.assertEqual(first.status_code, 200, msg=first.content)
        self.assertEqual(second.status_code, 200, msg=second.content)
        # La segunda pasada actualiza (idempotente por CVE) y descarta la
        # entrada sin CVE en ambas.
        self.assertEqual(first.json()["skipped"], 1)
        self.assertEqual(second.json()["created"], 0)
        self.assertEqual(second.json()["updated"], 2)
        self.assertEqual(second.json()["skipped"], 1)
        self.assertEqual(
            await OwaspKnowledgeChunk.objects.filter(
                code__istartswith="CVE-"
            ).acount(),
            2,
        )

    @patch("iam.threat_intel.fetch_kev_catalog", new_callable=AsyncMock)
    async def test_network_failure_degrades_to_502(self, fetch_mock):
        fetch_mock.side_effect = ThreatIntelSyncError(
            "No se pudo descargar el feed KEV de CISA."
        )
        response = await AsyncClient().post("/threat-intel/sync")
        self.assertEqual(response.status_code, 502)
        self.assertIn("KEV", response.json()["detail"])
        self.assertEqual(await OwaspKnowledgeChunk.objects.acount(), 0)
        self.assertEqual(await TelemetryLog.objects.acount(), 0)

    def test_command_sync_threat_intel_with_limit(self):
        """El comando CLI comparte el flujo y pasa --limit intacto.

        El ORM real lo cubren los tests del endpoint (transaccionales);
        ``asyncio.run`` dentro de un TestCase escribiría fuera de su
        transacción, así que aquí se mockea ``sync_kev_catalog``.
        """
        with patch(
            "iam.management.commands.sync_threat_intel.sync_kev_catalog",
            new_callable=AsyncMock,
        ) as sync_mock:
            sync_mock.return_value = {
                "synced": 2,
                "created": 2,
                "updated": 0,
                "skipped": 0,
                "source": KEV_FEED_URL,
                "catalog_version": "2026.12.04",
                "date_released": "2026-12-04T18:49:17.5459Z",
                "cves": ["CVE-2026-99991", "CVE-2026-99990"],
            }
            stdout = StringIO()
            call_command("sync_threat_intel", "--limit", 2, stdout=stdout)

        output = stdout.getvalue()
        self.assertIn("2 vulnerabilidades indexadas", output)
        self.assertIn("2 creadas", output)
        self.assertIn("Catálogo 2026.12.04", output)
        self.assertEqual(sync_mock.await_args.kwargs, {"limit": 2})

    def test_command_reports_failure_as_command_error(self):
        with patch(
            "iam.management.commands.sync_threat_intel.sync_kev_catalog",
            new_callable=AsyncMock,
        ) as sync_mock:
            sync_mock.side_effect = ThreatIntelSyncError("CISA respondió HTTP 503.")
            with self.assertRaises(CommandError):
                call_command("sync_threat_intel", stdout=StringIO())

    @patch("iam.threat_intel.httpx.AsyncClient")
    async def test_fetch_downloads_cisa_feed_and_slices_latest(self, client_cls):
        """fetch_kev_catalog apunta al feed oficial y recorta por dateAdded."""
        catalog = self._catalog_copy()
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = catalog
        mock_response.content = b"0" * 1024
        mock_client = AsyncMock()
        mock_client.get.return_value = mock_response
        client_cls.return_value.__aenter__.return_value = mock_client

        result = await fetch_kev_catalog(limit=2)

        self.assertEqual(mock_client.get.await_args.args[0], KEV_FEED_URL)
        self.assertEqual(result["catalog_version"], "2026.12.04")
        # Últimas 2 por dateAdded: la de 2026-12-02 (sin CVE) y la de
        # 2026-12-01; la de noviembre queda fuera.
        dates = [item["dateAdded"] for item in result["vulnerabilities"]]
        self.assertEqual(dates, ["2026-12-02", "2026-12-01"])

    @patch("iam.threat_intel.httpx.AsyncClient")
    async def test_fetch_rejects_invalid_payload(self, client_cls):
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"title": "sin vulnerabilidades"}
        mock_response.content = b"{}"
        mock_client = AsyncMock()
        mock_client.get.return_value = mock_response
        client_cls.return_value.__aenter__.return_value = mock_client

        fetch = fetch_kev_catalog
        with self.assertRaises(ThreatIntelSyncError):
            await fetch()


class CodeKeywordsEnrichmentTests(TestCase):
    """seed_owasp enriquecido: snippets de código llegan al control correcto."""

    def setUp(self):
        super().setUp()
        call_command("seed_owasp", verbosity=0)

    def test_code_keywords_are_in_the_indexed_vocabulary(self):
        from iam.owasp import _indexed_vocabulary

        vocabulary = _indexed_vocabulary()
        # SELECT / cursor.execute / subprocess -> A05:2025. ``_tokens``
        # pliega plurales: "subprocess" indexa como "subproces" (la consulta
        # se pliega igual, así que la colisión es consistente).
        for token in ("select", "cursor", "execute", "subproces"):
            self.assertIn(token, vocabulary, msg=token)
        # alg: none -> A07:2025.
        for token in ("alg", "none"):
            self.assertIn(token, vocabulary, msg=token)

    def test_snippet_queries_reach_the_right_control(self):
        cases = (
            ("SELECT cursor.execute sql crudo", "A05:2025"),
            ("inyeccion de comandos subprocess os.system", "A05:2025"),
            ("el token jwt declara alg: none", "A07:2025"),
        )
        for query, expected_code in cases:
            with self.subTest(query=query):
                context = search_owasp_context(query, top_k=3)
                codes = [item["code"] for item in context]
                self.assertIn(expected_code, codes)


class ChatCopilotEndpointTests(ForceFallbackMixin, TestCase):
    """POST /api/iam/chat (alias /chat): copiloto con auditorías condicionales."""

    _SAMPLE_JWT = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
        "dozjgSryuFBqKG2QcKuHhTBRw2Zs5C7PQXfH3E"
    )

    @staticmethod
    def _audit_result(**overrides):
        base = {
            "decision": "BLOCK_AND_REVOKE",
            "risk_score": 95.0,
            "attack_detected": True,
            "attack_type": "JWT_ALG_NONE",
            "ai_diagnosis": "El token admite alg none y carece de exp.",
            "remediation": "Firma el JWT con HS256 y exige exp, iat y jti.",
            "alert_dispatched": False,
            "persisted_by_engine": False,
        }
        base.update(overrides)
        return base

    async def _post_chat(self, client, payload, headers=None):
        return await client.post(
            "/chat", payload, content_type="application/json", headers=headers or {}
        )

    async def test_plain_conversation_has_no_evaluation_and_no_telemetry(self):
        response = await self._post_chat(
            AsyncClient(), {"message": "hola, ¿quién eres y qué puedes hacer?"}
        )
        self.assertEqual(response.status_code, 200, msg=response.content)
        body = response.json()
        self.assertEqual(body["intent"], "chat")
        self.assertIsNone(body["evaluation"])
        self.assertIn("copiloto", body["reply"])
        # Conversación simple: el chat NUNCA registra telemetría.
        self.assertEqual(await TelemetryLog.objects.acount(), 0)
        self.assertEqual(await SecurityFinding.objects.acount(), 0)

    async def test_alias_path_matches_primary_path(self):
        client = AsyncClient()
        for path in ("/api/iam/chat", "/chat"):
            with self.subTest(path=path):
                response = await client.post(
                    path,
                    {"message": "qué puedes auditarme?"},
                    content_type="application/json",
                )
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.json()["intent"], "chat")

    async def test_chat_requires_message(self):
        response = await self._post_chat(AsyncClient(), {})
        self.assertEqual(response.status_code, 422)
        self.assertEqual(await TelemetryLog.objects.acount(), 0)

    async def test_invalid_bearer_token_is_rejected(self):
        client = AsyncClient()
        response = await self._post_chat(
            client,
            {"message": "hola"},
            headers={"Authorization": "Bearer garbage.token.here"},
        )
        self.assertEqual(response.status_code, 401)
        # Un token roto no se ignora: es un intento de auth, no ausencia.
        response = await self._post_chat(
            client, {"message": "hola"}, headers={"Authorization": "Basic abc"}
        )
        self.assertEqual(response.status_code, 401)
        self.assertEqual(await TelemetryLog.objects.acount(), 0)

    @patch("iam.routers.chat.evaluate_iam_event_safe", new_callable=AsyncMock)
    async def test_jwt_message_runs_code_audit_and_persists_redacted(self, evaluate_mock):
        evaluate_mock.return_value = self._audit_result()
        message = f"¿Puedes revisar este token de acceso? {self._SAMPLE_JWT}"
        response = await self._post_chat(AsyncClient(), {"message": message})

        self.assertEqual(response.status_code, 200, msg=response.content)
        body = response.json()
        self.assertEqual(body["intent"], "audit_code")
        self.assertIsNotNone(body["evaluation"])
        self.assertEqual(body["evaluation"]["decision"], "BLOCK_AND_REVOKE")
        self.assertIn("auditoría de código", body["reply"])

        evaluate_mock.assert_awaited_once()
        event_type, engine_payload = evaluate_mock.await_args.args
        self.assertEqual(event_type, "AUDIT_CODE")
        self.assertEqual(engine_payload["input_type"], "jwt")
        # El motor recibe el mensaje CRUDO (auditoría real, efímero).
        self.assertEqual(engine_payload["token"], message.strip())
        self.assertIn("audit_id", engine_payload)
        self.assertEqual(evaluate_mock.await_args.kwargs, {"persist_fallback": False})

        telemetry = await TelemetryLog.objects.aget(event_type="CODE_AUDIT")
        self.assertEqual(telemetry.decision, "BLOCK_AND_REVOKE")
        self.assertIn("[REDACTED]", telemetry.payload["token"])
        self.assertNotIn(self._SAMPLE_JWT, str(telemetry.payload))

        finding = await SecurityFinding.objects.aget(telemetry_log=telemetry)
        self.assertEqual(finding.attack_type, "JWT_ALG_NONE")
        self.assertEqual(finding.severity, SecurityFinding.Severity.CRITICAL)

        self.assertNotIn(self._SAMPLE_JWT, response.content.decode())

    @patch("iam.routers.chat.evaluate_iam_event_safe", new_callable=AsyncMock)
    async def test_engine_persisted_raw_payload_is_overwritten_sanitized(self, evaluate_mock):
        message = f"revisa este jwt: {self._SAMPLE_JWT}"

        async def persist_engine_raw(event_type, payload, **_kwargs):
            # Simula al motor persistiendo el payload CRUDO (como persist_result_node).
            await TelemetryLog.objects.acreate(
                event_type="CODE_AUDIT",
                payload=dict(payload),
                risk_score=95.0,
                decision="BLOCK_AND_REVOKE",
                attack_detected=True,
            )
            return self._audit_result()

        evaluate_mock.side_effect = persist_engine_raw
        response = await self._post_chat(AsyncClient(), {"message": message})
        self.assertEqual(response.status_code, 200, msg=response.content)

        # La correlación por audit_id garantiza un único registro, saneado.
        self.assertEqual(await TelemetryLog.objects.acount(), 1)
        telemetry = await TelemetryLog.objects.aget(event_type="CODE_AUDIT")
        self.assertIn("[REDACTED]", telemetry.payload["token"])
        self.assertNotIn(self._SAMPLE_JWT, str(telemetry.payload))

        # El hallazgo que el motor no creó lo crea el endpoint, saneado.
        finding = await SecurityFinding.objects.aget(telemetry_log=telemetry)
        self.assertEqual(finding.severity, SecurityFinding.Severity.CRITICAL)
        self.assertNotIn(self._SAMPLE_JWT, f"{finding.ai_diagnosis}{finding.remediation}")

    @patch("iam.routers.chat.evaluate_iam_event_safe", new_callable=AsyncMock)
    async def test_cloud_audit_intent_uses_provider_and_simulated_flag(self, evaluate_mock):
        evaluate_mock.return_value = self._audit_result(
            decision="REQUIRE_MFA",
            risk_score=50.0,
            attack_detected=False,
            attack_type=None,
            ai_diagnosis="Postura con privilegios excesivos.",
            remediation=None,
        )
        response = await self._post_chat(
            AsyncClient(), {"message": "audita la postura de seguridad de AWS"}
        )

        self.assertEqual(response.status_code, 200, msg=response.content)
        body = response.json()
        self.assertEqual(body["intent"], "audit_cloud")
        self.assertEqual(body["evaluation"]["decision"], "REQUIRE_MFA")
        self.assertIn("postura multi-nube", body["reply"])

        event_type, engine_payload = evaluate_mock.await_args.args
        self.assertEqual(event_type, "CLOUD_AUDIT")
        self.assertEqual(engine_payload["provider"], "AWS")
        self.assertIs(engine_payload["simulated"], True)  # default del chat
        self.assertIsNone(engine_payload["profile"])  # nunca se acepta por chat

        telemetry = await TelemetryLog.objects.aget(event_type="CLOUD_AUDIT")
        self.assertEqual(telemetry.payload["provider"], "AWS")
        self.assertIs(telemetry.payload["simulated"], True)
        # Sin ataque no hay hallazgo (misma política que audit-cloud).
        self.assertEqual(await SecurityFinding.objects.acount(), 0)

    @patch("iam.routers.chat.evaluate_iam_event_safe", new_callable=AsyncMock)
    async def test_linux_audit_simulated_runs_without_credentials(self, evaluate_mock):
        evaluate_mock.return_value = self._audit_result(
            attack_type="LINUX_SSH_ROOT_LOGIN",
            ai_diagnosis="sshd permite root con contraseña.",
            remediation="PermitRootLogin no y PasswordAuthentication no.",
        )
        response = await self._post_chat(
            AsyncClient(), {"message": "puedes auditar el servidor linux?"}
        )

        self.assertEqual(response.status_code, 200, msg=response.content)
        body = response.json()
        self.assertEqual(body["intent"], "audit_linux")
        self.assertEqual(body["evaluation"]["decision"], "BLOCK_AND_REVOKE")

        event_type, engine_payload = evaluate_mock.await_args.args
        self.assertEqual(event_type, "LINUX_AUDIT")
        self.assertIs(engine_payload["simulated"], True)
        self.assertNotIn("password", engine_payload)  # jamás por el chat
        self.assertNotIn("host", engine_payload)

        telemetry = await TelemetryLog.objects.aget(event_type="LINUX_AUDIT")
        self.assertIs(telemetry.payload["simulated"], True)
        finding = await SecurityFinding.objects.aget(telemetry_log=telemetry)
        self.assertEqual(finding.attack_type, "LINUX_SSH_ROOT_LOGIN")

    @patch("iam.routers.chat.evaluate_iam_event_safe", new_callable=AsyncMock)
    async def test_linux_real_mode_guides_to_dedicated_endpoint(self, evaluate_mock):
        response = await self._post_chat(
            AsyncClient(),
            {"message": "audita el servidor linux en producción", "simulated": False},
        )
        self.assertEqual(response.status_code, 200, msg=response.content)
        body = response.json()
        self.assertEqual(body["intent"], "audit_linux")
        # Sin auditoría ejecutada no hay evaluación ni telemetría.
        self.assertIsNone(body["evaluation"])
        self.assertIn("/api/iam/audit-linux", body["reply"])
        self.assertIn("jamás acepta contraseñas", body["reply"])
        evaluate_mock.assert_not_awaited()
        self.assertEqual(await TelemetryLog.objects.acount(), 0)

    @patch("iam.routers.chat.evaluate_iam_event_safe", new_callable=AsyncMock)
    async def test_authenticated_user_is_linked_to_chat_audit(self, evaluate_mock):
        evaluate_mock.return_value = self._audit_result()
        user = await _create_user("chatuser", "ChatPass!")
        token = create_access_token(user)
        message = f"revisa este token: {self._SAMPLE_JWT}"
        response = await self._post_chat(
            AsyncClient(),
            {"message": message},
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(response.status_code, 200, msg=response.content)
        telemetry = await TelemetryLog.objects.aget(event_type="CODE_AUDIT")
        self.assertEqual(telemetry.user_id, user.pk)
        finding = await SecurityFinding.objects.aget(telemetry_log=telemetry)
        self.assertEqual(finding.user_id, user.pk)

    @patch("iam.routers.chat.evaluate_iam_event_safe", new_callable=AsyncMock)
    async def test_password_literal_is_never_persisted_nor_echoed(self, evaluate_mock):
        secret = "Sup3rSecretDoNotStore"
        message = (
            "audita este codigo:\n"
            f'DB_PASSWORD = "{secret}"\n'
            "print(DB_PASSWORD)"
        )
        # El motor cita el secreto en sus textos (eco realista del LLM).
        evaluate_mock.return_value = self._audit_result(
            attack_type="CODE_HARDCODED_SECRET",
            ai_diagnosis=f"El código expone la contraseña {secret} en línea 2.",
            remediation=f"Rota {secret} y cárgala desde el entorno.",
        )
        response = await self._post_chat(AsyncClient(), {"message": message})

        self.assertEqual(response.status_code, 200, msg=response.content)
        body_text = response.content.decode()
        self.assertIn("[REDACTED]", body_text)
        self.assertNotIn(secret, body_text)

        event_type, engine_payload = evaluate_mock.await_args.args
        self.assertEqual(event_type, "AUDIT_CODE")
        # El motor recibe el mensaje crudo para auditarlo de verdad...
        self.assertIn(secret, engine_payload["code_snippet"])
        # ...pero la copia persistida queda redactada.
        telemetry = await TelemetryLog.objects.aget(event_type="CODE_AUDIT")
        self.assertIn("[REDACTED]", telemetry.payload["code_snippet"])
        self.assertNotIn(secret, str(telemetry.payload))
        finding = await SecurityFinding.objects.aget(telemetry_log=telemetry)
        self.assertIn("[REDACTED]", finding.ai_diagnosis)
        self.assertNotIn(secret, f"{finding.ai_diagnosis}{finding.remediation}")

    @patch("iam.routers.chat.evaluate_iam_event_safe", new_callable=AsyncMock)
    async def test_multiline_remediation_survives_in_reply_and_finding(self, evaluate_mock):
        evaluate_mock.return_value = self._audit_result(
            remediation=_MULTILINE_REMEDIATION
        )
        message = f"revisa este jwt: {self._SAMPLE_JWT}"
        response = await self._post_chat(AsyncClient(), {"message": message})

        self.assertEqual(response.status_code, 200, msg=response.content)
        body = response.json()
        # La remediación viaja íntegra en la respuesta del copiloto.
        self.assertIn(_MULTILINE_REMEDIATION, body["reply"])
        self.assertEqual(body["evaluation"]["remediation"], _MULTILINE_REMEDIATION)
        telemetry = await TelemetryLog.objects.aget(event_type="CODE_AUDIT")
        finding = await SecurityFinding.objects.aget(telemetry_log=telemetry)
        self.assertEqual(finding.remediation, _MULTILINE_REMEDIATION)

    @patch("iam.routers.chat.evaluate_chat_copilot", new_callable=AsyncMock)
    async def test_engine_chat_reply_and_evaluation_are_preferred(self, chat_mock):
        chat_mock.return_value = {
            "decision": "ALLOW",
            "risk_score": 5.0,
            "attack_detected": False,
            "attack_type": None,
            "ai_diagnosis": "Mensaje benigno; sin acciones requeridas.",
            "remediation": None,
            "alert_dispatched": False,
            "chat_reply": "¡Hola! Soy Hermes, tu copiloto de seguridad.",
            "chat_intent": "chat",
            "engine_invoked": True,
            "persisted_by_engine": False,
        }
        response = await self._post_chat(
            AsyncClient(), {"message": "hola, ¿me ayudas con la postura de hoy?"}
        )
        self.assertEqual(response.status_code, 200, msg=response.content)
        body = response.json()
        self.assertEqual(body["reply"], "¡Hola! Soy Hermes, tu copiloto de seguridad.")
        self.assertEqual(body["intent"], "chat")
        self.assertEqual(body["evaluation"]["decision"], "ALLOW")
        self.assertEqual(body["evaluation"]["ai_diagnosis"], "Mensaje benigno; sin acciones requeridas.")
        chat_mock.assert_awaited_once()
        # evaluate_chat_copilot(payload): el evento CHAT_COPILOT es constante
        # interna del engine_client, así que el mock recibe solo el payload.
        chat_payload = chat_mock.await_args.args[0]
        self.assertEqual(chat_payload["intent"], "chat")
        self.assertIs(chat_payload["simulated"], True)
        self.assertEqual(chat_payload["message"], "hola, ¿me ayudas con la postura de hoy?")
        self.assertIsNone(chat_payload["user_id"])  # anónimo: sin Bearer
        # Conversación simple: nada se persiste.
        self.assertEqual(await TelemetryLog.objects.acount(), 0)

    @patch("iam.routers.chat.evaluate_iam_event_safe", new_callable=AsyncMock)
    @patch("iam.routers.chat.evaluate_chat_copilot", new_callable=AsyncMock)
    async def test_engine_owned_turn_does_not_duplicate_audit(
        self, chat_mock, evaluate_mock
    ):
        """Con el motor real de CHAT_COPILOT, iam expone su resultado sin re-ejecutar."""
        chat_mock.return_value = {
            "decision": "REQUIRE_MFA",
            "risk_score": 40.0,
            "attack_detected": False,
            "attack_type": None,
            "ai_diagnosis": "El usuario pide revisar su nube; plan CLOUD_AUDIT listo.",
            "remediation": None,
            "alert_dispatched": False,
            "chat_reply": None,
            "chat_intent": "audit_cloud",
            "engine_invoked": True,
            "persisted_by_engine": True,
        }
        response = await self._post_chat(AsyncClient(), {"message": "hola"})
        self.assertEqual(response.status_code, 200, msg=response.content)
        body = response.json()
        # La intención del motor gana sobre la heurística local ("hola"->chat).
        self.assertEqual(body["intent"], "audit_cloud")
        self.assertEqual(body["evaluation"]["decision"], "REQUIRE_MFA")
        self.assertIn("revisar su nube", body["reply"])

        # El motor ya clasificó, ejecutó y persistió: iam NO duplica.
        chat_mock.assert_awaited_once()
        evaluate_mock.assert_not_awaited()
        self.assertEqual(await TelemetryLog.objects.acount(), 0)


class RemediationPreservationTests(TestCase):
    async def test_audit_and_telemetry_preserve_multiline_remediation(self):
        client = AsyncClient()
        cases = (
            (
                "/api/iam/audit-code",
                "iam.routers.audit_code.evaluate_iam_event_safe",
                {"code": "print('inseguro')"},
                "CODE_AUDIT",
            ),
            (
                "/api/iam/audit-linux",
                "iam.routers.audit_linux.evaluate_iam_event_safe",
                {
                    "host": "10.0.0.15",
                    "port": 22,
                    "username": "auditor",
                    "password": "SecretPass!",
                    "simulated": True,
                },
                "LINUX_AUDIT",
            ),
            (
                "/api/iam/audit-cloud",
                "iam.routers.audit_cloud.evaluate_iam_event_safe",
                {"provider": "AWS", "profile": None, "simulated": True},
                "CLOUD_AUDIT",
            ),
        )

        for path, evaluate_target, request_data, event_type in cases:
            with self.subTest(endpoint=path):
                with patch(evaluate_target, new_callable=AsyncMock) as evaluate_mock:
                    evaluate_mock.return_value = {
                        "decision": "BLOCK_AND_REVOKE",
                        "risk_score": 90.0,
                        "attack_detected": True,
                        "attack_type": "REMEDIATION_TEST",
                        "ai_diagnosis": "Hallazgo de prueba.",
                        "remediation": _MULTILINE_REMEDIATION,
                        "alert_dispatched": False,
                        "persisted_by_engine": False,
                    }
                    response = await client.post(
                        path,
                        request_data,
                        content_type="application/json",
                    )

                self.assertEqual(
                    response.status_code,
                    200,
                    msg=f"{path}: {response.content!r}",
                )
                self.assertEqual(
                    response.json()["remediation"], _MULTILINE_REMEDIATION
                )
                finding = await SecurityFinding.objects.aget(event_type=event_type)
                self.assertEqual(finding.remediation, _MULTILINE_REMEDIATION)

        user = await _create_user("remediation", "RemediationPass!")
        token = create_access_token(user)
        headers = {"Authorization": f"Bearer {token}"}

        for telemetry_path in ("/telemetry", "/api/iam/telemetry"):
            with self.subTest(endpoint=telemetry_path):
                response = await client.get(
                    f"{telemetry_path}?limit=10",
                    headers=headers,
                )
                self.assertEqual(response.status_code, 200)
                body = response.json()
                self.assertEqual(body["count"], 3)
                items = {item["event_type"]: item for item in body["items"]}
                for event_type in ("CODE_AUDIT", "LINUX_AUDIT", "CLOUD_AUDIT"):
                    self.assertEqual(
                        items[event_type]["remediation"],
                        _MULTILINE_REMEDIATION,
                    )


class CorsMiddlewareTests(TestCase):
    """Preflight CORS con el cliente síncrono (rama __call__ del middleware)."""

    def test_preflight_allowed_origin(self):
        client = Client()
        response = client.options(
            "/login",
            headers={
                "Origin": _ALLOWED_ORIGIN,
                "Access-Control-Request-Method": "POST",
            },
        )
        self.assertEqual(response.status_code, 204)
        self.assertEqual(
            response.headers["Access-Control-Allow-Origin"], _ALLOWED_ORIGIN
        )
        self.assertIn("POST", response.headers["Access-Control-Allow-Methods"])

    def test_preflight_unknown_origin_passes_through(self):
        client = Client()
        response = client.options(
            "/login",
            headers={
                "Origin": "http://evil.example",
                "Access-Control-Request-Method": "POST",
            },
        )
        self.assertNotIn("Access-Control-Allow-Origin", response.headers)
        self.assertNotEqual(response.status_code, 204)
