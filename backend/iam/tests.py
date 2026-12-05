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
- Remediation multi-línea íntegra en auditorías y ambas rutas de telemetría.
- CORS: preflight para http://localhost:5173 (rama sync y async del middleware).
"""

from unittest.mock import AsyncMock, patch

from django.test import AsyncClient, Client, TestCase

from iam import engine_client
from iam.models import SecurityFinding, TelemetryLog, User
from iam.routers.honeypot import HONEYTOKEN_CANARY
from iam.security import create_access_token, decode_access_token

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
        response = await client.post(
            "/login",
            {"username": "alice", "password": "S3cretPass!"},
            content_type="application/json",
            headers={"User-Agent": _BROWSER_UA},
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
        response = await client.post(
            "/login",
            {"username": "ghost", "password": "whatever"},
            content_type="application/json",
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
        response = await client.post(
            "/login",
            {"username": "bob", "password": "WrongPass!"},
            content_type="application/json",
            headers={"User-Agent": _BROWSER_UA},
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
        login = await client.post(
            "/login",
            {"username": "dave", "password": "DavePass!"},
            content_type="application/json",
            headers={"User-Agent": _BROWSER_UA},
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
