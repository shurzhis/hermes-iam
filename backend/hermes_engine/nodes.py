"""Nodos LangGraph para LOGIN, HONEYPOT, auditorías y CHAT_COPILOT."""

from __future__ import annotations

import ipaddress
import json
import logging
import math
import os
from collections.abc import Mapping
from typing import Any, Literal, TypedDict

from langchain_core.messages import HumanMessage, SystemMessage
from langchain_openai import ChatOpenAI
from pgvector.django import CosineDistance
from pydantic import BaseModel, Field

from hermes_engine.auditors.active_directory import audit_active_directory
from hermes_engine.auditors.api_endpoint import audit_api_endpoint
from hermes_engine.auditors.chat_copilot import (
    WEAK_PASSWORD_ATTACK_TYPE,
    WEAK_PASSWORD_RISK_SCORE,
    build_spoken_reply,
    deterministic_code_audit,
    enforce_weak_password_policy,
    execute_copilot_plan,
    message_from_payload,
    run_code_audit,
    run_url_audit,
    safe_copilot_plan,
    sanitize_copilot_payload,
)
from hermes_engine.auditors.cloud_cli import audit_cloud
from hermes_engine.auditors.linux_ssh import audit_linux
from hermes_engine.behavior import build_behavior_vector
from hermes_engine.mcp_tools.notifier import notify_developers_attack
from iam.models import SecurityFinding, TelemetryLog, User

logger = logging.getLogger(__name__)

BEHAVIOR_DISTANCE_THRESHOLD = 0.15
MODEL_BEHAVIOR_DIMENSIONS = 8

Decision = Literal["ALLOW", "REQUIRE_MFA", "BLOCK_AND_REVOKE"]


class IAMState(TypedDict, total=False):
    event_type: str
    payload: dict[str, Any]
    user: User | None
    current_behavior: list[float]
    behavior_distance: float | None
    behavior_anomaly: bool
    is_cli: bool
    fast_path: bool
    decision: Decision
    risk_score: float
    attack_detected: bool
    attack_type: str | None
    ai_diagnosis: str
    remediation: str | None
    alert_dispatched: bool
    spoken_reply: str
    copilot_intent: str


class LLMAssessment(BaseModel):
    decision: Decision
    risk_score: float = Field(ge=0.0, le=100.0)
    attack_detected: bool
    attack_type: str | None = None
    ai_diagnosis: str = Field(min_length=1)
    remediation: str | None = None


def _with_spoken_reply(result: Mapping[str, Any]) -> IAMState:
    """Añade el octavo campo sin modificar ninguno de los siete originales."""
    data = dict(result)
    if str(data.get("spoken_reply") or "").strip():
        return data
    data["spoken_reply"] = build_spoken_reply(
        decision=str(data.get("decision") or "REQUIRE_MFA"),
        risk_score=data.get("risk_score", 50.0),
        attack_detected=bool(data.get("attack_detected", False)),
        attack_type=data.get("attack_type"),
        remediation=data.get("remediation"),
    )
    return data


def _safe_payload(value: Any, key: str = "") -> Any:
    sensitive_markers = (
        "password",
        "passphrase",
        "secret",
        "token",
        "authorization",
        "api_key",
        "private_key",
    )
    if any(marker in key.lower() for marker in sensitive_markers):
        return "[REDACTED]"
    if isinstance(value, Mapping):
        return {str(k): _safe_payload(v, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_safe_payload(item) for item in value]
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


def _source_ip(payload: Mapping[str, Any]) -> str | None:
    raw_ip = payload.get("source_ip") or payload.get("simulated_ip") or payload.get("ip")
    if not raw_ip:
        return None
    try:
        return str(ipaddress.ip_address(str(raw_ip).strip()))
    except ValueError:
        return None


def _user_agent(payload: Mapping[str, Any]) -> str:
    return str(
        payload.get("user_agent") or payload.get("simulated_ua") or payload.get("ua") or ""
    )


async def _resolve_user(payload: Mapping[str, Any]) -> User | None:
    try:
        if payload.get("user_id") is not None:
            return await User.objects.aget(pk=payload["user_id"])
        username = payload.get("username")
        if username:
            return await User.objects.aget(username=str(username))
    except (User.DoesNotExist, TypeError, ValueError):
        return None
    return None


def _model_behavior_vector(payload: Mapping[str, Any]) -> tuple[list[float], bool]:
    """Adapta el vector behavior.py al VectorField(8) real de ``iam.User``.

    El modelo almacena IPv4 (4), red local, Linux y hora cíclica (seno/coseno).
    CLI se conserva como señal de decisión; el LLM recibe además el user-agent.
    """
    full_vector = build_behavior_vector(payload)
    selected = [full_vector[index] for index in (0, 1, 2, 3, 4, 5, 8, 9)]
    norm = math.sqrt(math.fsum(component * component for component in selected))
    if norm == 0:  # Seno/coseno hacen este caso inalcanzable.
        raise ValueError("El vector de comportamiento del modelo no puede ser cero.")
    compact = [component / norm for component in selected]
    if len(compact) != MODEL_BEHAVIOR_DIMENSIONS:
        raise RuntimeError("Dimensionalidad incompatible con User.behavior_embedding.")
    return compact, full_vector[7] > 0.0


async def login_context_node(state: IAMState) -> IAMState:
    payload = state["payload"]
    user = await _resolve_user(payload)
    current_behavior, is_cli = _model_behavior_vector(payload)
    distance: float | None = None

    if user is not None and user.behavior_embedding is not None:
        row = await (
            User.objects.filter(pk=user.pk)
            .annotate(
                behavior_distance=CosineDistance(
                    "behavior_embedding",
                    current_behavior,
                )
            )
            .values("behavior_distance")
            .aget()
        )
        distance = float(row["behavior_distance"])
        if not math.isfinite(distance):
            distance = None

    anomaly = (
        user is None
        or distance is None
        or distance >= BEHAVIOR_DISTANCE_THRESHOLD
        or is_cli
    )
    return {
        "user": user,
        "current_behavior": current_behavior,
        "behavior_distance": distance,
        "behavior_anomaly": anomaly,
        "is_cli": is_cli,
        "fast_path": not anomaly,
    }


def fast_login_node(state: IAMState) -> IAMState:
    distance = state["behavior_distance"]
    if distance is None:  # Protege el invariante aunque el nodo se invoque aislado.
        raise ValueError("La ruta rápida requiere una distancia coseno válida.")
    return _with_spoken_reply({
        "decision": "ALLOW",
        "risk_score": round(max(0.0, distance * 100.0), 2),
        "attack_detected": False,
        "attack_type": None,
        "ai_diagnosis": (
            f"Comportamiento conocido; distancia coseno {distance:.4f} "
            f"inferior a {BEHAVIOR_DISTANCE_THRESHOLD}."
        ),
        "remediation": None,
        "alert_dispatched": False,
    })


async def honeypot_context_node(state: IAMState) -> IAMState:
    return {
        "user": await _resolve_user(state["payload"]),
        "behavior_distance": None,
        "behavior_anomaly": True,
        "is_cli": False,
        "fast_path": False,
    }


def _fallback_assessment(state: IAMState) -> LLMAssessment:
    if state["event_type"] == "HONEYPOT":
        return LLMAssessment(
            decision="BLOCK_AND_REVOKE",
            risk_score=100.0,
            attack_detected=True,
            attack_type="HONEYPOT_ACCESS",
            ai_diagnosis="Acceso confirmado a un recurso señuelo; origen hostil.",
            remediation="Bloquear el origen, revocar su acceso y preservar la telemetría.",
        )

    if state.get("user") is None:
        return LLMAssessment(
            decision="BLOCK_AND_REVOKE",
            risk_score=85.0,
            attack_detected=True,
            attack_type="UNKNOWN_USER",
            ai_diagnosis="El evento LOGIN no corresponde a una identidad IAM conocida.",
            remediation="Rechazar el acceso e investigar el origen y el identificador usado.",
        )

    distance = state.get("behavior_distance")
    severe_distance = distance is not None and distance >= 0.75
    return LLMAssessment(
        decision="BLOCK_AND_REVOKE" if severe_distance else "REQUIRE_MFA",
        risk_score=85.0 if severe_distance else (55.0 if state.get("is_cli") else 45.0),
        attack_detected=severe_distance,
        attack_type="BEHAVIORAL_ANOMALY" if severe_distance else None,
        ai_diagnosis=(
            "No fue posible consultar al LLM. Se aplicó política conservadora ante "
            "una anomalía de comportamiento o la ausencia de baseline."
        ),
        remediation="Validar un segundo factor y revisar el contexto del inicio de sesión.",
    )


def _apply_guardrails(state: IAMState, assessment: LLMAssessment) -> LLMAssessment:
    data = assessment.model_dump()
    event_type = state["event_type"]

    if event_type == "HONEYPOT":
        data.update(
            decision="BLOCK_AND_REVOKE",
            risk_score=max(95.0, float(data["risk_score"])),
            attack_detected=True,
            attack_type=data.get("attack_type") or "HONEYPOT_ACCESS",
        )
    elif event_type == "LOGIN" and state.get("user") is None:
        data.update(
            decision="BLOCK_AND_REVOKE",
            risk_score=max(85.0, float(data["risk_score"])),
            attack_detected=True,
            attack_type=data.get("attack_type") or "UNKNOWN_USER",
        )
    elif data.get("attack_type") == WEAK_PASSWORD_ATTACK_TYPE:
        risk_score = max(WEAK_PASSWORD_RISK_SCORE, float(data["risk_score"]))
        data.update(
            decision="BLOCK_AND_REVOKE" if risk_score >= 90.0 else "REQUIRE_MFA",
            risk_score=risk_score,
            attack_detected=True,
        )
    else:
        risk_score = float(data["risk_score"])
        if risk_score >= 70.0:
            data["decision"] = "BLOCK_AND_REVOKE"
        elif state.get("behavior_anomaly") and data["decision"] == "ALLOW":
            data["decision"] = "REQUIRE_MFA"
        elif data["attack_detected"] and data["decision"] == "ALLOW":
            data["decision"] = "REQUIRE_MFA"

        if data["decision"] == "BLOCK_AND_REVOKE":
            data["risk_score"] = max(70.0, risk_score)
            data["attack_detected"] = True
        elif data["decision"] == "REQUIRE_MFA":
            data["risk_score"] = min(69.99, max(35.0, risk_score))
        else:
            data["risk_score"] = min(34.99, risk_score)
            data["attack_detected"] = False

    if (data["attack_detected"] or data["decision"] != "ALLOW") and not data.get(
        "attack_type"
    ):
        data["attack_type"] = "BEHAVIORAL_ANOMALY"
    if data["decision"] == "ALLOW":
        data["attack_type"] = None
        data["remediation"] = None
    return LLMAssessment.model_validate(data)


def _extract_json_block(content: Any) -> str:
    """Devuelve el bloque ``{...}`` de la respuesta del LLM, sin Markdown."""
    if isinstance(content, list):
        content = "".join(
            str(block.get("text", "")) if isinstance(block, Mapping) else str(block)
            for block in content
        )
    text = str(content)
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end < start:
        raise ValueError("La respuesta del LLM no contiene un objeto JSON.")
    return text[start : end + 1]


async def llm_analysis_node(state: IAMState) -> IAMState:
    try:
        llm = ChatOpenAI(
            base_url=os.environ["LLM_BASE_URL"],
            api_key=os.environ["LLM_API_KEY"],
            model=os.environ["LLM_MODEL"],
            default_headers={
                "x-opencode-session": os.getenv(
                    "LLM_SESSION_ID", "hermes-iam-session"
                )
            },
            temperature=0.0,
            # Máximo 12 s por llamada y sin reintentos: si el modelo remoto no
            # responde, se aplica la política local de _fallback_assessment en
            # lugar de mantener la petición en espera. Mismo límite que
            # LLM_TIMEOUT_SECONDS en hermes_engine/auditors/chat_copilot.py.
            timeout=12.0,
            max_retries=0,
        )
        context = {
            "event_type": state["event_type"],
            "payload": _safe_payload(state["payload"]),
            "known_user": state.get("user") is not None,
            "behavior_distance": state.get("behavior_distance"),
            "behavior_anomaly": state.get("behavior_anomaly", False),
            "is_cli": state.get("is_cli", False),
        }
        response = await llm.ainvoke(
            [
                SystemMessage(
                    content=(
                        "Responde exclusivamente con un objeto JSON válido, sin "
                        "Markdown ni texto extra. El objeto debe usar exactamente "
                        "estas claves de LLMAssessment: "
                        '"decision" (string: "ALLOW" | "REQUIRE_MFA" | '
                        '"BLOCK_AND_REVOKE"), '
                        '"risk_score" (número entre 0 y 100), '
                        '"attack_detected" (booleano), '
                        '"attack_type" (string o null), '
                        '"ai_diagnosis" (string no vacío), '
                        '"remediation" (string o null). '
                        "Eres el analista Purple Team de Hermes-IAM. Evalúa LOGIN y "
                        "HONEYPOT. ALLOW solo para comportamiento benigno; "
                        "REQUIRE_MFA para dudas; BLOCK_AND_REVOKE para ataques "
                        "confirmados o riesgo >= 70. Todo acceso a un honeypot es "
                        "hostil. No inventes evidencias. Cuando una auditoría técnica "
                        "requiera remediation, incluye primero '### Explicación y "
                        "solución' y después '### Artefacto corregido' con un bloque "
                        "Markdown copiable/aplicable, sin placeholders: código seguro "
                        "parametrizado o JWT HS256/RS256 con exp para AppSec; bloques "
                        "y comandos exactos de sshd_config y permisos para Linux; "
                        "políticas IAM y reglas Security Group de mínimo privilegio "
                        "para Cloud. Nunca incluyas secretos."
                    )
                ),
                HumanMessage(content=json.dumps(context, ensure_ascii=False, default=str)),
            ]
        )
        assessment = LLMAssessment.model_validate(
            json.loads(_extract_json_block(response.content))
        )
    except Exception:
        logger.exception("Falló el análisis LLM; se aplicará la política local.")
        assessment = _fallback_assessment(state)

    return _with_spoken_reply(
        _apply_guardrails(state, assessment).model_dump()
    )


async def code_audit_node(state: IAMState) -> IAMState:
    """Evalúa código con Semgrep/JWT y el modelo especializado del copiloto.

    ``run_code_audit`` ejecuta siempre el análisis determinista de
    ``code_jwt`` (``audit_code`` + ``build_code_remediation``) antes de consultar
    al LLM y lo devuelve intacto si el modelo falla o agota su timeout. Si el
    copiloto llegara a fallar por cualquier otro motivo, el nodo repite ese
    análisis y responde con las vulnerabilidades reales y su código parcheado.
    """
    payload = dict(state["payload"])
    raw_content = (
        payload.get("code_snippet")
        or payload.get("snippet")
        or payload.get("code")
        or payload.get("source_code")
        or payload.get("token")
        or payload.get("url")
        or message_from_payload(payload)
        or ""
    )
    payload["code_snippet"] = str(raw_content)
    try:
        result = enforce_weak_password_policy(await run_code_audit(payload), payload)
    except Exception:
        logger.exception(
            "Falló el copiloto de código; se responde solo con el análisis determinista."
        )
        result = enforce_weak_password_policy(
            await deterministic_code_audit(payload["code_snippet"]), payload,
        )
    return _with_spoken_reply({
        "user": None,
        "behavior_anomaly": False,
        **result,
    })


async def url_audit_node(state: IAMState) -> IAMState:
    """Evalúa una URL mediante lectura pasiva y delega la persistencia común."""
    result = enforce_weak_password_policy(
        await run_url_audit(state["payload"]), state["payload"]
    )
    return _with_spoken_reply({
        "user": None,
        "behavior_anomaly": False,
        **result,
    })


async def ad_audit_node(state: IAMState) -> IAMState:
    """Evalúa Active Directory y delega persistencia/alertas al nodo común."""
    result = enforce_weak_password_policy(
        await audit_active_directory(state["payload"]), state["payload"]
    )
    return _with_spoken_reply({
        "user": None,
        "behavior_anomaly": False,
        **result,
    })


async def api_audit_node(state: IAMState) -> IAMState:
    """Evalúa endpoints/backend y delega persistencia/alertas al nodo común."""
    result = enforce_weak_password_policy(
        await audit_api_endpoint(state["payload"]), state["payload"]
    )
    return _with_spoken_reply({
        "user": None,
        "behavior_anomaly": False,
        **result,
    })


async def cloud_audit_node(state: IAMState) -> IAMState:
    """Evalúa JSON CLI multi-cloud y delega persistencia/alertas al nodo común."""
    result = enforce_weak_password_policy(
        await audit_cloud(state["payload"]), state["payload"]
    )
    return _with_spoken_reply({
        "user": None,
        "behavior_anomaly": False,
        **result,
    })


async def linux_audit_node(state: IAMState) -> IAMState:
    """Evalúa Linux y delega persistencia/alertas al nodo común."""
    result = enforce_weak_password_policy(
        await audit_linux(state["payload"]), state["payload"]
    )
    return _with_spoken_reply({
        "user": None,
        "behavior_anomaly": False,
        **result,
    })


async def chat_copilot_node(state: IAMState) -> IAMState:
    """Clasifica el mensaje, ejecuta una herramienta permitida y redacta telemetría segura."""
    original_payload = state["payload"]
    plan = safe_copilot_plan(message_from_payload(original_payload), original_payload)
    result = enforce_weak_password_policy(
        await execute_copilot_plan(plan), original_payload
    )
    safe_payload = sanitize_copilot_payload(original_payload)
    safe_payload["copilot_intent"] = str(plan.get("intent") or "CLARIFY")
    parameters = plan.get("parameters")
    if isinstance(parameters, Mapping) and "simulated" in parameters:
        safe_payload["copilot_simulated"] = parameters["simulated"]
    return _with_spoken_reply({
        "payload": safe_payload,
        "user": None,
        "behavior_anomaly": False,
        "copilot_intent": str(plan.get("intent") or "CLARIFY"),
        **result,
    })


def _severity(risk_score: float) -> str:
    if risk_score >= 90.0:
        return SecurityFinding.Severity.CRITICAL
    if risk_score >= 70.0:
        return SecurityFinding.Severity.HIGH
    if risk_score >= 35.0:
        return SecurityFinding.Severity.MEDIUM
    return SecurityFinding.Severity.LOW


async def persist_result_node(state: IAMState) -> IAMState:
    event_type = state["event_type"]
    payload = state["payload"]
    user = state.get("user")
    decision = state["decision"]
    risk_score = float(state["risk_score"])
    attack_detected = bool(state["attack_detected"])
    attack_type = state.get("attack_type")
    diagnosis = state["ai_diagnosis"]
    remediation = state.get("remediation")
    source_ip = _source_ip(payload)

    telemetry = await TelemetryLog.objects.acreate(
        user=user,
        event_type=event_type,
        payload=_safe_payload(payload),
        source_ip=source_ip,
        user_agent=_user_agent(payload),
        risk_score=risk_score,
        decision=decision,
        attack_detected=attack_detected,
    )

    finding: SecurityFinding | None = None
    if attack_detected or state.get("behavior_anomaly") or decision != "ALLOW":
        finding = await SecurityFinding.objects.acreate(
            user=user,
            telemetry_log=telemetry,
            event_type=event_type,
            attack_type=(attack_type or "BEHAVIORAL_ANOMALY")[:100],
            severity=_severity(risk_score),
            risk_score=risk_score,
            ai_diagnosis=diagnosis,
            remediation=remediation,
            source_ip=source_ip,
            alert_dispatched=False,
        )

    if user is not None:
        update_fields: list[str] = []
        if float(user.risk_score) != risk_score:
            user.risk_score = risk_score
            update_fields.append("risk_score")
        if decision == "BLOCK_AND_REVOKE" and user.is_active:
            # El modelo real no tiene ActiveSession: desactivar User revoca su acceso.
            user.is_active = False
            update_fields.append("is_active")
        if update_fields:
            await user.asave(update_fields=update_fields)

    alert_dispatched = False
    if finding is not None:
        alert_dispatched = await notify_developers_attack(
            attack_type or "BEHAVIORAL_ANOMALY",
            diagnosis,
            {
                "event_type": event_type,
                "decision": decision,
                "risk_score": risk_score,
                "behavior_distance": state.get("behavior_distance"),
                "remediation": remediation,
                "telemetry_log_id": telemetry.pk,
                "finding_id": finding.pk,
                "payload": _safe_payload(payload),
            },
        )
        if alert_dispatched:
            finding.alert_dispatched = True
            await finding.asave(update_fields=["alert_dispatched"])

    return {
        "alert_dispatched": alert_dispatched,
        "spoken_reply": str(
            state.get("spoken_reply")
            or build_spoken_reply(
                decision=decision,
                risk_score=risk_score,
                attack_detected=attack_detected,
                attack_type=attack_type,
                remediation=remediation,
            )
        ),
    }


__all__ = [
    "BEHAVIOR_DISTANCE_THRESHOLD",
    "IAMState",
    "ad_audit_node",
    "api_audit_node",
    "chat_copilot_node",
    "cloud_audit_node",
    "code_audit_node",
    "fast_login_node",
    "honeypot_context_node",
    "linux_audit_node",
    "llm_analysis_node",
    "login_context_node",
    "persist_result_node",
    "url_audit_node",
]
