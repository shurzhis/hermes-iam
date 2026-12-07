"""Grafo LangGraph y contrato público de evaluación de eventos IAM."""

from __future__ import annotations

from typing import Any

from langgraph.graph import END, START, StateGraph

from hermes_engine.auditors.chat_copilot import build_spoken_reply
from hermes_engine.nodes import (
    IAMState,
    ad_audit_node,
    api_audit_node,
    chat_copilot_node,
    cloud_audit_node,
    code_audit_node,
    fast_login_node,
    honeypot_context_node,
    linux_audit_node,
    llm_analysis_node,
    login_context_node,
    persist_result_node,
    url_audit_node,
)

_SUPPORTED_EVENTS = {
    "LOGIN",
    "HONEYPOT",
    "CODE_AUDIT",
    "API_AUDIT",
    "CLOUD_AUDIT",
    "LINUX_AUDIT",
    "AD_AUDIT",
    "URL_AUDIT",
    "CHAT_COPILOT",
}
_EVENT_ALIASES = {
    "AUDIT_AD": "AD_AUDIT",
    "ACTIVE_DIRECTORY": "AD_AUDIT",
    "ACTIVE_DIRECTORY_AUDIT": "AD_AUDIT",
    "AUDIT_API": "API_AUDIT",
    "API_ENDPOINT_AUDIT": "API_AUDIT",
    "ENDPOINT_AUDIT": "API_AUDIT",
    "AUDIT_CODE": "CODE_AUDIT",
    "AUDIT_URL": "URL_AUDIT",
    "URL": "URL_AUDIT",
    "COPILOT": "CHAT_COPILOT",
    "CHAT": "CHAT_COPILOT",
}


def _route_event(state: IAMState) -> str:
    if state["event_type"] == "LOGIN":
        return "login"
    if state["event_type"] == "HONEYPOT":
        return "honeypot"
    if state["event_type"] == "API_AUDIT":
        return "api_audit"
    if state["event_type"] == "CLOUD_AUDIT":
        return "cloud_audit"
    if state["event_type"] == "LINUX_AUDIT":
        return "linux_audit"
    if state["event_type"] == "AD_AUDIT":
        return "ad_audit"
    if state["event_type"] == "URL_AUDIT":
        return "url_audit"
    if state["event_type"] == "CHAT_COPILOT":
        return "chat_copilot"
    return "code_audit"


def _route_login(state: IAMState) -> str:
    return "fast" if state.get("fast_path") else "llm"


def _build_graph():
    builder = StateGraph(IAMState)
    builder.add_node("login_context", login_context_node)
    builder.add_node("honeypot_context", honeypot_context_node)
    builder.add_node("code_audit", code_audit_node)
    builder.add_node("api_audit", api_audit_node)
    builder.add_node("cloud_audit", cloud_audit_node)
    builder.add_node("linux_audit", linux_audit_node)
    builder.add_node("ad_audit", ad_audit_node)
    builder.add_node("url_audit", url_audit_node)
    builder.add_node("chat_copilot", chat_copilot_node)
    builder.add_node("fast_login", fast_login_node)
    builder.add_node("llm_analysis", llm_analysis_node)
    builder.add_node("persist_result", persist_result_node)

    builder.add_conditional_edges(
        START,
        _route_event,
        {
            "login": "login_context",
            "honeypot": "honeypot_context",
            "code_audit": "code_audit",
            "api_audit": "api_audit",
            "cloud_audit": "cloud_audit",
            "linux_audit": "linux_audit",
            "ad_audit": "ad_audit",
            "url_audit": "url_audit",
            "chat_copilot": "chat_copilot",
        },
    )
    builder.add_conditional_edges(
        "login_context",
        _route_login,
        {"fast": "fast_login", "llm": "llm_analysis"},
    )
    builder.add_edge("honeypot_context", "llm_analysis")
    builder.add_edge("code_audit", "persist_result")
    builder.add_edge("api_audit", "persist_result")
    builder.add_edge("cloud_audit", "persist_result")
    builder.add_edge("linux_audit", "persist_result")
    builder.add_edge("ad_audit", "persist_result")
    builder.add_edge("url_audit", "persist_result")
    builder.add_edge("chat_copilot", "persist_result")
    builder.add_edge("fast_login", "persist_result")
    builder.add_edge("llm_analysis", "persist_result")
    builder.add_edge("persist_result", END)
    return builder.compile()


iam_graph = _build_graph()


def _unsupported_event_result(event_type: str) -> dict[str, Any]:
    remediation = "No ejecutar acciones automáticas hasta habilitar el flujo de auditoría."
    return {
        "decision": "REQUIRE_MFA",
        "risk_score": 50.0,
        "attack_detected": False,
        "attack_type": None,
        "ai_diagnosis": f"El flujo {event_type} todavía no está implementado.",
        "remediation": remediation,
        "alert_dispatched": False,
        "spoken_reply": build_spoken_reply(
            decision="REQUIRE_MFA",
            risk_score=50.0,
            remediation=remediation,
        ),
    }


async def evaluate_iam_event(
    event_type: str,
    payload: dict,
) -> dict:
    """Devuelve las siete claves del contrato IAM más ``spoken_reply``."""
    requested_event = event_type.strip().upper()
    normalized_event = _EVENT_ALIASES.get(requested_event, requested_event)
    if normalized_event not in _SUPPORTED_EVENTS:
        return _unsupported_event_result(normalized_event)

    result = await iam_graph.ainvoke(
        {"event_type": normalized_event, "payload": dict(payload)}
    )
    return {
        "decision": result["decision"],
        "risk_score": float(result["risk_score"]),
        "attack_detected": bool(result["attack_detected"]),
        "attack_type": result.get("attack_type"),
        "ai_diagnosis": result["ai_diagnosis"],
        "remediation": result.get("remediation"),
        "alert_dispatched": bool(result.get("alert_dispatched", False)),
        "spoken_reply": str(
            result.get("spoken_reply")
            or build_spoken_reply(
                decision=result["decision"],
                risk_score=result["risk_score"],
                attack_detected=bool(result["attack_detected"]),
                attack_type=result.get("attack_type"),
                remediation=result.get("remediation"),
            )
        ),
    }


__all__ = ["evaluate_iam_event", "iam_graph"]
