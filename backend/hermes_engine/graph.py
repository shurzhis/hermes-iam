"""Grafo LangGraph y contrato público de evaluación de eventos IAM."""

from __future__ import annotations

from typing import Any

from langgraph.graph import END, START, StateGraph

from hermes_engine.nodes import (
    IAMState,
    fast_login_node,
    honeypot_context_node,
    llm_analysis_node,
    login_context_node,
    persist_result_node,
)

_SUPPORTED_EVENTS = {"LOGIN", "HONEYPOT"}


def _route_event(state: IAMState) -> str:
    return "login" if state["event_type"] == "LOGIN" else "honeypot"


def _route_login(state: IAMState) -> str:
    return "fast" if state.get("fast_path") else "llm"


def _build_graph():
    builder = StateGraph(IAMState)
    builder.add_node("login_context", login_context_node)
    builder.add_node("honeypot_context", honeypot_context_node)
    builder.add_node("fast_login", fast_login_node)
    builder.add_node("llm_analysis", llm_analysis_node)
    builder.add_node("persist_result", persist_result_node)

    builder.add_conditional_edges(
        START,
        _route_event,
        {"login": "login_context", "honeypot": "honeypot_context"},
    )
    builder.add_conditional_edges(
        "login_context",
        _route_login,
        {"fast": "fast_login", "llm": "llm_analysis"},
    )
    builder.add_edge("honeypot_context", "llm_analysis")
    builder.add_edge("fast_login", "persist_result")
    builder.add_edge("llm_analysis", "persist_result")
    builder.add_edge("persist_result", END)
    return builder.compile()


iam_graph = _build_graph()


def _unsupported_event_result(event_type: str) -> dict[str, Any]:
    return {
        "decision": "REQUIRE_MFA",
        "risk_score": 50.0,
        "attack_detected": False,
        "attack_type": None,
        "ai_diagnosis": f"El flujo {event_type} todavía no está implementado.",
        "remediation": "No ejecutar acciones automáticas hasta habilitar el flujo de auditoría.",
        "alert_dispatched": False,
    }


async def evaluate_iam_event(
    event_type: str,
    payload: dict,
) -> dict:
    """Evalúa LOGIN/HONEYPOT y devuelve exactamente el contrato IAM público."""
    normalized_event = event_type.strip().upper()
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
    }


__all__ = ["evaluate_iam_event", "iam_graph"]
