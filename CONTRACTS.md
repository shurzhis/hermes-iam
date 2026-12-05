# Contratos de Integración (NO MODIFICAR FIRMAS NI LLAVES)

## 1. Contrato Interno: `backend/iam/` -> `backend/hermes_engine/graph.py`
`backend/hermes_engine/graph.py` DEBE exportar esta función asíncrona exacta:

```python
async def evaluate_iam_event(
    event_type: str,  # "LOGIN" | "HONEYPOT" | "CODE_AUDIT" | "AWS_AUDIT" | "CLOUD_AUDIT" | "LINUX_AUDIT"
    payload: dict,
) -> dict:
    """
    Retorna siempre:
    {
        "decision": "ALLOW" | "REQUIRE_MFA" | "BLOCK_AND_REVOKE",
        "risk_score": float,
        "attack_detected": bool,
        "attack_type": str | None,
        "ai_diagnosis": str,
        "remediation": str | None,
        "alert_dispatched": bool
    }
    """
