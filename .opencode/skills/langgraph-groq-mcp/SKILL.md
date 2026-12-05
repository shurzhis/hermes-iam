---
name: langgraph-groq-mcp
description: Grafo LangGraph con ChatOpenAI (OpenCode Go API) y herramientas MCP. Úsalo en backend/hermes_engine/.
---
1. En `behavior.py`, construye vectores L2 normalizados de `8` dimensiones (octetos IP, red local, Linux/browser/CLI y hora cíclica sin/cos) y consulta `CosineDistance` en `pgvector`. Si distancia < 0.15 y no es CLI, retorna `ALLOW` sin llamar al LLM.
2. Escala a `ChatOpenAI(base_url=os.getenv("LLM_BASE_URL", "https://opencode.ai/zen/go/v1"), api_key=os.getenv("LLM_API_KEY"), model=os.getenv("LLM_MODEL", "glm-5.3"))` ante anomalías (`REQUIRE_MFA` / `BLOCK_AND_REVOKE`), `HONEYPOT` o auditorías.
3. En `mcp_tools/notifier.py`, implementa `notify_developers_attack` con `httpx.AsyncClient` (`DEV_ALERT_WEBHOOK_URL`) y `asyncio.to_thread` + `smtplib` (`DEV_ALERT_EMAILS`) con cooldown en memoria de 60s.
