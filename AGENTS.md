# Arquitectura Global: Hermes-IAM

## Entorno y Stack
- OS: CachyOS (Arch Linux), shell Fish, Python 3.12 con `uv` en `backend/`.
- Backend: Django 5+, Django Ninja, PostgreSQL 16 + `pgvector` (`postgresql://hermes:hermes_secret@localhost:5433/iam_db`).
- IA / Seguridad: LangGraph + `ChatOpenAI` conectado a OpenCode Go API (`base_url=os.getenv("LLM_BASE_URL")`, `api_key=os.getenv("LLM_API_KEY")`, `model=os.getenv("LLM_MODEL")`), MCP, Semgrep offline, `boto3` (`AWS_ENDPOINT_URL`), `httpx`.
- Frontend: Vite + React + TypeScript en `frontend/`.

## Fronteras Estrictas de Escritura (Multi-Agente)
- **Agente Frontend (`frontend-dev`):** Solo escribe en `frontend/`. Prohibido tocar `backend/`.
- **Agente Backend (`backend-iam`):** Solo escribe en `backend/iam/` y `backend/core/`. Prohibido tocar `frontend/` o `backend/hermes_engine/`.
- **Agente IA (`hermes-ai`):** Solo escribe en `backend/hermes_engine/`. Prohibido tocar `frontend/` o `backend/iam/`.

## Reglas Globales de Ejecución
1. NUNCA ejecutes `runserver`, `uvicorn` ni `npm run dev` en primer plano. Valida con `uv run python manage.py check` o `npm run build`.
2. No ejecutes `uv add`; todas las dependencias ya están en `backend/pyproject.toml`.
3. En funciones `async def`, usa exclusivamente métodos asíncronos del ORM (`aget`, `acreate`, `aupdate`, `afilter`, `asave`, `acheck_password`).
