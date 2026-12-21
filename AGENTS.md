# AGENTS.md — AI Audit Risk Analyzer (v2-prod)

## Ground Rules
- Stay strictly inside `/Users/vik2/Desktop/Projects/audit-agent`. Never read or write files outside this workspace.
- Do NOT overwrite existing working pipelines without a diff plan reviewed first.
- Use plain Python `venv` + `pip` (`./venv/bin/python -m pip`). Do NOT assume `uv` is installed.
- Keep local runtime lightweight (8GB RAM target): no local ClickHouse/Postgres/Redis stacks; run Arize Phoenix via a separate `~/.phoenix-venv` (`phoenix serve`, SQLite default) on `http://localhost:6006`.
- Never hardcode or print secrets/API keys (`.env` is gitignored). Use `.env.example` and synthetic audit fixtures only.

## Technical Standards & Dependency Rules (Dec 2026)
- **CrewAI vs. MCP v2 isolation:** Main `venv` runs `crewai 1.14.2` with `pydantic 2.11.10` and `mcp 1.x` (`<2`). Do NOT upgrade `mcp` to `2.x` inside the main `venv` — CrewAI pins `mcp<2` and `mcp 2.x` requires `pydantic>=2.12`. Put the standalone MCP v2 server inside its own `.venv-mcp` (Python 3.12) using `from mcp.server.mcpserver import MCPServer` (no legacy `FastMCP`) and `transport="streamable-http"`.
- **MCP Error Handling (v2 server):** Raise `ToolError` (from `mcp.server.mcpserver.exceptions`) for model-recoverable errors (missing doc, invalid clause ID, policy block). Do NOT return error strings with `is_error=False`. Reserve `MCPError` (from `mcp`) strictly for fatal protocol errors; let unexpected bugs bubble so the SDK redacts them to `"Error executing tool <name>"` on the client.
- **Google GenAI SDK:** `google-generativeai` (0.8.6) reached end-of-life Nov 30, 2025. Target `google-genai` (or verify whether `agents.py` uses LangChain `ChatGoogleGenerativeAI`, native `gemini/`, OpenAI, or Anthropic before changing LLM setup).
- **OpenTelemetry / OpenInference:** Set `CREWAI_DISABLE_TELEMETRY=true` (do NOT set `OTEL_SDK_DISABLED=true`, which disables the entire OTel SDK and breaks Phoenix export). Pair `openinference-instrumentation-crewai` + `openinference-instrumentation-mcp` + ONLY the single LLM instrumentor matching the real runtime provider (`openinference-instrumentation-google-genai`, `langchain`, `openai`, or `anthropic`) so tokens aren't double-counted. Install a current release of `openinference-instrumentation-google-genai` (post-March 2026 fix for CrewAI `Content` system messages).
- **Outputs & Safety:** Enforce Pydantic schemas on all agent outputs, hard-cap tool-call/retry loops, and include a `requires_human_review: bool` gate before emitting high-risk/critical audit flags.
- **Docs-as-you-go:** Track key tradeoffs and failure modes so `docs/study/` can explain every line of code for interview prep.
