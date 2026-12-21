# 01 — Architecture & Production Tradeoffs (`v1` → `v2-prod`)

## System Overview
The **AI Audit Risk Analyzer (`v2-prod`)** evaluates internal business process documents for **HarborPort Logistics** (synthetic enterprise dataset) and emits schema-validated, citation-grounded, governance-reviewed `AuditReport` records with deterministic human-in-the-loop (HITL) escalation.

```text
Streamlit Thin UI (:8501)  ──HTTP──▶  FastAPI (:8000)  ──▶  Ingestion + CrewAI (./venv)  ──▶  SQLite (WAL)
                                                              │                │
                                                              │                └──▶ Google Gemini (google-genai)
                                                              ▼ streamable-http + W3C traceparent
                                                       MCP v2 Server (.venv-mcp :8001)
```

## Key Engineering Tradeoffs
| Decision | Choice Made | Why (vs. Alternative) |
| --- | --- | --- |
| **UI / Backend boundary** | Thin HTTP-only Streamlit (`app.py`) calling FastAPI (`api/server.py`) | Enforced by an AST test (`test_app_py_has_no_crewai_or_orchestrator_imports`). Keeps UI lightweight and allows swapping Streamlit for React/Next.js without touching agent code. |
| **Persistence** | Stdlib `sqlite3` with WAL mode (`data/audit_runs.db`) | Zero external services — fits an 8GB RAM laptop while still staying thread-safe under FastAPI's sync threadpool via short-lived per-call connections and `busy_timeout=5000`. |
| **LLM SDK routing** | Native CrewAI `gemini/` routing backed by `google-genai 1.73.1` | Avoided EOL `google-generativeai 0.8.6` (Nov 30, 2025) and avoided unused LangChain/LiteLLM layers. Defaulted to free-tier `gemini/gemini-3.5-flash-lite` (`gemini-2.0-flash-lite` was shut down June 1, 2026). |
| **Agent execution caps** | `max_iter=6`, `max_retry_limit=2`, `max_execution_time=90`, `allow_delegation=False` | Prevents runaway tool loops, unbounded latency, and quota exhaustion on free-tier keys. |
| **Ingestion before LLM** | `pypdf` extraction + size/extension caps + `INSUFFICIENT_DATA` fast-fail | Fixed v1's binary PDF `UnicodeDecodeError` and eliminated wasted LLM calls on empty/truncated inputs (`B07`/`B08`). |

## Real Bugs Caught & Fixed During Migration
1. **PEP 563 vs. CrewAI `Task.guardrail` validator:** `from __future__ import annotations` turned `-> tuple[bool, Any]` into a string, causing CrewAI `1.14.2`'s `inspect.signature()` validator (without `eval_str=True`) to reject valid guardrail callbacks. Fixed by removing `from __future__ import annotations` in `crew/orchestrator.py`, using `typing.Tuple[bool, Any]`, and adding a zero-LLM `pytest` constructing real CrewAI `Agent` and `Task` objects.
2. **CrewAI IP-prefixed MCP tool names vs. Gemini validator:** CrewAI `1.14.2` has no server-name field on `MCPServerHTTP` and derives `127_0_0_1_8001_mcp_<tool>` from `http://127.0.0.1:8001/mcp`, which fails Gemini's `^[a-z_][a-z0-9_]*$` rule. Fixed cleanly via `AuditAgent.get_mcp_tools()` rewriting `tool.name` to `audit_mcp_<tool>` while preserving `original_tool_name` for MCP wire calls and keeping `create_static_tool_filter` intact.
3. **CrewAI macOS storage path quirk:** `CREWAI_STORAGE_DIR` is treated only as an `app_name` subfolder inside `~/Library/Application Support/` by `crewai/utilities/paths.py`, and `token_manager.py` also calls `os.path.expanduser("~/Library/Application Support")`. Redirecting `HOME`, `XDG_DATA_HOME`, and `CREWAI_STORAGE_DIR` inside `./data/crewai_storage` keeps local runs sandbox-friendly and workspace-scoped.
