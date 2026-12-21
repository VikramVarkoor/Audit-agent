# 03 — Observability: OpenInference, OpenTelemetry & Arize Phoenix

## Lightweight Local Stack (8GB RAM Safe)
- No Docker, ClickHouse, Postgres, or Redis required locally.
- Run Arize Phoenix in its own `~/.phoenix-venv` (`phoenix serve`, SQLite default) at `http://localhost:6006`, receiving OTLP/HTTP traces on `http://localhost:6006/v1/traces`.
- Tested end-to-end with **Arize Phoenix v23.2.0** — the live `B01` smoke test produced a single unified `Crew_23535b8a-...kickoff` trace (`18.3s`, `OK`) with nested `audit_mcp_*` → `tools/call` → `mcp.tool.*` spans.

## Critical Env Flag Distinctions
| Env Var | Value | Why |
| --- | --- | --- |
| `CREWAI_DISABLE_TELEMETRY` | `"true"` | Disables CrewAI's proprietary SaaS telemetry while keeping the OpenTelemetry SDK active. |
| `OTEL_SDK_DISABLED` | **DO NOT SET** (`false`/unset) | Disables the *entire* OTel SDK and silently breaks Phoenix export. |
| `CREWAI_TRACING_ENABLED` | `"false"` | **Verified in `crewai 1.14.2` + `openinference-instrumentation-crewai 1.1.34`:** only suppresses CrewAI's SaaS `TraceCollectionListener` and its 20-second interactive prompt — does **NOT** suppress `CrewAIInstrumentor` spans (which wrap `Crew.kickoff`, `Task._execute_core`, `Agent.kickoff`, and `BaseTool.run` directly via `wrapt`). |

## Avoiding Token Double-Counting
Install **only three** OpenInference instrumentors in `./venv`:
1. `openinference-instrumentation-crewai` (`1.1.34`) — Crew, Agent, Task, and tool spans.
2. `openinference-instrumentation-mcp` (`2.1.12`) — **context propagation only!**
3. `openinference-instrumentation-google-genai` (`1.7.3`) — the **single** LLM instrumentor matching CrewAI's native `google-genai` provider (includes the post-March 2026 fix for CrewAI `Content` system messages).

**Never** install `openinference-instrumentation-langchain`, `litellm`, `openai`, or `anthropic` alongside it — overlapping LLM instrumentors double-count prompt/completion tokens.

## Two Subtle MCP Tracing Behaviors Discovered
1. **`openinference-instrumentation-mcp` emits NO spans on its own.** It wraps `mcp.client.streamable_http.streamable_http_client` solely to inject/extract W3C `traceparent` headers across processes. Server-side tool spans (`mcp.tool.*`) are emitted by `mcp_server/server.py` when `PHOENIX_COLLECTOR_ENDPOINT` is configured.
2. **Stray `notifications/initialized` root span (`kind: unknown`) in Phoenix:** `mcp 2.4.0` ships built-in OTel tracing in `mcp/shared/_otel.py` (tracer `"mcp-python-sdk"`), which automatically emits protocol lifecycle spans once a global `TracerProvider` is registered. `mcp_server/server.py` wraps `BatchSpanProcessor` with `_LifecycleNoiseFilterProcessor` to drop `"notifications/initialized"` while preserving `tools/call` and `mcp.tool.*` spans cleanly.

## Order-of-Initialization Catch
`CrewAIInstrumentor().instrument()` imports `crewai` internally. Calling `init_telemetry()` before redirecting CrewAI storage (`./data/crewai_storage`) causes `PermissionError` in sandboxed macOS environments, so `services/telemetry.py` runs `_ensure_local_crewai_storage()` before instrumenting.
