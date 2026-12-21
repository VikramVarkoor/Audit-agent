"""OpenTelemetry + OpenInference instrumentation for Arize Phoenix.

Verified package compatibility (Dec 2026) in main `./venv`:
- `crewai 1.14.2`
- `opentelemetry-sdk 1.34.1`
- `openinference-instrumentation-crewai 1.1.34`
- `openinference-instrumentation-mcp 2.1.12`
- `openinference-instrumentation-google-genai 1.7.3`

Key verified behaviors:
1. **`CREWAI_TRACING_ENABLED=false` does NOT suppress OpenInference CrewAI spans:**
   Inspecting `crewai` shows `CREWAI_TRACING_ENABLED` only toggles CrewAI's internal
   SaaS `TraceCollectionListener` and 20s interactive prompt. `CrewAIInstrumentor`
   patches `Crew.kickoff`, `Task._execute_core`, `Agent.kickoff`, and `BaseTool.run`
   directly via `wrapt`.
2. **`openinference-instrumentation-mcp` emits NO spans on its own:**
   It wraps `mcp.client.streamable_http.streamable_http_client` (called under
   CrewAI's `streamablehttp_client`) solely to propagate W3C `traceparent` context.
   Server-side tool spans (`mcp.tool.*`) are emitted optionally by `mcp_server/server.py`
   when `PHOENIX_COLLECTOR_ENDPOINT` is set.
3. **Single LLM instrumentor (no token double-counting):**
   ONLY `GoogleGenAIInstrumentor` is registered because CrewAI routes `"gemini/..."`
   directly to native `google-genai`. Never register LangChain/LiteLLM/OpenAI/Anthropic
   instrumentors alongside it.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_PHOENIX_ENDPOINT = "http://localhost:6006/v1/traces"
_REPO_ROOT = Path(__file__).resolve().parent.parent


def _ensure_local_crewai_storage() -> None:
    """Redirect CrewAI storage inside the repo before CrewAIInstrumentor imports crewai."""
    local_home = _REPO_ROOT / "data" / "crewai_storage"
    (local_home / "Library" / "Application Support" / "audit-agent").mkdir(
        parents=True, exist_ok=True
    )
    (local_home / "Library" / "Application Support" / "crewai" / "credentials").mkdir(
        parents=True, exist_ok=True
    )
    if not os.environ.get("HOME", "").startswith(str(_REPO_ROOT)):
        os.environ["HOME"] = str(local_home)
    os.environ.setdefault("XDG_DATA_HOME", str(local_home / "xdg_data"))
    os.environ.setdefault("CREWAI_STORAGE_DIR", "audit-agent")


@dataclass
class TelemetryState:
    initialized: bool = False
    endpoint: str | None = None
    instrumentors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


_STATE = TelemetryState()


def get_telemetry_state() -> TelemetryState:
    return _STATE


def init_telemetry(
    *,
    endpoint: str | None = None,
    enable_exporter: bool = True,
    service_name: str = "harborport-audit-agent",
) -> TelemetryState:
    """Idempotently configure OTel + the 3 approved OpenInference instrumentors."""
    if _STATE.initialized:
        return _STATE

    # Disable CrewAI proprietary SaaS telemetry while keeping OTel SDK enabled.
    os.environ.setdefault("CREWAI_DISABLE_TELEMETRY", "true")
    os.environ.setdefault("CREWAI_TRACING_ENABLED", "false")
    _ensure_local_crewai_storage()

    warnings: list[str] = []
    if os.getenv("OTEL_SDK_DISABLED", "").lower() == "true":
        warnings.append(
            "OTEL_SDK_DISABLED=true is set — this disables the entire OTel SDK and breaks Phoenix export."
        )

    resolved_endpoint = (
        endpoint
        if endpoint is not None
        else os.getenv("PHOENIX_COLLECTOR_ENDPOINT", DEFAULT_PHOENIX_ENDPOINT)
    ).strip() or None

    from opentelemetry import trace as trace_api
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider

    provider = TracerProvider(resource=Resource.create({"service.name": service_name}))
    if enable_exporter and resolved_endpoint:
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
        from opentelemetry.sdk.trace.export import BatchSpanProcessor

        provider.add_span_processor(
            BatchSpanProcessor(OTLPSpanExporter(endpoint=resolved_endpoint))
        )

    # Set only if a real TracerProvider hasn't already been registered.
    current_provider = trace_api.get_tracer_provider()
    if type(current_provider).__name__ == "ProxyTracerProvider":
        trace_api.set_tracer_provider(provider)
    else:
        provider = current_provider  # type: ignore[assignment]

    instrumentors: list[str] = []

    # Exactly 3 instrumentors: CrewAI + MCP (context propagation only) + Google GenAI.
    from openinference.instrumentation.crewai import CrewAIInstrumentor
    from openinference.instrumentation.google_genai import GoogleGenAIInstrumentor
    from openinference.instrumentation.mcp import MCPInstrumentor

    for label, inst in (
        ("openinference-instrumentation-crewai", CrewAIInstrumentor()),
        ("openinference-instrumentation-mcp", MCPInstrumentor()),
        ("openinference-instrumentation-google-genai", GoogleGenAIInstrumentor()),
    ):
        try:
            if not getattr(inst, "is_instrumented_by_opentelemetry", False):
                inst.instrument(tracer_provider=provider)
            instrumentors.append(label)
        except Exception as exc:  # pragma: no cover - defensive guard
            warnings.append(f"Failed to initialize {label}: {exc}")

    _STATE.initialized = True
    _STATE.endpoint = resolved_endpoint if enable_exporter else None
    _STATE.instrumentors = instrumentors
    _STATE.warnings = warnings
    return _STATE


def get_current_trace_id() -> str | None:
    """Return active 32-hex OpenTelemetry trace ID, or None if no valid span."""
    try:
        from opentelemetry import trace as trace_api

        span = trace_api.get_current_span()
        ctx = span.get_span_context() if span else None
        if ctx and ctx.is_valid and ctx.trace_id:
            return f"{ctx.trace_id:032x}"
    except Exception:
        return None
    return None
