"""Standalone MCP v2 Server (`mcp>=2.2.0`) over Streamable HTTP.

Isolated in `./.venv-mcp` (Python 3.12, `pydantic>=2.12`) so CrewAI `1.14.2`
in `./venv` keeps its `mcp~=1.26.0` and `pydantic~=2.11.9` pins intact.

Error Handling Contract (`AGENTS.md`):
- Raise `ToolError` (from `mcp.server.mcpserver.exceptions`) for model-recoverable
  errors (missing doc, invalid clause ID, path traversal, unknown domain).
- Never return error strings with `isError=False`.
- Let unexpected bugs bubble so the MCP v2 SDK redacts them to
  `"Error executing tool <name>"` without leaking internal paths or secrets.

Transport Security Note:
- Local dev binds strictly to `127.0.0.1:8001` with DNS rebinding protection.
- For non-localhost / reverse-proxy / container deployments, configure
  `TransportSecuritySettings(allowed_hosts=[...], allowed_origins=[...])`
  explicitly (or pass `MCP_ALLOWED_HOSTS=api.example.com,127.0.0.1:8001`).

Observability Note:
- `openinference-instrumentation-mcp` only propagates W3C trace context
  (`traceparent`) and emits NO spans on its own. When `PHOENIX_COLLECTOR_ENDPOINT`
  is set and `opentelemetry-sdk` is installed in `.venv-mcp`, this server emits
  optional lightweight `mcp.tool.<name>` spans directly via OTLP/HTTP.
"""

from __future__ import annotations

import inspect
import os
from contextlib import nullcontext
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

try:
    from mcp.server.transport_security import TransportSecuritySettings
except ImportError:  # pragma: no cover - defensive guard for future module moves
    TransportSecuritySettings = None  # type: ignore[assignment,misc]

from mcp_server.rules import InvalidDomainError, evaluate_policy_rules
from mcp_server.store import (
    ClauseNotFoundError,
    DocumentNotFoundError,
    DocumentStore,
    InvalidDocumentIdError,
)

# NOTE: Do NOT pass `stateless_http=True` to the MCPServer constructor in mcp 2.x;
# it belongs on `mcp.run(transport="streamable-http", stateless_http=True, json_response=True)`
# or `mcp.streamable_http_app(...)`.
mcp = MCPServer("harborport-audit-mcp")
store = DocumentStore()


# Protocol lifecycle spans emitted automatically by mcp 2.4.0's built-in
# `mcp/shared/_otel.py` tracer that create noisy root spans in Arize Phoenix.
_IGNORED_SPAN_NAMES: frozenset[str] = frozenset({"notifications/initialized"})


class _LifecycleNoiseFilterProcessor:
    """Thin wrapper around an OTel SpanProcessor dropping noisy lifecycle spans."""

    def __init__(self, wrapped: Any) -> None:
        self._wrapped = wrapped

    def on_start(self, span: Any, parent_context: Any = None) -> None:
        if getattr(span, "name", "") in _IGNORED_SPAN_NAMES:
            return
        self._wrapped.on_start(span, parent_context=parent_context)

    def on_end(self, span: Any) -> None:
        if getattr(span, "name", "") in _IGNORED_SPAN_NAMES:
            return
        self._wrapped.on_end(span)

    def shutdown(self) -> None:
        self._wrapped.shutdown()

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        return bool(self._wrapped.force_flush(timeout_millis))


def _init_optional_tracer() -> Any:
    """Initialize lightweight OTel tracer only when PHOENIX_COLLECTOR_ENDPOINT is set."""
    endpoint = os.getenv("PHOENIX_COLLECTOR_ENDPOINT", "").strip()
    if not endpoint:
        return None
    try:
        from opentelemetry import trace
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor

        provider = TracerProvider(
            resource=Resource.create({"service.name": "harborport-mcp-server"})
        )
        processor = _LifecycleNoiseFilterProcessor(
            BatchSpanProcessor(OTLPSpanExporter(endpoint=endpoint))
        )
        provider.add_span_processor(processor)
        trace.set_tracer_provider(provider)
        return trace.get_tracer("harborport.mcp_server")
    except Exception:
        # Optional telemetry must never break MCP tool execution.
        return None


_tracer = _init_optional_tracer()


def _tool_span(name: str, attrs: dict[str, Any] | None = None) -> Any:
    if _tracer is None:
        return nullcontext()
    return _tracer.start_as_current_span(f"mcp.tool.{name}", attributes=attrs or {})


@mcp.tool()
def list_documents() -> dict[str, Any]:
    """List all allowlisted audit documents available for clause lookup."""
    with _tool_span("list_documents"):
        docs = store.list_documents()
        return {"count": len(docs), "documents": docs}


@mcp.tool()
def get_document_sections(doc_id: str) -> dict[str, Any]:
    """Return the section outline and clause IDs (`SEC-N`) for a document."""
    with _tool_span("get_document_sections", {"mcp.doc_id": doc_id}):
        try:
            return store.get_document_sections(doc_id)
        except (InvalidDocumentIdError, DocumentNotFoundError) as exc:
            raise ToolError(str(exc)) from exc


@mcp.tool()
def get_clause(doc_id: str, clause_id: str) -> dict[str, Any]:
    """Retrieve the exact verbatim text of a single clause (`SEC-N`)."""
    with _tool_span("get_clause", {"mcp.doc_id": doc_id, "mcp.clause_id": clause_id}):
        try:
            return store.get_clause(doc_id, clause_id)
        except (InvalidDocumentIdError, DocumentNotFoundError, ClauseNotFoundError) as exc:
            raise ToolError(str(exc)) from exc


@mcp.tool()
def verify_citation(doc_id: str, clause_id: str, quoted_excerpt: str) -> dict[str, Any]:
    """Deterministically verify whether `quoted_excerpt` is grounded in `clause_id`."""
    with _tool_span(
        "verify_citation",
        {"mcp.doc_id": doc_id, "mcp.clause_id": clause_id},
    ):
        try:
            return store.verify_citation(doc_id, clause_id, quoted_excerpt)
        except (
            InvalidDocumentIdError,
            DocumentNotFoundError,
            ClauseNotFoundError,
            ValueError,
        ) as exc:
            raise ToolError(str(exc)) from exc


@mcp.tool()
def check_policy_rules(
    doc_id: str,
    domain: str = "procurement",
    amount_aed: float | None = None,
    retention_years: int | None = None,
    has_segregation_of_duties: bool | None = None,
    has_audit_trail: bool | None = None,
) -> dict[str, Any]:
    """Evaluate deterministic SOX/COSO and HarborPort Logistics rules on a document."""
    with _tool_span(
        "check_policy_rules",
        {"mcp.doc_id": doc_id, "mcp.domain": domain},
    ):
        try:
            doc = store.get_document(doc_id)
            result = evaluate_policy_rules(
                doc_text=doc["raw_text"],
                domain=domain,
                amount_aed=amount_aed,
                retention_years=retention_years,
                has_segregation_of_duties=has_segregation_of_duties,
                has_audit_trail=has_audit_trail,
            )
            result["doc_id"] = doc["doc_id"]
            result["title"] = doc["title"]
            return result
        except (
            InvalidDocumentIdError,
            DocumentNotFoundError,
            InvalidDomainError,
            ValueError,
        ) as exc:
            raise ToolError(str(exc)) from exc


def build_transport_security(host: str, port: int) -> Any:
    """Build DNS-rebinding-safe TransportSecuritySettings.

    For non-localhost deployments (Docker, Kubernetes, reverse proxies), set
    `MCP_ALLOWED_HOSTS` (comma-separated) to include the external hostname(s).
    """
    if TransportSecuritySettings is None:
        return None
    env_hosts = os.getenv("MCP_ALLOWED_HOSTS", "").strip()
    if env_hosts:
        allowed_hosts = [h.strip() for h in env_hosts.split(",") if h.strip()]
    else:
        allowed_hosts = [f"127.0.0.1:{port}", f"localhost:{port}"]
        host_entry = f"{host}:{port}"
        if host_entry not in allowed_hosts:
            allowed_hosts.append(host_entry)
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=allowed_hosts,
    )


def main() -> None:
    host = os.getenv("MCP_HOST", "127.0.0.1")
    port = int(os.getenv("MCP_PORT", "8001"))
    transport_security = build_transport_security(host, port)

    run_params = inspect.signature(mcp.run).parameters
    kwargs: dict[str, Any] = {"transport": "streamable-http"}
    if "host" in run_params:
        kwargs["host"] = host
    if "port" in run_params:
        kwargs["port"] = port
    if "stateless_http" in run_params:
        kwargs["stateless_http"] = True
    if "json_response" in run_params:
        kwargs["json_response"] = True
    if "transport_security" in run_params and transport_security is not None:
        kwargs["transport_security"] = transport_security

    # If mcp.run handles host/port/stateless_http directly, call it; otherwise mount via uvicorn.
    if "host" in run_params and "port" in run_params:
        mcp.run(**kwargs)
        return

    import uvicorn

    app_params = inspect.signature(mcp.streamable_http_app).parameters
    app_kwargs: dict[str, Any] = {}
    if "stateless_http" in app_params:
        app_kwargs["stateless_http"] = True
    if "json_response" in app_params:
        app_kwargs["json_response"] = True
    if "transport_security" in app_params and transport_security is not None:
        app_kwargs["transport_security"] = transport_security
    uvicorn.run(mcp.streamable_http_app(**app_kwargs), host=host, port=port)


if __name__ == "__main__":
    main()
