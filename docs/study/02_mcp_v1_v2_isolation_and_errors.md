# 02 — MCP v1/v2 Isolation, Transport Security & Error Contracts

## Why Dual Virtual Environments (`./venv` + `./.venv-mcp`)?
- Main `./venv` runs `crewai 1.14.2`, which pins **`mcp~=1.26.0`**, **`pydantic~=2.11.9`**, and **`opentelemetry-sdk~=1.34.0`**.
- Official MCP Python SDK v2 (`mcp>=2.2.0`) requires **`pydantic>=2.12.0`**, renamed `FastMCP` → `MCPServer`, and fixes server-side security issues (CVE-2026-59950 / CVE-2026-59951).
- Trying to upgrade `mcp` inside `./venv` breaks CrewAI's dependency resolver. Isolating the server in `./.venv-mcp` (`mcp 2.4.0`, `pydantic 2.14.4`) gives us a clean microservice boundary over `streamable-http` with zero resolver conflicts.

## Cross-Version `streamable-http` Handshake
- CrewAI `1.14.2` (`mcp 1.26.0`) uses `streamablehttp_client` and negotiates up to protocol version **`2025-11-25`**.
- MCP SDK `2.4.0` preserves backward-compatible `HANDSHAKE_PROTOCOL_VERSIONS` (`2024-11-05` → `2025-11-25`) alongside modern stateless revisions (`2026-07-28`), so the JSON-RPC `initialize` handshake negotiates cleanly across venvs — verified continuously in CI by `tests/test_mcp_handshake.py`.

## MCP v2 Server Configuration Rules
1. **Do NOT pass `stateless_http=True` to `MCPServer(...)` constructor.** In `mcp 2.x`, pass `stateless_http=True` and `json_response=True` on `mcp.run(transport="streamable-http", ...)` or `mcp.streamable_http_app(...)`.
2. **DNS rebinding protection:** Local dev binds strictly to `127.0.0.1:8001` with `TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_hosts=["127.0.0.1:8001", "localhost:8001"])`. For reverse proxies / containers, set `MCP_ALLOWED_HOSTS`.
3. **Least-privilege tool filtering:** `risk_identifier` gets `get_document_sections`, `get_clause`, `check_policy_rules`; `control_analyzer` gets `get_clause`, `check_policy_rules`; `governance_reviewer` gets `get_clause`, `verify_citation`; `report_writer` gets **zero** MCP tools.

## Error Handling Contract (`ToolError` vs. `UnexpectedToolError`)
- **Model-recoverable failures** (invalid `doc_id`, path traversal like `../../.env`, missing `clause_id`, unsupported policy domain): raise `ToolError` from `mcp.server.mcpserver.exceptions`. Over the wire, clients receive `isError: true` with actionable guidance (e.g., listing valid `SEC-N` clause IDs). Never return error strings with `isError=False`.
- **Unexpected crashes** (e.g., internal `RuntimeError("DB_CRASH secret /path/key.pem")`): never catch broad `Exception` inside tools. The MCP v2 SDK wraps them in `UnexpectedToolError("Error executing tool <name>")`, redacting internal paths and secrets before anything reaches the LLM.
- **In-process vs. wire test difference (`mcp 2.4.0`):** Calling `server.mcp.call_tool(...)` directly in Python raises `ToolError` / `UnexpectedToolError`; calling over `streamable-http` (`tests/test_mcp_handshake.py`) returns a `CallToolResult(isError=True)`.

## Path Traversal & Indexed Upload Safety
`mcp_server/store.py` validates every `doc_id` against `^[A-Za-z0-9][A-Za-z0-9_-]{0,79}$` AND enforces `candidate.resolve().is_relative_to(root.resolve())` across allowlisted roots (`data/indexed_docs/`, `evals/fixtures/baseline/`, `sample_docs/`). Metadata files like `manifest.json` are explicitly excluded.
