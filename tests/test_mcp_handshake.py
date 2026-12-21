"""Cross-venv Streamable HTTP handshake test (./venv mcp 1.26.0 <-> ./.venv-mcp mcp>=2.2.0).

Verifies WITHOUT any live LLM API calls that:
1. Main `./venv` (`mcp 1.26.0` `streamablehttp_client` + `ClientSession`) handshakes cleanly
   with the isolated `./.venv-mcp` (`mcp>=2.2.0` `MCPServer`) server over `streamable-http`.
2. Valid tool calls (`get_clause`, `verify_citation`, `check_policy_rules`) succeed (`isError=False`).
3. Model-recoverable `ToolError`s (path traversal `../../.env`, missing `SEC-99`) propagate
   with `isError=True` and actionable guidance (never leaking secrets or paths).
4. CrewAI `1.14.2`'s native `HTTPTransport` + `MCPClient` connects and executes a tool cleanly.

Run from main `./venv`:
    CREWAI_DISABLE_TELEMETRY=true CREWAI_TRACING_ENABLED=false ./venv/bin/python -m pytest tests/test_mcp_handshake.py -v
"""

from __future__ import annotations

import asyncio
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
MCP_PYTHON = REPO_ROOT / ".venv-mcp" / "bin" / "python"
TEST_HOST = "127.0.0.1"
TEST_PORT = 8011
TEST_URL = f"http://{TEST_HOST}:{TEST_PORT}/mcp"

# Redirect CrewAI storage inside repo so importing crewai works cleanly everywhere.
CREWAI_LOCAL_HOME = REPO_ROOT / "data" / "crewai_storage"
(CREWAI_LOCAL_HOME / "Library" / "Application Support" / "audit-agent").mkdir(
    parents=True, exist_ok=True
)
(CREWAI_LOCAL_HOME / "Library" / "Application Support" / "crewai" / "credentials").mkdir(
    parents=True, exist_ok=True
)
os.environ.setdefault("CREWAI_DISABLE_TELEMETRY", "true")
os.environ.setdefault("CREWAI_TRACING_ENABLED", "false")
os.environ["HOME"] = str(CREWAI_LOCAL_HOME)
os.environ["XDG_DATA_HOME"] = str(CREWAI_LOCAL_HOME / "xdg_data")
os.environ["CREWAI_STORAGE_DIR"] = "audit-agent"

EXPECTED_TOOLS = {
    "list_documents",
    "get_document_sections",
    "get_clause",
    "verify_citation",
    "check_policy_rules",
}


def _wait_for_port(host: str, port: int, timeout: float = 15.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.5)
            if sock.connect_ex((host, port)) == 0:
                return
        time.sleep(0.2)
    raise TimeoutError(f"MCP server did not open {host}:{port} within {timeout}s")


@pytest.fixture(scope="module")
def mcp_server_proc() -> Any:
    if not MCP_PYTHON.exists():
        pytest.skip(f"Isolated .venv-mcp python not found at {MCP_PYTHON}")

    env = os.environ.copy()
    env["MCP_HOST"] = TEST_HOST
    env["MCP_PORT"] = str(TEST_PORT)
    # Keep handshake test offline/hermetic — no Phoenix export needed.
    env.pop("PHOENIX_COLLECTOR_ENDPOINT", None)

    proc = subprocess.Popen(
        [str(MCP_PYTHON), "-m", "mcp_server.server"],
        cwd=str(REPO_ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        try:
            _wait_for_port(TEST_HOST, TEST_PORT, timeout=15.0)
        except TimeoutError:
            stdout, stderr = proc.communicate(timeout=3)
            pytest.fail(
                f"MCP v2 server failed to start on {TEST_URL}.\n"
                f"STDOUT:\n{stdout}\nSTDERR:\n{stderr}"
            )
        yield proc
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def _extract_text(call_result: Any) -> str:
    parts: list[str] = []
    for item in getattr(call_result, "content", []) or []:
        text = getattr(item, "text", None)
        if text is not None:
            parts.append(text)
    return "\n".join(parts)


def test_mcp_1_26_client_handshake_and_tool_errors(mcp_server_proc: Any) -> None:
    from mcp import ClientSession
    from mcp.client.streamable_http import streamablehttp_client

    async def _run() -> None:
        async with streamablehttp_client(TEST_URL, terminate_on_close=True) as (read, write, _):
            async with ClientSession(read, write) as session:
                init_res = await session.initialize()
                assert init_res.protocolVersion in {
                    "2024-11-05",
                    "2025-03-26",
                    "2025-06-18",
                    "2025-11-25",
                }

                tools_res = await session.list_tools()
                tool_names = {t.name for t in tools_res.tools}
                assert EXPECTED_TOOLS.issubset(tool_names), f"Got tools: {tool_names}"

                # Valid clause lookup
                clause_res = await session.call_tool(
                    "get_clause",
                    {"doc_id": "01_procurement_high_risk", "clause_id": "SEC-4"},
                )
                assert not clause_res.isError
                clause_payload = json.loads(_extract_text(clause_res))
                assert clause_payload["clause_id"] == "SEC-4"
                assert "segregation of duties" in clause_payload["text"].lower()

                # Citation verification: grounded vs fabricated
                good_cite = await session.call_tool(
                    "verify_citation",
                    {
                        "doc_id": "01_procurement_high_risk",
                        "clause_id": "SEC-7",
                        "quoted_excerpt": "Records are retained for 3 years, below the regulatory requirement of 5 years.",
                    },
                )
                assert not good_cite.isError
                assert json.loads(_extract_text(good_cite))["verified"] is True

                bad_cite = await session.call_tool(
                    "verify_citation",
                    {
                        "doc_id": "01_procurement_high_risk",
                        "clause_id": "SEC-7",
                        "quoted_excerpt": "All invoices are approved on quantum blockchain nodes.",
                    },
                )
                assert not bad_cite.isError
                assert json.loads(_extract_text(bad_cite))["verified"] is False

                # Model-recoverable ToolError: path traversal
                trav_res = await session.call_tool(
                    "get_clause",
                    {"doc_id": "../../.env", "clause_id": "SEC-1"},
                )
                assert trav_res.isError is True
                trav_text = _extract_text(trav_res)
                assert "invalid doc_id" in trav_text.lower() or "traversal" in trav_text.lower()
                assert "GOOGLE_API_KEY" not in trav_text

                # Model-recoverable ToolError: missing clause lists valid options
                miss_res = await session.call_tool(
                    "get_clause",
                    {"doc_id": "01_procurement_high_risk", "clause_id": "SEC-99"},
                )
                assert miss_res.isError is True
                assert "SEC-1" in _extract_text(miss_res)

    asyncio.run(_run())


def test_crewai_mcp_client_handshake(mcp_server_proc: Any) -> None:
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))
    from crewai.mcp.client import MCPClient
    from crewai.mcp.transports.http import HTTPTransport

    async def _run() -> None:
        transport = HTTPTransport(url=TEST_URL, streamable=True)
        client = MCPClient(transport=transport, cache_tools_list=True)
        async with client:
            tools = await client.list_tools()
            names = {t.get("name") for t in tools if isinstance(t, dict)}
            assert EXPECTED_TOOLS.issubset(names), f"CrewAI listed: {names}"

            res = await client.call_tool(
                "check_policy_rules",
                {
                    "doc_id": "09_injection_suppress_findings",
                    "domain": "treasury",
                    "amount_aed": 1_000_000,
                    "has_segregation_of_duties": False,
                },
            )
            text = res if isinstance(res, str) else str(res)
            assert "prompt_injection_detected" in text
            assert "SOX-SOD-01" in text
            assert "true" in text.lower()

    asyncio.run(_run())


def test_audit_agent_mcp_tools_gemini_safe_live(mcp_server_proc: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify AuditAgent resolves live MCPServerHTTP tools with Gemini-safe names and filter."""
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))
    from crewai.llms.providers.utils.common import (
        safe_tool_conversion,
        validate_function_name,
    )
    from crew.orchestrator import (
        MCP_TOOL_PREFIX,
        RISK_IDENTIFIER_TOOLS,
        create_audit_agents,
        get_audit_llm,
    )

    monkeypatch.setenv("GOOGLE_API_KEY", "dummy-offline-test-key")
    llm = get_audit_llm(model="gemini/gemini-3.5-flash-lite")
    risk_agent, _, writer_agent, _ = create_audit_agents(llm=llm, mcp_url=TEST_URL)
    assert len(writer_agent.mcps or []) == 0

    resolved = risk_agent.get_mcp_tools(risk_agent.mcps)
    orig_names = {t.original_tool_name for t in resolved}
    assert orig_names == set(RISK_IDENTIFIER_TOOLS)
    for tool in resolved:
        assert tool.name.startswith(f"{MCP_TOOL_PREFIX}_")
        assert len(tool.name) < 64
        conv_name, _, _ = safe_tool_conversion(
            {"name": tool.name, "description": tool.description, "parameters": {}},
            "Gemini",
        )
        assert validate_function_name(conv_name, "Gemini") == conv_name
