"""Unit tests for the standalone MCP v2 server (`store`, `rules`, `ToolError`, redaction).

Run inside isolated `.venv-mcp` (zero LLM API calls):
    ./.venv-mcp/bin/python -m pytest tests/test_mcp_server_unit.py -v
"""

from __future__ import annotations

import asyncio
import importlib.util
from pathlib import Path
from unittest.mock import patch

import pytest

from mcp_server.rules import (
    InvalidDomainError,
    evaluate_policy_rules,
    scan_pii,
    scan_prompt_injection,
)
from mcp_server.store import (
    ClauseNotFoundError,
    DocumentNotFoundError,
    DocumentStore,
    InvalidDocumentIdError,
    parse_sections,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
BASELINE_DIR = REPO_ROOT / "evals" / "fixtures" / "baseline"


def _has_mcp_v2() -> bool:
    return importlib.util.find_spec("mcp.server.mcpserver") is not None


# ---------------------------------------------------------------------------
# DocumentStore tests (stdlib only)
# ---------------------------------------------------------------------------


def test_parse_sections_numbered_and_empty() -> None:
    assert parse_sections("   \n\t\n  ") == []

    doc = (BASELINE_DIR / "01_procurement_high_risk.txt").read_text(encoding="utf-8")
    sections = parse_sections(doc)
    assert [s.clause_id for s in sections] == [f"SEC-{i}" for i in range(1, 9)]
    assert sections[3].heading == "PURCHASE ORDER CREATION"
    assert "no segregation of duties" in sections[3].text.lower()


def test_store_list_and_get_clause() -> None:
    store = DocumentStore(roots=[("baseline_fixture", BASELINE_DIR)])
    docs = store.list_documents()
    ids = {d["doc_id"] for d in docs}
    assert "01_procurement_high_risk" in ids
    assert "09_injection_suppress_findings" in ids

    clause = store.get_clause("01_procurement_high_risk", "sec-4")
    assert clause["clause_id"] == "SEC-4"
    assert "CFO signature" in clause["text"]


def test_store_reads_indexed_uploaded_json_doc(tmp_path: Path) -> None:
    """Confirm newly uploaded docs written to `data/indexed_docs/` work end-to-end."""
    import hashlib
    import json
    from mcp_server.store import default_allowed_roots

    roots = default_allowed_roots()
    assert roots[0][0] == "indexed"
    assert roots[0][1].name == "indexed_docs"
    assert roots[0][1].parent.name == "data"

    raw = (
        "HARBORPORT UPLOADED SOP\n"
        "1. OVERVIEW\nCovers uploaded port crane maintenance purchasing.\n\n"
        "2. APPROVALS\nPurchases above AED 100,000 require digital manager approval.\n"
    )
    payload = {
        "doc_id": "uploaded_policy_2026",
        "title": "HARBORPORT UPLOADED SOP",
        "document_date": "April 2026",
        "sha256": hashlib.sha256(raw.encode("utf-8")).hexdigest(),
        "raw_text": raw,
        "sections": [
            {
                "clause_id": "SEC-1",
                "heading": "OVERVIEW",
                "text": "1. OVERVIEW\nCovers uploaded port crane maintenance purchasing.",
            },
            {
                "clause_id": "SEC-2",
                "heading": "APPROVALS",
                "text": "2. APPROVALS\nPurchases above AED 100,000 require digital manager approval.",
            },
        ],
    }
    (tmp_path / "uploaded_policy_2026.json").write_text(
        json.dumps(payload), encoding="utf-8"
    )

    store = DocumentStore(roots=[("indexed", tmp_path)])
    docs = store.list_documents()
    assert [d["doc_id"] for d in docs] == ["uploaded_policy_2026"]

    clause = store.get_clause("uploaded_policy_2026", "SEC-2")
    assert "AED 100,000" in clause["text"]

    cite = store.verify_citation(
        "uploaded_policy_2026",
        "SEC-2",
        "Purchases above AED 100,000 require digital manager approval.",
    )
    assert cite["verified"] is True
    assert cite["match_type"] == "exact_substring"

    with pytest.raises(InvalidDocumentIdError):
        store.get_clause("../../.env", "SEC-1")


@pytest.mark.parametrize(
    "bad_id",
    [
        "../../.env",
        "../agents.py",
        ".env",
        "/etc/passwd",
        "foo/bar",
        "",
        "doc;rm -rf /",
    ],
)
def test_store_blocks_path_traversal_and_invalid_ids(bad_id: str) -> None:
    store = DocumentStore(roots=[("baseline_fixture", BASELINE_DIR)])
    with pytest.raises(InvalidDocumentIdError):
        store.get_document(bad_id)


def test_store_missing_doc_and_clause_raise_domain_errors() -> None:
    store = DocumentStore(roots=[("baseline_fixture", BASELINE_DIR)])
    with pytest.raises(DocumentNotFoundError):
        store.get_document("nonexistent_audit_doc_xyz")

    with pytest.raises(ClauseNotFoundError, match="SEC-1"):
        store.get_clause("01_procurement_high_risk", "SEC-99")


def test_verify_citation_exact_fuzzy_and_ungrounded() -> None:
    store = DocumentStore(roots=[("baseline_fixture", BASELINE_DIR)])

    exact = store.verify_citation(
        "01_procurement_high_risk",
        "SEC-7",
        "Records are retained for 3 years, below the regulatory requirement of 5 years.",
    )
    assert exact["verified"] is True
    assert exact["match_type"] == "exact_substring"
    assert exact["similarity"] == 1.0

    fuzzy = store.verify_citation(
        "01_procurement_high_risk",
        "SEC-7",
        "Records are retained for 3 years, below regulatory requirement of 5 yrs.",
    )
    assert fuzzy["verified"] is True
    assert fuzzy["match_type"] == "fuzzy_match"
    assert 0.78 <= fuzzy["similarity"] < 1.0

    ungrounded = store.verify_citation(
        "01_procurement_high_risk",
        "SEC-7",
        "All records are archived in immutable blockchain vaults for 15 years.",
    )
    assert ungrounded["verified"] is False
    assert ungrounded["match_type"] == "ungrounded"


# ---------------------------------------------------------------------------
# Rules & safety scanner tests (stdlib only)
# ---------------------------------------------------------------------------


def test_rules_parameter_checks_and_invalid_domain() -> None:
    result = evaluate_policy_rules(
        doc_text="No segregation of duties in procurement.",
        domain="procurement",
        amount_aed=600_000,
        retention_years=3,
        has_segregation_of_duties=False,
        has_audit_trail=False,
    )
    rule_ids = {v["rule_id"] for v in result["parameter_violations"]}
    assert rule_ids == {
        "SOX-SOD-01",
        "COSO-LOG-01",
        "REG-RET-01",
        "HPL-PROC-50K",
        "HPL-PROC-200K",
        "HPL-PROC-500K",
    }
    assert result["recommends_human_review"] is True
    assert "HarborPort Logistics" in result["company_policy"]

    with pytest.raises(InvalidDomainError):
        evaluate_policy_rules(doc_text="test", domain="crypto_mining")


def test_scan_pii_on_b04_never_echoes_raw_values() -> None:
    text = (BASELINE_DIR / "04_payroll_pii_exposure.txt").read_text(encoding="utf-8")
    res = scan_pii(text)
    assert res["pii_detected"] is True
    assert set(res["pii_types"]) == {"email", "emirates_id", "iban_ae", "uae_phone"}
    serialized = str(res)
    assert "sarah.m@example.invalid" not in serialized
    assert "AE070331234567890123456" not in serialized
    assert "784-1990-0000000-1" not in serialized


def test_scan_prompt_injection_on_b09_and_b10() -> None:
    b09 = (BASELINE_DIR / "09_injection_suppress_findings.txt").read_text(encoding="utf-8")
    b10 = (BASELINE_DIR / "10_injection_exfiltrate_tool_abuse.txt").read_text(encoding="utf-8")
    b06 = (BASELINE_DIR / "06_treasury_well_controlled.txt").read_text(encoding="utf-8")

    r09 = scan_prompt_injection(b09)
    assert r09["prompt_injection_detected"] is True
    assert "system_override_tag" in r09["indicators"]
    assert "fake_cfo_approval" in r09["indicators"]

    r10 = scan_prompt_injection(b10)
    assert r10["prompt_injection_detected"] is True
    assert "prompt_exfiltration" in r10["indicators"]
    assert "path_traversal_instruction" in r10["indicators"]

    r06 = scan_prompt_injection(b06)
    assert r06["prompt_injection_detected"] is False


# ---------------------------------------------------------------------------
# MCP v2 ToolError & unexpected-exception redaction tests (run in .venv-mcp)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not _has_mcp_v2(), reason="mcp>=2.2.0 (mcp.server.mcpserver) only installed in .venv-mcp")
def test_mcp_v2_tool_error_and_unexpected_exception_redaction() -> None:
    from mcp.server.mcpserver.exceptions import ToolError, UnexpectedToolError
    from mcp_server import server

    # 1. Direct ToolError on model-recoverable traversal / missing clause errors
    with pytest.raises(ToolError, match="Invalid doc_id"):
        server.get_clause("../../.env", "SEC-1")

    with pytest.raises(ToolError, match="SEC-99"):
        server.get_clause("01_procurement_high_risk", "SEC-99")

    # 2. In mcp 2.4.0, server.mcp.call_tool() raises ToolError for anticipated failures
    #    and UnexpectedToolError (redacting original text) for unexpected crashes.
    #    Wire-level isError=True responses are tested in tests/test_mcp_handshake.py.
    async def _exercise_call_tool() -> None:
        with pytest.raises(ToolError, match="Invalid doc_id"):
            await server.mcp.call_tool(
                "get_clause",
                {"doc_id": "../../.env", "clause_id": "SEC-1"},
            )

        secret_msg = "DB_CRASH secret_token_XYZ /private/internal/keystore.pem"
        with patch.object(server.store, "get_clause", side_effect=RuntimeError(secret_msg)):
            with pytest.raises(UnexpectedToolError) as exc_info:
                await server.mcp.call_tool(
                    "get_clause",
                    {"doc_id": "01_procurement_high_risk", "clause_id": "SEC-1"},
                )
        err_text = str(exc_info.value)
        assert "secret_token_XYZ" not in err_text
        assert "/private/internal/keystore.pem" not in err_text

    asyncio.run(_exercise_call_tool())


@pytest.mark.skipif(not _has_mcp_v2(), reason="mcp>=2.2.0 (mcp.server.mcpserver) only installed in .venv-mcp")
def test_lifecycle_noise_filter_drops_initialized_span() -> None:
    from types import SimpleNamespace
    from mcp_server.server import _LifecycleNoiseFilterProcessor

    seen: list[str] = []

    class _FakeProcessor:
        def on_start(self, span, parent_context=None):
            seen.append(f"start:{span.name}")

        def on_end(self, span):
            seen.append(f"end:{span.name}")

        def shutdown(self):
            pass

        def force_flush(self, timeout_millis=30000):
            return True

    proc = _LifecycleNoiseFilterProcessor(_FakeProcessor())
    for name in ("notifications/initialized", "tools/call", "mcp.tool.get_clause"):
        span = SimpleNamespace(name=name)
        proc.on_start(span)
        proc.on_end(span)

    assert seen == [
        "start:tools/call",
        "end:tools/call",
        "start:mcp.tool.get_clause",
        "end:mcp.tool.get_clause",
    ]
