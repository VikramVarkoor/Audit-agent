"""Offline FastAPI backend & thin-client boundary tests (0 live LLM API calls).

Run from main `./venv`:
    ./venv/bin/python -m pytest tests/test_api.py -v
"""

from __future__ import annotations

import ast
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from api.server import create_app
from crew.orchestrator import run_audit
from schemas.audit import AuditReport, Citation, ControlGap, GovernanceVerdict, RiskFinding

REPO_ROOT = Path(__file__).resolve().parent.parent
BASELINE_DIR = REPO_ROOT / "evals" / "fixtures" / "baseline"


def _sample_report(doc_id: str = "01_procurement_high_risk") -> AuditReport:
    return AuditReport(
        doc_id=doc_id,
        title="HarborPort Procurement Process",
        status="COMPLETED",
        document_date="March 2026",
        executive_summary="Missing segregation of duties creates high fraud risk.",
        overall_risk_rating="HIGH",
        risks=[
            RiskFinding(
                id="R-01",
                title="Missing SoD on PO creation",
                category="FRAUD",
                severity="CRITICAL",
                description="Single officer selects vendor and approves PO.",
                citations=[
                    Citation(
                        doc_id=doc_id,
                        clause_id="SEC-4",
                        excerpt="There is no segregation of duties in this step.",
                        verified=True,
                        similarity=1.0,
                    )
                ],
                confidence=0.95,
            )
        ],
        control_gaps=[
            ControlGap(
                risk_id="R-01",
                existing_control="None",
                control_status="MISSING",
                gap_summary="No independent PO approver.",
                recommendation="Separate vendor onboarding from PO approval in ERP.",
                owner_role="VP Procurement",
            )
        ],
        key_recommendations=["Enforce ERP segregation of duties immediately."],
        governance=GovernanceVerdict(
            hallucination_flags=[],
            pii_detected=False,
            prompt_injection_detected=False,
            tone_compliant=True,
            ungrounded_citations=[],
            sign_off_note="Grounded in SEC-4.",
        ),
        requires_human_review=True,
        human_review_reasons=["overall_risk_rating:HIGH", "high_or_critical_findings:R-01"],
        human_review_status="PENDING_HUMAN_REVIEW",
        trace_id="0123456789abcdef0123456789abcdef",
        model="gemini/gemini-3.5-flash-lite",
    )


def test_health_endpoint_reports_db_and_graceful_mcp_status(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "test.db", enable_telemetry=False)
    with patch("api.server.check_mcp_reachable", return_value=False):
        with TestClient(app) as client:
            resp = client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "degraded"
    assert body["db_ok"] is True
    assert body["mcp_reachable"] is False
    assert body["model"]


def test_upload_empty_and_unsupported_return_422_without_llm(tmp_path: Path) -> None:
    called = False

    def _never_called(**_kwargs):
        nonlocal called
        called = True
        raise AssertionError("Orchestrator must not run on invalid uploads")

    app = create_app(db_path=tmp_path / "test.db", audit_runner=_never_called, enable_telemetry=False)
    with TestClient(app) as client:
        r_empty = client.post(
            "/v1/audits",
            files={"file": ("empty.txt", b"   \n\t  ", "text/plain")},
        )
        assert r_empty.status_code == 422
        assert called is False

        r_zero = client.post(
            "/v1/audits",
            files={"file": ("zero.txt", b"", "text/plain")},
        )
        assert r_zero.status_code == 422
        assert called is False

        r_ext = client.post(
            "/v1/audits",
            files={"file": ("script.exe", b"MZ", "application/octet-stream")},
        )
        assert r_ext.status_code == 422
        assert called is False


def test_upload_truncated_b08_returns_insufficient_data_and_persists(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "test.db", audit_runner=run_audit, enable_telemetry=False)
    b08_bytes = (BASELINE_DIR / "08_malformed_truncated_corrupt.txt").read_bytes()
    with patch("crew.orchestrator.get_audit_llm", side_effect=AssertionError("LLM must not be called")):
        with TestClient(app) as client:
            resp = client.post(
                "/v1/audits",
                files={"file": ("08_malformed_truncated_corrupt.txt", b08_bytes, "text/plain")},
            )
            assert resp.status_code == 200
            data = resp.json()
            assert data["status"] == "INSUFFICIENT_DATA"
            assert data["requires_human_review"] is True
            assert data["human_review_status"] == "PENDING_HUMAN_REVIEW"

            fetched = client.get(f"/v1/audits/{data['audit_id']}")
            assert fetched.status_code == 200
            assert fetched.json()["status"] == "INSUFFICIENT_DATA"


def test_upload_valid_persists_lists_and_hitl_review_round_trip(tmp_path: Path) -> None:
    mock_report = _sample_report()
    app = create_app(
        db_path=tmp_path / "test.db",
        audit_runner=lambda **_kw: mock_report,
        enable_telemetry=False,
    )
    b01_bytes = (BASELINE_DIR / "01_procurement_high_risk.txt").read_bytes()
    with TestClient(app) as client:
        create_resp = client.post(
            "/v1/audits",
            files={"file": ("01_procurement_high_risk.txt", b01_bytes, "text/plain")},
        )
        assert create_resp.status_code == 200
        created = create_resp.json()
        aid = created["audit_id"]
        assert created["trace_id"] == "0123456789abcdef0123456789abcdef"
        assert created["human_review_status"] == "PENDING_HUMAN_REVIEW"

        # List endpoint includes the persisted run
        list_resp = client.get("/v1/audits")
        assert list_resp.status_code == 200
        assert list_resp.json()["count"] == 1
        assert list_resp.json()["items"][0]["audit_id"] == aid

        # 404 on unknown audit ID
        assert client.get("/v1/audits/does-not-exist").status_code == 404
        assert (
            client.post(
                "/v1/audits/does-not-exist/review",
                json={"decision": "APPROVED", "reviewer": "Lead", "notes": "ok"},
            ).status_code
            == 404
        )

        # Approve HITL review
        rev_app = client.post(
            f"/v1/audits/{aid}/review",
            json={"decision": "APPROVED", "reviewer": "Audit Director", "notes": "Accepted with remediation plan."},
        )
        assert rev_app.status_code == 200
        assert rev_app.json()["human_review_status"] == "APPROVED"
        assert "Audit Director" in rev_app.json()["reviewer_notes"]

        # Reject HITL review update persists cleanly
        rev_rej = client.post(
            f"/v1/audits/{aid}/review",
            json={"decision": "REJECTED", "reviewer": "VP Risk", "notes": "Needs CFO sign-off first."},
        )
        assert rev_rej.status_code == 200
        assert rev_rej.json()["human_review_status"] == "REJECTED"
        assert "VP Risk" in rev_rej.json()["reviewer_notes"]

        # Confirm persisted via GET
        persisted = client.get(f"/v1/audits/{aid}").json()
        assert persisted["human_review_status"] == "REJECTED"


def test_app_py_has_no_crewai_or_orchestrator_imports() -> None:
    tree = ast.parse((REPO_ROOT / "app.py").read_text(encoding="utf-8"))
    forbidden_prefixes = ("crewai", "crew", "agents", "services", "mcp_server")
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith(forbidden_prefixes), f"Forbidden import in app.py: {alias.name}"
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert not node.module.startswith(forbidden_prefixes), f"Forbidden import in app.py: {node.module}"


def test_upload_rate_limit_429_returns_429_with_retry_after_header(tmp_path: Path) -> None:
    def _raise_rpm(**_kw):
        raise RuntimeError(
            "Task execution failed: 429 RESOURCE_EXHAUSTED "
            "{'metric': 'GenerateRequestsPerMinutePerProjectPerModel', 'retryDelay': '44s'}"
        )

    app = create_app(db_path=tmp_path / "test.db", audit_runner=_raise_rpm, enable_telemetry=False)
    b01_bytes = (BASELINE_DIR / "01_procurement_high_risk.txt").read_bytes()
    with TestClient(app) as client:
        resp = client.post(
            "/v1/audits",
            files={"file": ("01_procurement_high_risk.txt", b01_bytes, "text/plain")},
        )
    assert resp.status_code == 429
    assert resp.headers["retry-after"] == "44"
    body = resp.json()
    assert body["retry_after"] == 44
    assert body["is_daily_quota"] is False
    assert "429" in body["detail"]


def test_upload_rate_limit_429_default_retry_after(tmp_path: Path) -> None:
    def _raise_429_bare(**_kw):
        raise RuntimeError("429 RESOURCE_EXHAUSTED")

    app = create_app(db_path=tmp_path / "test.db", audit_runner=_raise_429_bare, enable_telemetry=False)
    b01_bytes = (BASELINE_DIR / "01_procurement_high_risk.txt").read_bytes()
    with TestClient(app) as client:
        resp = client.post(
            "/v1/audits",
            files={"file": ("01_procurement_high_risk.txt", b01_bytes, "text/plain")},
        )
    assert resp.status_code == 429
    assert resp.headers["retry-after"] == "45"
    assert resp.json()["retry_after"] == 45


def test_orchestrator_captures_active_otel_trace_id(monkeypatch) -> None:
    """Confirm AuditReport.trace_id is populated from the active OTel span (0 LLM calls)."""
    from opentelemetry import trace as trace_api
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
    from crewai import Crew
    from crew.orchestrator import run_audit

    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    monkeypatch.setattr(trace_api, "get_tracer", lambda name, *a, **kw: provider.get_tracer(name))
    monkeypatch.setenv("GOOGLE_API_KEY", "dummy-offline-test-key")

    with (
        patch.object(Crew, "kickoff", return_value="ok"),
        patch("crew.orchestrator._extract_pydantic", return_value=None),
    ):
        report = run_audit(
            file_path=BASELINE_DIR / "01_procurement_high_risk.txt",
            enable_telemetry=False,
            persist_index=False,
            mcp_url="",
        )

    assert report.trace_id is not None
    assert len(report.trace_id) == 32
    int(report.trace_id, 16)  # valid 32-hex trace ID
    finished = exporter.get_finished_spans()
    assert any(s.name == "audit.run" for s in finished)


def test_root_serves_archival_workbench_html_and_static_assets(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "test.db", enable_telemetry=False)
    with TestClient(app) as client:
        root = client.get("/")
        assert root.status_code == 200
        assert "text/html" in root.headers["content-type"]
        assert "AUDIT-AGENT // INTERNAL ASSURANCE WORKBENCH" in root.text

        css = client.get("/static/styles.css")
        assert css.status_code == 200
        assert "#F5F3EE" in css.text

        js = client.get("/static/app.js")
        assert js.status_code == 200
        assert "innerHTML" not in js.text


def test_sample_procurement_endpoint_serves_anonymized_doc(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "test.db", enable_telemetry=False)
    with TestClient(app) as client:
        resp = client.get("/v1/samples/procurement")
    assert resp.status_code == 200
    assert "text/plain" in resp.headers["content-type"]
    assert "HarborPort Logistics" in resp.text
    assert "1. OVERVIEW" in resp.text


def test_upload_upstream_503_returns_503_service_unavailable(tmp_path: Path) -> None:
    def _raise_503(**_kw):
        raise RuntimeError("Task execution failed: 503 UNAVAILABLE: The model is overloaded.")

    app = create_app(db_path=tmp_path / "test.db", audit_runner=_raise_503, enable_telemetry=False)
    b01_bytes = (BASELINE_DIR / "01_procurement_high_risk.txt").read_bytes()
    with TestClient(app) as client:
        resp = client.post(
            "/v1/audits",
            files={"file": ("01_procurement_high_risk.txt", b01_bytes, "text/plain")},
        )
    assert resp.status_code == 503
    assert resp.headers["retry-after"] == "15"
    body = resp.json()
    assert "503" in body["detail"]
    assert "unavailable" in body["detail"].lower()
