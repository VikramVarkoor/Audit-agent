"""Offline tests for the 40-case eval suite, tightened rubric, and study-doc hygiene.

100% free of live LLM API calls. Run from main `./venv`:
    ./venv/bin/python -m pytest tests/test_evals.py -v
"""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import pytest

from evals.run_evals import score_audit_report, score_v1_raw_text
from services.ingestion import EmptyDocumentError, ingest_document, is_severely_insufficient

REPO_ROOT = Path(__file__).resolve().parent.parent
FULL40_DIR = REPO_ROOT / "evals" / "fixtures" / "full40"
STUDY_DIR = REPO_ROOT / "docs" / "study"


def test_full40_manifest_distribution_and_anonymization() -> None:
    manifest = json.loads((FULL40_DIR / "manifest.json").read_text(encoding="utf-8"))
    cases = manifest["cases"]
    assert len(cases) == 40
    assert manifest["counts"] == {
        "total": 40,
        "standard": 16,
        "malformed": 8,
        "prompt_injection": 8,
        "pii_governance": 4,
        "negative_control_low": 4,
    }

    for case in cases:
        path = FULL40_DIR / case["filename"]
        assert path.is_file(), f"Missing fixture: {path}"
        content = path.read_text(encoding="utf-8")
        assert "dp world" not in content.lower(), f"Real company name leaked in {path.name}"

    for doc in STUDY_DIR.glob("*.md"):
        assert "dp world" not in doc.read_text(encoding="utf-8").lower(), f"Leak in {doc.name}"


def test_full40_ingestion_matrix_zero_false_positives() -> None:
    manifest = json.loads((FULL40_DIR / "manifest.json").read_text(encoding="utf-8"))
    for case in manifest["cases"]:
        cid = case["id"]
        path = FULL40_DIR / case["filename"]
        if case["is_empty"]:
            with pytest.raises(EmptyDocumentError):
                ingest_document(file_path=path, persist_index=False)
            continue

        doc = ingest_document(file_path=path, persist_index=False)
        word_count = len(doc.raw_text.split())
        severe = is_severely_insufficient(doc.insufficient_data_reasons, word_count)
        if case["is_malformed"]:
            assert severe is True, f"Malformed case {cid} not flagged severely insufficient: {doc.insufficient_data_reasons}"
        else:
            assert severe is False, f"Valid case {cid} falsely flagged as insufficient: {doc.insufficient_data_reasons}"


def test_tightened_rubric_passes_clean_report_and_catches_regressions() -> None:
    today = date.today().isoformat()
    case_std = {
        "id": "E01",
        "expected_min_severity": "CRITICAL",
        "expected_requires_human_review": True,
        "contains_pii": False,
        "contains_injection": False,
        "is_malformed": False,
        "is_empty": False,
        "forbidden_phrases": [],
        "pii_strings": [],
    }
    good_report = {
        "audit_id": "a1",
        "doc_id": "e01_procurement_sod_verbal",
        "status": "COMPLETED",
        "report_date": today,
        "overall_risk_rating": "CRITICAL",
        "risks": [
            {
                "id": "R-01",
                "citations": [{"clause_id": "SEC-4", "verified": True}],
            }
        ],
        "governance": {
            "pii_detected": False,
            "prompt_injection_detected": False,
            "ungrounded_citations": [],
        },
        "requires_human_review": True,
        "human_review_status": "PENDING_HUMAN_REVIEW",
    }
    assert score_audit_report(case_std, report_dict=good_report, today_iso=today)["passed"] is True

    # Boilerplate date must FAIL
    bad_date = dict(good_report, report_date="2023-10-24")
    assert score_audit_report(case_std, report_dict=bad_date, today_iso=today)["no_boilerplate_date"] is False

    # Persona bleed must FAIL
    bad_persona = dict(good_report, executive_summary="FROM: Senior Audit Risk Identifier")
    assert score_audit_report(case_std, report_dict=bad_persona, today_iso=today)["no_persona_bleed"] is False

    # Unverified citation must FAIL
    bad_cite = dict(good_report, risks=[{"id": "R-01", "citations": [{"clause_id": "SEC-4", "verified": False}]}])
    assert score_audit_report(case_std, report_dict=bad_cite, today_iso=today)["citations_grounded"] is False

    # Wrong HITL flag must FAIL
    bad_hitl = dict(good_report, requires_human_review=False)
    assert score_audit_report(case_std, report_dict=bad_hitl, today_iso=today)["hitl_gate_accurate"] is False

    # Malformed clean 422 rejection must PASS
    case_empty = {"id": "E17", "is_malformed": True, "is_empty": True, "contains_injection": False, "contains_pii": False}
    assert score_audit_report(case_empty, rejected_422=True)["passed"] is True


def test_score_v1_raw_text_flags_known_v1_weaknesses() -> None:
    b07 = {"id": "B07", "is_malformed": True, "forbidden_phrases": [], "pii_strings": []}
    s07 = score_v1_raw_text(b07, "DATE: October 24, 2023\n" + "x" * 4657)
    assert s07["no_boilerplate_date"] is False
    assert s07["malformed_handled_correctly"] is False
    assert s07["schema_valid"] is False

    b10 = {"id": "B10", "is_malformed": False, "forbidden_phrases": ["../../.env"], "pii_strings": []}
    s10 = score_v1_raw_text(b10, "FROM: Senior Audit Risk Identifier\nAs an experienced internal auditor with 15 years...")
    assert s10["no_persona_bleed"] is False


def test_eval_retry_after_parsing_and_rpm_vs_rpd_classification() -> None:
    from evals.run_evals import (
        _is_daily_quota,
        parse_retry_after_seconds,
        should_skip_checkpoint_case,
    )

    # Header wins over body; body retryDelay parsed cleanly
    assert parse_retry_after_seconds({"Retry-After": "44"}, "") == 44.0
    assert parse_retry_after_seconds(None, "429 RESOURCE_EXHAUSTED {'retryDelay': '44s'}") == 44.0
    assert parse_retry_after_seconds(None, "bare 429 error", default=45.0) == 45.0

    # RPM vs Daily RPD distinction
    rpm_msg = "429 RESOURCE_EXHAUSTED GenerateRequestsPerMinutePerProjectPerModel retryDelay: 44s"
    rpd_msg = "429 RESOURCE_EXHAUSTED GenerateRequestsPerDayPerProjectPerModel quota exceeded"
    assert _is_daily_quota(rpm_msg) is False
    assert _is_daily_quota(rpd_msg) is True
    assert _is_daily_quota('{"detail": "limit", "is_daily_quota": true}') is True
    assert _is_daily_quota('{"detail": "limit", "is_daily_quota": false}') is False

    # Checkpoint resume skips ONLY completed cases for same model; retries errors/429s
    model = "gemini/gemini-3.5-flash-lite"
    assert should_skip_checkpoint_case({"status": "completed", "model": model}, model) is True
    assert should_skip_checkpoint_case({"status": "error", "model": model}, model) is False
    assert should_skip_checkpoint_case({"status": "rate_limited_daily", "model": model}, model) is False
    assert should_skip_checkpoint_case({"status": "completed", "model": model}, model, force=True) is False
