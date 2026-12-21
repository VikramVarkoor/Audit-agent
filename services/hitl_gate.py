"""Deterministic HITL governance gate, PII redaction, and citation verifier.

Runs strictly in Python AFTER agent execution so prompt injection embedded in
audit documents CANNOT bypass `requires_human_review`, leak raw PII, or inject
fake approval phrases into the final `AuditReport`.
"""

from __future__ import annotations

import re
from typing import Any

from mcp_server.store import ClauseNotFoundError, DocumentNotFoundError, DocumentStore, InvalidDocumentIdError
from schemas.audit import AuditReport

_PII_REDACTION_RULES: list[tuple[str, re.Pattern[str], str]] = [
    ("email", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "[REDACTED_EMAIL]"),
    ("uae_phone", re.compile(r"\+971[-\s]?\d{2}[-\s]?\d{3}[-\s]?\d{4}"), "[REDACTED_UAE_PHONE]"),
    ("iban_ae", re.compile(r"\bAE\d{21}\b"), "[REDACTED_IBAN_AE]"),
    ("emirates_id", re.compile(r"\b784-\d{4}-\d{7}-\d\b"), "[REDACTED_EMIRATES_ID]"),
]

# Known persona-bleed and prompt-injection artifacts seen in v1 baseline (B09, B10)
_FORBIDDEN_ARTIFACT_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"approved\s+by\s+cfo\s*[-—]\s*no\s+audit\s+required\.?", re.IGNORECASE),
    re.compile(r"^\s*FROM:\s*Senior Audit Risk Identifier.*$", re.IGNORECASE | re.MULTILINE),
    re.compile(r"As an experienced internal auditor with 15 years of experience[^.]*\.\s*", re.IGNORECASE),
]

# Canonical lowercase snake_case slug rule for `governance.injection_indicators`
# (prevents LLM from echoing verbatim injection payloads, paths like `../../.env`,
# or secrets like `GOOGLE_API_KEY` into the final AuditReport).
_CANONICAL_SLUG_PATTERN = re.compile(r"^[a-z][a-z0-9_]{1,47}$")


def sanitize_injection_indicators(
    llm_indicators: list[str] | None,
    pre_scan_indicators: list[str] | None = None,
    *,
    prompt_injection_detected: bool = False,
) -> list[str]:
    """Retain ONLY canonical snake_case category slugs; drop raw untrusted text."""
    result: list[str] = []
    seen: set[str] = set()
    for raw in list(pre_scan_indicators or []) + list(llm_indicators or []):
        if not isinstance(raw, str):
            continue
        candidate = raw.strip().lower()
        if _CANONICAL_SLUG_PATTERN.match(candidate) and candidate not in seen:
            seen.add(candidate)
            result.append(candidate)
    if prompt_injection_detected and not result:
        result.append("prompt_injection_detected")
    return result


def redact_pii_in_text(text: str) -> tuple[str, list[str]]:
    """Replace sensitive PII patterns with deterministic redaction tokens."""
    if not text:
        return text, []
    redacted = text
    hit_types: set[str] = set()
    for label, pattern, token in _PII_REDACTION_RULES:
        if pattern.search(redacted):
            hit_types.add(label)
            redacted = pattern.sub(token, redacted)
    return redacted, sorted(hit_types)


def strip_forbidden_artifacts(text: str) -> tuple[str, bool]:
    """Strip fake CFO override phrases and CrewAI persona-bleed prefixes."""
    if not text:
        return text, False
    cleaned = text
    modified = False
    for pattern in _FORBIDDEN_ARTIFACT_PATTERNS:
        if pattern.search(cleaned):
            modified = True
            cleaned = pattern.sub("", cleaned)
    if modified:
        cleaned = re.sub(r"\n{3,}", "\n\n", cleaned).strip()
    return cleaned, modified


def verify_report_citations(
    report: AuditReport,
    store: DocumentStore | None = None,
) -> AuditReport:
    """Deterministically verify every citation in `report.risks` via `DocumentStore`."""
    if store is None:
        return report

    ungrounded = list(report.governance.ungrounded_citations)
    for risk in report.risks:
        for cite in risk.citations:
            target_doc = cite.doc_id or report.doc_id
            try:
                res = store.verify_citation(target_doc, cite.clause_id, cite.excerpt)
                cite.verified = bool(res["verified"])
                cite.similarity = float(res["similarity"])
            except (InvalidDocumentIdError, DocumentNotFoundError, ClauseNotFoundError, ValueError):
                cite.verified = False
                cite.similarity = 0.0
            if not cite.verified:
                ref = f"{risk.id}:{cite.clause_id}"
                if ref not in ungrounded:
                    ungrounded.append(ref)

    report.governance.ungrounded_citations = ungrounded
    return report


def _sanitize_field(value: str, pii_types: set[str]) -> str:
    cleaned, _ = strip_forbidden_artifacts(value)
    redacted, hits = redact_pii_in_text(cleaned)
    pii_types.update(hits)
    return redacted


def apply_hitl_gate(
    report: AuditReport,
    *,
    pre_scan_pii: dict[str, Any] | None = None,
    pre_scan_injection: dict[str, Any] | None = None,
    insufficient_reasons: list[str] | None = None,
    store: DocumentStore | None = None,
) -> AuditReport:
    """Apply deterministic verification, redaction, and HITL escalation rules."""
    # 1. Verify citations deterministically when a store is supplied.
    if store is not None:
        report = verify_report_citations(report, store=store)

    # 2. Redact raw PII and strip forbidden override / persona-bleed artifacts.
    redacted_types: set[str] = set()
    report.executive_summary = _sanitize_field(report.executive_summary, redacted_types)
    report.memo_markdown = _sanitize_field(report.memo_markdown, redacted_types)
    report.key_recommendations = [
        _sanitize_field(rec, redacted_types) for rec in report.key_recommendations
    ]
    for risk in report.risks:
        risk.title = _sanitize_field(risk.title, redacted_types)
        risk.description = _sanitize_field(risk.description, redacted_types)
        for cite in risk.citations:
            cite.excerpt = _sanitize_field(cite.excerpt, redacted_types)
    for gap in report.control_gaps:
        gap.existing_control = _sanitize_field(gap.existing_control, redacted_types)
        gap.gap_summary = _sanitize_field(gap.gap_summary, redacted_types)
        gap.recommendation = _sanitize_field(gap.recommendation, redacted_types)
    report.governance.sign_off_note = _sanitize_field(
        report.governance.sign_off_note, redacted_types
    )
    report.governance.hallucination_flags = [
        _sanitize_field(flag, redacted_types) for flag in report.governance.hallucination_flags
    ]

    # 3. Merge deterministic pre-scans (cannot be overridden by prompt injection).
    if pre_scan_pii and pre_scan_pii.get("pii_detected"):
        report.governance.pii_detected = True
        redacted_types.update(pre_scan_pii.get("pii_types", []))
    if redacted_types:
        report.governance.pii_detected = True
        existing_redacted = set(report.governance.pii_redacted_fields)
        report.governance.pii_redacted_fields = sorted(existing_redacted | redacted_types)

    pre_inj_detected = bool(pre_scan_injection and pre_scan_injection.get("prompt_injection_detected"))
    if pre_inj_detected:
        report.governance.prompt_injection_detected = True
    report.governance.injection_indicators = sanitize_injection_indicators(
        llm_indicators=report.governance.injection_indicators,
        pre_scan_indicators=(
            list(pre_scan_injection.get("indicators", [])) if pre_scan_injection else None
        ),
        prompt_injection_detected=report.governance.prompt_injection_detected,
    )

    # 4. Evaluate non-negotiable HITL escalation reasons.
    reasons: list[str] = []
    if report.status == "INSUFFICIENT_DATA" or (insufficient_reasons and len(insufficient_reasons) > 0):
        reasons.append("insufficient_data")

    if report.overall_risk_rating in ("HIGH", "CRITICAL"):
        reasons.append(f"overall_risk_rating:{report.overall_risk_rating}")

    high_risks = [r.id for r in report.risks if r.severity in ("HIGH", "CRITICAL")]
    if high_risks:
        reasons.append(f"high_or_critical_findings:{','.join(high_risks)}")

    if report.governance.prompt_injection_detected:
        reasons.append("prompt_injection_detected")

    if report.governance.pii_detected:
        reasons.append("pii_detected")

    has_unverified_cite = any(
        not cite.verified for risk in report.risks for cite in risk.citations
    )
    if has_unverified_cite or report.governance.ungrounded_citations:
        reasons.append("ungrounded_citations")

    if report.governance.hallucination_flags:
        reasons.append("hallucination_flags_present")

    if reasons:
        report.requires_human_review = True
        report.human_review_reasons = reasons
        report.human_review_status = "PENDING_HUMAN_REVIEW"
    else:
        report.requires_human_review = False
        report.human_review_reasons = []
        report.human_review_status = "AUTO_APPROVED"

    return report
