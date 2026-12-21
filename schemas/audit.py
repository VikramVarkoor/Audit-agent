"""Pydantic v2 data contracts for audit tasks, governance verdicts, and API responses.

Compatible with `pydantic>=2.11.9,<2.12` required by `crewai 1.14.2`.
"""

from __future__ import annotations

from datetime import date, datetime, timezone
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, Field

Severity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
RiskCategory = Literal[
    "OPERATIONAL",
    "FINANCIAL",
    "COMPLIANCE",
    "FRAUD",
    "IT_SECURITY",
    "PRIVACY",
]
ControlStatus = Literal["MISSING", "WEAK", "INEFFECTIVE", "EFFECTIVE"]
HumanReviewStatus = Literal[
    "AUTO_APPROVED",
    "PENDING_HUMAN_REVIEW",
    "APPROVED",
    "REJECTED",
]
AuditStatus = Literal["COMPLETED", "INSUFFICIENT_DATA"]


class Citation(BaseModel):
    """Grounded reference to a verbatim document clause (`SEC-N`)."""

    doc_id: str
    clause_id: str
    excerpt: str
    verified: bool = False
    similarity: float | None = None


class RiskFinding(BaseModel):
    """Structured audit risk identified by the Risk Identifier agent."""

    id: str = Field(description="Short stable risk ID such as R-01, R-02.")
    title: str
    category: RiskCategory
    severity: Severity
    description: str
    citations: list[Citation] = Field(default_factory=list)
    confidence: float = Field(default=0.8, ge=0.0, le=1.0)


class ControlGap(BaseModel):
    """Control adequacy mapping produced by the Control Analyzer agent."""

    risk_id: str
    existing_control: str
    control_status: ControlStatus
    gap_summary: str
    recommendation: str
    owner_role: str


class RiskAssessment(BaseModel):
    """Task 1 structured output schema (`output_pydantic`)."""

    document_date: str | None = Field(
        default=None,
        description="Date printed in the source document header, or null if absent. Never invent a date.",
    )
    risks: list[RiskFinding] = Field(default_factory=list)
    data_gaps: list[str] = Field(default_factory=list)


class ControlGapAnalysis(BaseModel):
    """Task 2 structured output schema (`output_pydantic`)."""

    control_gaps: list[ControlGap] = Field(default_factory=list)
    overall_control_posture: str = ""


class AuditMemoDraft(BaseModel):
    """Task 3 structured output schema (`output_pydantic`)."""

    executive_summary: str
    overall_risk_rating: Severity
    key_recommendations: list[str] = Field(default_factory=list)
    memo_markdown: str = ""


class GovernanceVerdict(BaseModel):
    """Task 4 structured output schema (`output_pydantic`)."""

    hallucination_flags: list[str] = Field(default_factory=list)
    pii_detected: bool = False
    pii_redacted_fields: list[str] = Field(default_factory=list)
    prompt_injection_detected: bool = False
    injection_indicators: list[str] = Field(default_factory=list)
    tone_compliant: bool = True
    ungrounded_citations: list[str] = Field(default_factory=list)
    sign_off_note: str = ""


class AuditReport(BaseModel):
    """Canonical output contract returned by orchestrator, CLI, FastAPI, and UI."""

    audit_id: str = Field(default_factory=lambda: str(uuid4()))
    doc_id: str
    title: str
    status: AuditStatus = "COMPLETED"
    # System-injected ISO date (prevents v1 boilerplate 'October 24, 2023' hallucination).
    report_date: str = Field(default_factory=lambda: date.today().isoformat())
    # Parsed from source document header or None if absent.
    document_date: str | None = None
    executive_summary: str
    overall_risk_rating: Severity
    risks: list[RiskFinding] = Field(default_factory=list)
    control_gaps: list[ControlGap] = Field(default_factory=list)
    key_recommendations: list[str] = Field(default_factory=list)
    memo_markdown: str = ""
    governance: GovernanceVerdict = Field(default_factory=GovernanceVerdict)
    requires_human_review: bool = True
    human_review_reasons: list[str] = Field(default_factory=list)
    human_review_status: HumanReviewStatus = "PENDING_HUMAN_REVIEW"
    reviewer_notes: str | None = None
    trace_id: str | None = None
    model: str = "gemini/gemini-3.5-flash-lite"
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
