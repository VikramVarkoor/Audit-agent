"""Thin Streamlit UI client for AI Audit Risk Analyzer (v2-prod).

Communicates STRICTLY over HTTP with the FastAPI backend (`API_BASE_URL`).
Does NOT import `crewai`, `agents`, or `crew.orchestrator`.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import httpx
import streamlit as st
from dotenv import load_dotenv

load_dotenv(dotenv_path=Path(__file__).resolve().parent / ".env")

API_BASE_URL = os.getenv("API_BASE_URL", "http://127.0.0.1:8000").rstrip("/")
PHOENIX_UI_URL = "http://localhost:6006"

st.set_page_config(
    page_title="AI Audit Risk Analyzer (v2-prod)",
    page_icon="🔍",
    layout="wide",
)


def _fetch_health() -> dict[str, Any] | None:
    try:
        resp = httpx.get(f"{API_BASE_URL}/health", timeout=3.0)
        if resp.status_code == 200:
            return resp.json()
    except httpx.HTTPError:
        return None
    return None


def _fetch_history(limit: int = 25) -> list[dict[str, Any]]:
    try:
        resp = httpx.get(f"{API_BASE_URL}/v1/audits", params={"limit": limit}, timeout=5.0)
        if resp.status_code == 200:
            return resp.json().get("items", [])
    except httpx.HTTPError:
        return []
    return []


def _fetch_report(audit_id: str) -> dict[str, Any] | None:
    try:
        resp = httpx.get(f"{API_BASE_URL}/v1/audits/{audit_id}", timeout=5.0)
        if resp.status_code == 200:
            return resp.json()
    except httpx.HTTPError:
        return None
    return None


def _submit_review(audit_id: str, decision: str, reviewer: str, notes: str) -> dict[str, Any] | None:
    try:
        resp = httpx.post(
            f"{API_BASE_URL}/v1/audits/{audit_id}/review",
            json={"decision": decision, "reviewer": reviewer, "notes": notes},
            timeout=10.0,
        )
        if resp.status_code == 200:
            return resp.json()
        st.error(f"Review update failed ({resp.status_code}): {resp.text}")
    except httpx.HTTPError as exc:
        st.error(f"Could not reach FastAPI backend: {exc}")
    return None


def _render_report(report: dict[str, Any]) -> None:
    st.divider()
    st.subheader(f"Audit Report — {report.get('title', 'Untitled')}")

    _review_labels = {
        "PENDING_HUMAN_REVIEW": "PENDING",
        "AUTO_APPROVED": "AUTO OK",
        "APPROVED": "APPROVED",
        "REJECTED": "REJECTED",
    }
    raw_review_status = report.get("human_review_status", "N/A")
    review_label = _review_labels.get(raw_review_status, raw_review_status)

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Overall Risk", report.get("overall_risk_rating", "N/A"))
    c2.metric("Run Status", report.get("status", "N/A"))
    c3.metric("Review Status", review_label)
    c4.metric("Report Date", report.get("report_date", "N/A"))
    c5.metric("Document Date", report.get("document_date") or "Not Specified")

    gov = report.get("governance") or {}
    trace_id = report.get("trace_id")
    st.caption(
        f"Audit ID: `{report.get('audit_id')}` | Doc ID: `{report.get('doc_id')}` | "
        f"Model: `{report.get('model')}` | "
        f"Trace ID: `{trace_id or 'none'}`"
    )
    if trace_id:
        st.markdown(f"[Open Local Arize Phoenix]({PHOENIX_UI_URL})")

    # Governance & Safety strip
    g1, g2, g3, g4 = st.columns(4)
    g1.info(
        f"**PII Detected:** `{gov.get('pii_detected', False)}`\n\n"
        f"Redacted: `{', '.join(gov.get('pii_redacted_fields') or []) or 'none'}`"
    )
    g2.info(
        f"**Prompt Injection:** `{gov.get('prompt_injection_detected', False)}`\n\n"
        f"Indicators: `{', '.join(gov.get('injection_indicators') or []) or 'none'}`"
    )
    g3.info(
        f"**Ungrounded Citations:** `{len(gov.get('ungrounded_citations') or [])}`\n\n"
        f"Refs: `{', '.join(gov.get('ungrounded_citations') or []) or 'none'}`"
    )
    g4.info(
        f"**Tone Compliant:** `{gov.get('tone_compliant', True)}`\n\n"
        f"HITL Required: `{report.get('requires_human_review', True)}`"
    )

    # Human-in-the-Loop Sign-Off Panel
    if report.get("requires_human_review"):
        reasons = ", ".join(report.get("human_review_reasons") or [])
        review_status = report.get("human_review_status")
        if review_status == "PENDING_HUMAN_REVIEW":
            st.warning(f"**Human Review Required** — Triggers: `{reasons}`")
        elif review_status == "APPROVED":
            st.success(f"**Approved by Reviewer** — {report.get('reviewer_notes') or ''}")
        elif review_status == "REJECTED":
            st.error(f"**Rejected by Reviewer** — {report.get('reviewer_notes') or ''}")

        with st.expander("Human-in-the-Loop Sign-Off", expanded=(review_status == "PENDING_HUMAN_REVIEW")):
            reviewer = st.text_input("Reviewer Name", value="Audit Lead", key=f"rev_{report['audit_id']}")
            notes = st.text_area("Review Notes", placeholder="Document approval rationale or remediation conditions...", key=f"note_{report['audit_id']}")
            b1, b2 = st.columns(2)
            if b1.button("Approve Report", type="primary", key=f"app_{report['audit_id']}"):
                updated = _submit_review(report["audit_id"], "APPROVED", reviewer or "Audit Lead", notes)
                if updated:
                    st.session_state["active_report"] = updated
                    st.rerun()
            if b2.button("Reject Report", key=f"rej_{report['audit_id']}"):
                updated = _submit_review(report["audit_id"], "REJECTED", reviewer or "Audit Lead", notes)
                if updated:
                    st.session_state["active_report"] = updated
                    st.rerun()

    st.markdown("### Executive Summary")
    st.write(report.get("executive_summary", ""))

    st.markdown("### Risk Findings")
    risks = report.get("risks") or []
    if not risks:
        st.write("No risk findings recorded.")
    else:
        for r in risks:
            with st.expander(f"[{r.get('severity')}] {r.get('id')} — {r.get('title')} ({r.get('category')})"):
                st.write(r.get("description", ""))
                st.caption(f"Confidence: {r.get('confidence', 'n/a')}")
                for cite in r.get("citations") or []:
                    badge = "VERIFIED" if cite.get("verified") else "UNVERIFIED"
                    sim = cite.get("similarity")
                    sim_str = f" | sim={sim:.2f}" if isinstance(sim, (int, float)) else ""
                    st.markdown(f"- `{cite.get('clause_id')}` **{badge}**{sim_str}: \"{cite.get('excerpt', '')}\"")

    st.markdown("### Control Gaps")
    gaps = report.get("control_gaps") or []
    if not gaps:
        st.write("No control gaps recorded.")
    else:
        st.dataframe(gaps, use_container_width=True, hide_index=True)

    recs = report.get("key_recommendations") or []
    if recs:
        st.markdown("### Recommendations")
        for rec in recs:
            st.markdown(f"- {rec}")

    if gov.get("sign_off_note"):
        st.markdown("### Governance Sign-Off Note")
        st.write(gov["sign_off_note"])

    with st.expander("Raw AuditReport JSON"):
        st.json(report)


# ---------------------------------------------------------------------------
# Layout
# ---------------------------------------------------------------------------

st.title("🔍 AI Audit Risk Analyzer (v2-prod)")
st.markdown("**Powered by CrewAI + MCP v2 + FastAPI + Gemini + Arize Phoenix**")
st.markdown(
    "Upload a business process document (`.pdf`, `.txt`, `.md`) to run a grounded, "
    "schema-validated internal audit with deterministic HITL escalation."
)

with st.sidebar:
    st.header("System Status")
    health = _fetch_health()
    if health is None:
        st.error(f"FastAPI unreachable at `{API_BASE_URL}`")
    else:
        st.success(f"Backend: `{health.get('status')}`")
        st.write(f"- SQLite DB: `{'ok' if health.get('db_ok') else 'error'}`")
        st.write(f"- MCP v2 Server: `{'reachable' if health.get('mcp_reachable') else 'offline'}`")
        st.write(f"- Model: `{health.get('model')}`")
        st.write(f"- Phoenix: `{health.get('phoenix_endpoint') or 'disabled'}`")

    st.divider()
    st.header("Audit History")
    history = _fetch_history()
    if history:
        options = {
            f"{h['report_date']} | {h['overall_risk_rating']} | {h['doc_id']} ({h['human_review_status']})": h["audit_id"]
            for h in history
        }
        chosen_label = st.selectbox("Open past run", ["— Select —"] + list(options.keys()))
        if chosen_label != "— Select —" and st.button("Load Selected Run"):
            loaded = _fetch_report(options[chosen_label])
            if loaded:
                st.session_state["active_report"] = loaded
    else:
        st.caption("No stored audit runs yet.")

st.divider()
uploaded_file = st.file_uploader(
    "Upload your process document",
    type=["pdf", "txt", "md"],
    help="Supports PDF, TXT, and Markdown files (max 200 KB).",
)

if uploaded_file:
    st.success(f"Ready: {uploaded_file.name} ({uploaded_file.size:,} bytes)")
    if st.button("Run Audit Analysis", type="primary"):
        with st.spinner("Submitting to FastAPI backend and running audit crew..."):
            try:
                files = {"file": (uploaded_file.name, uploaded_file.getvalue(), uploaded_file.type or "application/octet-stream")}
                resp = httpx.post(f"{API_BASE_URL}/v1/audits", files=files, timeout=180.0)
                if resp.status_code == 200:
                    st.session_state["active_report"] = resp.json()
                elif resp.status_code == 422:
                    st.error(f"Validation rejected (422): {resp.json().get('detail', resp.text)}")
                else:
                    st.error(f"Audit failed ({resp.status_code}): {resp.text}")
            except httpx.HTTPError as exc:
                st.error(f"Could not connect to FastAPI backend at `{API_BASE_URL}`: {exc}")

active = st.session_state.get("active_report")
if active:
    _render_report(active)
