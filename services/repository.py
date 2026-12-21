"""Thread-safe lightweight SQLite repository for AuditReport persistence & HITL reviews.

Uses stdlib `sqlite3` with WAL mode and short-lived per-call connections so
FastAPI sync threadpool endpoints stay safe on an 8GB RAM machine with zero
external database services.
"""

from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Literal

from schemas.audit import AuditReport

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = "data/audit_runs.db"

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS audit_runs (
    audit_id TEXT PRIMARY KEY,
    doc_id TEXT NOT NULL,
    title TEXT NOT NULL,
    status TEXT NOT NULL,
    overall_risk_rating TEXT NOT NULL,
    requires_human_review INTEGER NOT NULL,
    human_review_status TEXT NOT NULL,
    reviewer TEXT,
    reviewer_notes TEXT,
    reviewed_at TEXT,
    trace_id TEXT,
    model TEXT NOT NULL,
    report_date TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    report_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_runs_created_at
    ON audit_runs(created_at DESC);
"""


def resolve_db_path(db_path: str | Path | None = None) -> Path:
    raw = str(db_path) if db_path is not None else os.getenv("AUDIT_DB_PATH", DEFAULT_DB_PATH)
    path = Path(raw)
    if not path.is_absolute():
        path = REPO_ROOT / path
    return path


class AuditRepository:
    """SQLite-backed store for `AuditReport` records and HITL review decisions."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self.db_path = resolve_db_path(db_path)
        self.init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA busy_timeout=5000;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(_SCHEMA_SQL)

    def ping(self) -> bool:
        try:
            with self._connect() as conn:
                conn.execute("SELECT 1").fetchone()
            return True
        except Exception:
            return False

    def save_report(self, report: AuditReport) -> AuditReport:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_runs (
                    audit_id, doc_id, title, status, overall_risk_rating,
                    requires_human_review, human_review_status, reviewer,
                    reviewer_notes, reviewed_at, trace_id, model,
                    report_date, created_at, updated_at, report_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(audit_id) DO UPDATE SET
                    doc_id = excluded.doc_id,
                    title = excluded.title,
                    status = excluded.status,
                    overall_risk_rating = excluded.overall_risk_rating,
                    requires_human_review = excluded.requires_human_review,
                    human_review_status = excluded.human_review_status,
                    reviewer_notes = excluded.reviewer_notes,
                    trace_id = excluded.trace_id,
                    model = excluded.model,
                    report_date = excluded.report_date,
                    updated_at = excluded.updated_at,
                    report_json = excluded.report_json
                """,
                (
                    report.audit_id,
                    report.doc_id,
                    report.title,
                    report.status,
                    report.overall_risk_rating,
                    1 if report.requires_human_review else 0,
                    report.human_review_status,
                    None,
                    report.reviewer_notes,
                    None,
                    report.trace_id,
                    report.model,
                    report.report_date,
                    report.created_at,
                    now,
                    report.model_dump_json(),
                ),
            )
        return report

    def get_report(self, audit_id: str) -> AuditReport | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT report_json FROM audit_runs WHERE audit_id = ?",
                (audit_id,),
            ).fetchone()
        if row is None:
            return None
        return AuditReport.model_validate_json(row["report_json"])

    def list_reports(self, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(int(limit), 200))
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT
                    audit_id, doc_id, title, status, overall_risk_rating,
                    requires_human_review, human_review_status, reviewer,
                    reviewed_at, trace_id, model, report_date, created_at
                FROM audit_runs
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()
        return [
            {
                "audit_id": r["audit_id"],
                "doc_id": r["doc_id"],
                "title": r["title"],
                "status": r["status"],
                "overall_risk_rating": r["overall_risk_rating"],
                "requires_human_review": bool(r["requires_human_review"]),
                "human_review_status": r["human_review_status"],
                "reviewer": r["reviewer"],
                "reviewed_at": r["reviewed_at"],
                "trace_id": r["trace_id"],
                "model": r["model"],
                "report_date": r["report_date"],
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def record_human_review(
        self,
        audit_id: str,
        *,
        decision: Literal["APPROVED", "REJECTED"],
        reviewer: str,
        notes: str | None = None,
    ) -> AuditReport | None:
        report = self.get_report(audit_id)
        if report is None:
            return None

        now = datetime.now(timezone.utc).isoformat()
        clean_reviewer = reviewer.strip()
        clean_notes = (notes or "").strip()
        formatted_note = (
            f"[{clean_reviewer}] {clean_notes}"
            if clean_notes
            else f"Reviewed ({decision}) by {clean_reviewer}"
        )

        report.human_review_status = decision
        report.reviewer_notes = formatted_note

        with self._connect() as conn:
            conn.execute(
                """
                UPDATE audit_runs
                SET human_review_status = ?,
                    reviewer = ?,
                    reviewer_notes = ?,
                    reviewed_at = ?,
                    updated_at = ?,
                    report_json = ?
                WHERE audit_id = ?
                """,
                (
                    decision,
                    clean_reviewer,
                    formatted_note,
                    now,
                    now,
                    report.model_dump_json(),
                    audit_id,
                ),
            )
        return report
