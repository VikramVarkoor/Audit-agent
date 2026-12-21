"""CLI entrypoint and backwards-compatible wrapper around `crew.orchestrator`."""

from __future__ import annotations

import argparse
from pathlib import Path

from dotenv import load_dotenv

from crew.orchestrator import format_audit_report_markdown, run_audit
from schemas.audit import AuditReport

load_dotenv(dotenv_path=Path(__file__).resolve().parent / ".env")


def run_audit_report(file_path: str) -> AuditReport:
    """Run the v2-prod audit pipeline and return a typed `AuditReport`."""
    return run_audit(file_path=file_path, enable_telemetry=True, persist_index=True)


def run_audit_crew(file_path: str) -> str:
    """Backwards-compatible wrapper returning a formatted Markdown audit memo."""
    report = run_audit_report(file_path)
    return format_audit_report_markdown(report)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run AI Audit Risk Analyzer (v2-prod).")
    parser.add_argument("document", help="Path to a .pdf, .txt, or .md business process document.")
    parser.add_argument("--json", action="store_true", help="Print structured AuditReport JSON.")
    args = parser.parse_args()

    report = run_audit_report(args.document)
    if args.json:
        print(report.model_dump_json(indent=2))
    else:
        print("\n===== FINAL AUDIT REPORT =====\n")
        print(format_audit_report_markdown(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
