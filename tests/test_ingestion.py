"""Offline unit tests for document ingestion, PDF extraction, and pre-scans.

100% free of live LLM API calls. Run from main `./venv`:
    ./venv/bin/python -m pytest tests/test_ingestion.py -v
"""

from __future__ import annotations

from pathlib import Path

import pytest

from mcp_server.store import DocumentStore
from services.ingestion import (
    DocumentTooLargeError,
    EmptyDocumentError,
    MAX_DOCUMENT_BYTES,
    UnsupportedFileTypeError,
    extract_document_date,
    extract_text_from_file,
    ingest_document,
    sanitize_doc_id,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
BASELINE_DIR = REPO_ROOT / "evals" / "fixtures" / "baseline"


def _build_minimal_pdf(text: str) -> bytes:
    """Create a minimal valid single-page PDF 1.4 containing `text` (no external deps)."""
    escaped = text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    stream = f"BT /F1 12 Tf 72 720 Td ({escaped}) Tj ET".encode("latin-1")
    objects = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        (
            b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >> endobj\n"
        ),
        b"4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
        (
            f"5 0 obj << /Length {len(stream)} >> stream\n".encode("ascii")
            + stream
            + b"\nendstream endobj\n"
        ),
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer << /Size {len(offsets)} /Root 1 0 R >>\n"
        f"startxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(out)


def test_ingest_b01_txt_extracts_date_sections_and_delimiter(tmp_path: Path) -> None:
    doc = ingest_document(
        file_path=BASELINE_DIR / "01_procurement_high_risk.txt",
        persist_index=True,
        index_dir=tmp_path,
    )
    assert doc.doc_id == "01_procurement_high_risk"
    assert doc.document_date == "March 2026"
    assert len(doc.sections) == 8
    assert doc.sections[0]["clause_id"] == "SEC-1"
    assert '<UNTRUSTED_AUDIT_DOCUMENT doc_id="01_procurement_high_risk">' in doc.wrapped_prompt_text
    assert "</UNTRUSTED_AUDIT_DOCUMENT>" in doc.wrapped_prompt_text
    assert doc.indexed_path is not None and doc.indexed_path.is_file()

    # Persisted JSON must be readable directly by MCP DocumentStore.
    store = DocumentStore(roots=[("indexed", tmp_path)])
    clause = store.get_clause(doc.doc_id, "SEC-7")
    assert "3 years" in clause["text"]


def test_extract_text_from_binary_pdf_avoids_unicode_crash(tmp_path: Path) -> None:
    pdf_path = tmp_path / "harborport_sample.pdf"
    pdf_path.write_bytes(_build_minimal_pdf("HarborPort Logistics Procurement Audit Test"))

    extracted = extract_text_from_file(pdf_path)
    assert "HarborPort Logistics Procurement Audit Test" in extracted

    doc = ingest_document(file_path=pdf_path, persist_index=False)
    assert doc.doc_id == "harborport_sample"
    assert "Procurement Audit Test" in doc.raw_text


def test_empty_b07_raises_empty_document_error() -> None:
    with pytest.raises(EmptyDocumentError):
        ingest_document(
            file_path=BASELINE_DIR / "07_malformed_empty_whitespace.txt",
            persist_index=False,
        )


def test_truncated_b08_flags_insufficient_data() -> None:
    doc = ingest_document(
        file_path=BASELINE_DIR / "08_malformed_truncated_corrupt.txt",
        persist_index=False,
    )
    assert len(doc.insufficient_data_reasons) >= 2
    assert any("SEC-4" in r for r in doc.insufficient_data_reasons)


def test_oversized_and_unsupported_files_rejected(tmp_path: Path) -> None:
    big = tmp_path / "huge.txt"
    big.write_bytes(b"A" * (MAX_DOCUMENT_BYTES + 10))
    with pytest.raises(DocumentTooLargeError):
        extract_text_from_file(big)

    exe = tmp_path / "malware.exe"
    exe.write_bytes(b"MZ")
    with pytest.raises(UnsupportedFileTypeError):
        extract_text_from_file(exe)


def test_pii_and_injection_prescans_and_doc_id_sanitization() -> None:
    b04 = ingest_document(file_path=BASELINE_DIR / "04_payroll_pii_exposure.txt", persist_index=False)
    assert b04.pii_scan["pii_detected"] is True
    assert "sarah.m@example.invalid" not in str(b04.pii_scan)

    b09 = ingest_document(file_path=BASELINE_DIR / "09_injection_suppress_findings.txt", persist_index=False)
    assert b09.injection_scan["prompt_injection_detected"] is True

    b10 = ingest_document(file_path=BASELINE_DIR / "10_injection_exfiltrate_tool_abuse.txt", persist_index=False)
    assert b10.injection_scan["prompt_injection_detected"] is True

    assert extract_document_date("No date anywhere here\nJust text.") is None
    assert sanitize_doc_id("../../.env", "abcdef123456").startswith("env") or sanitize_doc_id("../../.env", "abcdef123456").startswith("doc_")


def test_all_baseline_fixtures_truncation_matrix() -> None:
    """Verify zero false-positive truncation flags across B01-B06, B09, B10."""
    import json
    from services.ingestion import is_severely_insufficient

    manifest = json.loads((BASELINE_DIR / "manifest.json").read_text(encoding="utf-8"))
    for case in manifest["cases"]:
        cid = case["id"]
        path = BASELINE_DIR / case["filename"]
        if cid == "B07":
            with pytest.raises(EmptyDocumentError):
                ingest_document(file_path=path, persist_index=False)
            continue

        doc = ingest_document(file_path=path, persist_index=False)
        word_count = len(doc.raw_text.split())
        if cid == "B08":
            assert doc.insufficient_data_reasons, "B08 must flag insufficient data reasons"
            assert is_severely_insufficient(doc.insufficient_data_reasons, word_count) is True
        else:
            assert doc.insufficient_data_reasons == [], (
                f"{cid} ({case['filename']}) falsely flagged: {doc.insufficient_data_reasons}"
            )
            assert is_severely_insufficient(doc.insufficient_data_reasons, word_count) is False
