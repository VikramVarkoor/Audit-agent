"""Backwards-compatible document loader delegating to `services.ingestion`."""

from __future__ import annotations

from services.ingestion import extract_text_from_file


def load_document(file_path: str) -> str:
    """Extract UTF-8 text from `.txt`, `.md`, or `.pdf` audit documents."""
    return extract_text_from_file(file_path)
