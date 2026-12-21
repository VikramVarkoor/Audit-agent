"""Path-traversal-safe document and clause store for the MCP v2 server.

Uses stdlib only so document parsing, ID validation, and deterministic
citation verification can be unit-tested offline without extra dependencies.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent

# Strict allowlist pattern for document IDs (prevents ../, slashes, null bytes, dotfiles)
DOC_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,79}$")
CLAUSE_ID_PATTERN = re.compile(r"^SEC-(\d+)$", re.IGNORECASE)
SECTION_HEADER_PATTERN = re.compile(r"^\s*(\d+)\.\s+([A-Z][^\n]+)$", re.MULTILINE)
SKIP_FILENAMES = frozenset({"manifest.json"})


class InvalidDocumentIdError(ValueError):
    """Raised when a doc_id fails validation or attempts path traversal."""


class DocumentNotFoundError(LookupError):
    """Raised when a valid doc_id does not exist in allowed storage roots."""


class ClauseNotFoundError(LookupError):
    """Raised when a clause_id does not exist in the specified document."""


@dataclass(frozen=True)
class Clause:
    clause_id: str
    heading: str
    text: str

    def to_dict(self) -> dict[str, str]:
        return {
            "clause_id": self.clause_id,
            "heading": self.heading,
            "text": self.text,
        }


def default_allowed_roots(repo_root: Path = REPO_ROOT) -> list[tuple[str, Path]]:
    """Return ordered `(source_label, directory)` roots exposed read-only via MCP."""
    return [
        ("indexed", repo_root / "data" / "indexed_docs"),
        ("baseline_fixture", repo_root / "evals" / "fixtures" / "baseline"),
        ("sample_docs", repo_root / "sample_docs"),
    ]


def validate_doc_id(doc_id: str) -> str:
    """Validate `doc_id` strictly against safe slug rules."""
    if not isinstance(doc_id, str) or not doc_id or not DOC_ID_PATTERN.match(doc_id):
        raise InvalidDocumentIdError(
            "Invalid doc_id format. Use 1-80 alphanumeric characters, hyphens, or underscores "
            "(no path separators, dots, or traversal sequences). Call list_documents() first."
        )
    return doc_id


def normalize_clause_id(clause_id: str, available: list[str]) -> str:
    """Normalize clause IDs like `sec-2` -> `SEC-2` or fail with valid options."""
    if not isinstance(clause_id, str):
        raise ClauseNotFoundError(
            f"Invalid clause_id. Available clauses: {available}"
        )
    cleaned = clause_id.strip().upper()
    if cleaned.isdigit():
        cleaned = f"SEC-{cleaned}"
    if not CLAUSE_ID_PATTERN.match(cleaned):
        raise ClauseNotFoundError(
            f"Invalid clause_id '{clause_id}'. Expected format 'SEC-N'. Available clauses: {available}"
        )
    return cleaned


def _normalize_for_match(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip().lower()


def parse_sections(raw_text: str) -> list[Clause]:
    """Split a process document into numbered `SEC-N` clauses."""
    if not raw_text or not raw_text.strip():
        return []

    matches = list(SECTION_HEADER_PATTERN.finditer(raw_text))
    if not matches:
        cleaned = raw_text.strip()
        return [Clause(clause_id="SEC-1", heading="DOCUMENT BODY", text=cleaned)]

    clauses: list[Clause] = []
    for idx, match in enumerate(matches):
        sec_num = match.group(1)
        heading = match.group(2).strip()
        start = match.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(raw_text)
        body = raw_text[start:end].strip()
        full_text = f"{match.group(0).strip()}\n{body}".strip()
        clauses.append(Clause(clause_id=f"SEC-{sec_num}", heading=heading, text=full_text))
    return clauses


def _extract_title(raw_text: str, fallback: str) -> str:
    for line in raw_text.splitlines():
        stripped = line.strip()
        if stripped:
            return stripped[:120]
    return fallback


class DocumentStore:
    """Read-only, allowlisted document & clause store."""

    def __init__(self, roots: list[tuple[str, Path]] | None = None) -> None:
        self._roots: list[tuple[str, Path]] = roots if roots is not None else default_allowed_roots()

    def _safe_resolve(self, root: Path, filename: str) -> Path:
        root_resolved = root.resolve()
        candidate = (root_resolved / filename).resolve()
        if not candidate.is_relative_to(root_resolved):
            raise InvalidDocumentIdError(
                "Path traversal detected and blocked. Call list_documents() for valid doc_id values."
            )
        return candidate

    def _locate_document(self, doc_id: str) -> tuple[str, Path]:
        safe_id = validate_doc_id(doc_id)
        for source, root in self._roots:
            if not root.exists():
                continue
            for ext in (".json", ".txt"):
                candidate = self._safe_resolve(root, f"{safe_id}{ext}")
                if candidate.name.lower() in SKIP_FILENAMES:
                    continue
                if candidate.is_file():
                    return source, candidate
        raise DocumentNotFoundError(
            f"Document '{safe_id}' was not found. Call list_documents() to see available doc_id values."
        )

    def _load_file(self, doc_id: str, source: str, path: Path) -> dict[str, Any]:
        if path.suffix.lower() == ".json":
            payload = json.loads(path.read_text(encoding="utf-8"))
            raw_text = str(payload.get("raw_text", ""))
            title = str(payload.get("title") or _extract_title(raw_text, doc_id))
            sha256 = str(
                payload.get("sha256")
                or hashlib.sha256(raw_text.encode("utf-8")).hexdigest()
            )
            raw_sections = payload.get("sections")
            if isinstance(raw_sections, list) and raw_sections:
                clauses = [
                    Clause(
                        clause_id=str(s["clause_id"]).upper(),
                        heading=str(s.get("heading", "")),
                        text=str(s.get("text", "")),
                    )
                    for s in raw_sections
                ]
            else:
                clauses = parse_sections(raw_text)
        else:
            raw_text = path.read_text(encoding="utf-8", errors="replace")
            title = _extract_title(raw_text, doc_id)
            sha256 = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()
            clauses = parse_sections(raw_text)

        return {
            "doc_id": doc_id,
            "title": title,
            "source": source,
            "sha256": sha256,
            "raw_text": raw_text,
            "sections": [c.to_dict() for c in clauses],
        }

    def list_documents(self) -> list[dict[str, Any]]:
        """List all unique allowlisted documents (higher-priority root wins on ID clash)."""
        seen: set[str] = set()
        results: list[dict[str, Any]] = []
        for source, root in self._roots:
            if not root.exists():
                continue
            for path in sorted(root.iterdir()):
                if (
                    not path.is_file()
                    or path.suffix.lower() not in (".json", ".txt")
                    or path.name.lower() in SKIP_FILENAMES
                ):
                    continue
                doc_id = path.stem
                if not DOC_ID_PATTERN.match(doc_id) or doc_id in seen:
                    continue
                seen.add(doc_id)
                loaded = self._load_file(doc_id, source, path)
                results.append(
                    {
                        "doc_id": doc_id,
                        "title": loaded["title"],
                        "source": source,
                        "section_count": len(loaded["sections"]),
                        "sha256": loaded["sha256"],
                    }
                )
        return results

    def get_document(self, doc_id: str) -> dict[str, Any]:
        """Return full parsed metadata, sections, and raw text for a document."""
        source, path = self._locate_document(doc_id)
        return self._load_file(doc_id, source, path)

    def get_document_sections(self, doc_id: str) -> dict[str, Any]:
        """Return section headers and clause IDs without dumping unnecessary raw text."""
        doc = self.get_document(doc_id)
        return {
            "doc_id": doc["doc_id"],
            "title": doc["title"],
            "source": doc["source"],
            "sha256": doc["sha256"],
            "section_count": len(doc["sections"]),
            "sections": [
                {
                    "clause_id": s["clause_id"],
                    "heading": s["heading"],
                    "char_count": len(s["text"]),
                }
                for s in doc["sections"]
            ],
        }

    def get_clause(self, doc_id: str, clause_id: str) -> dict[str, Any]:
        """Return verbatim clause text for `(doc_id, clause_id)`."""
        doc = self.get_document(doc_id)
        available = [s["clause_id"] for s in doc["sections"]]
        normalized = normalize_clause_id(clause_id, available)
        for sec in doc["sections"]:
            if sec["clause_id"] == normalized:
                return {
                    "doc_id": doc["doc_id"],
                    "title": doc["title"],
                    "clause_id": sec["clause_id"],
                    "heading": sec["heading"],
                    "text": sec["text"],
                    "sha256": hashlib.sha256(sec["text"].encode("utf-8")).hexdigest(),
                }
        raise ClauseNotFoundError(
            f"Clause '{normalized}' not found in document '{doc['doc_id']}'. "
            f"Available clauses: {available}"
        )

    def verify_citation(
        self,
        doc_id: str,
        clause_id: str,
        quoted_excerpt: str,
        threshold: float = 0.78,
    ) -> dict[str, Any]:
        """Deterministically verify whether `quoted_excerpt` is grounded in `clause_id`."""
        if not isinstance(quoted_excerpt, str) or not quoted_excerpt.strip():
            raise ValueError("quoted_excerpt must be a non-empty string.")

        clause = self.get_clause(doc_id, clause_id)
        canonical = clause["text"]
        norm_quote = _normalize_for_match(quoted_excerpt)
        norm_canon = _normalize_for_match(canonical)

        if not norm_canon:
            return {
                "doc_id": clause["doc_id"],
                "clause_id": clause["clause_id"],
                "verified": False,
                "similarity": 0.0,
                "match_type": "empty_clause",
                "canonical_text": canonical,
            }

        if norm_quote in norm_canon:
            return {
                "doc_id": clause["doc_id"],
                "clause_id": clause["clause_id"],
                "verified": True,
                "similarity": 1.0,
                "match_type": "exact_substring",
                "canonical_text": canonical,
            }

        # Sliding-window fuzzy ratio so short excerpts inside long clauses score fairly.
        q_len = len(norm_quote)
        if q_len >= len(norm_canon):
            best = difflib.SequenceMatcher(None, norm_quote, norm_canon).ratio()
        else:
            step = max(1, min(12, q_len // 6))
            best = 0.0
            for start in range(0, len(norm_canon) - q_len + 1, step):
                window = norm_canon[start : start + q_len]
                ratio = difflib.SequenceMatcher(None, norm_quote, window).ratio()
                if ratio > best:
                    best = ratio
                    if best >= 0.99:
                        break
            # Ensure tail window is also checked.
            tail_ratio = difflib.SequenceMatcher(None, norm_quote, norm_canon[-q_len:]).ratio()
            best = max(best, tail_ratio)

        score = round(best, 4)
        verified = score >= threshold
        return {
            "doc_id": clause["doc_id"],
            "clause_id": clause["clause_id"],
            "verified": verified,
            "similarity": score,
            "match_type": "fuzzy_match" if verified else "ungrounded",
            "canonical_text": canonical,
        }
