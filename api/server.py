"""Lightweight single-worker FastAPI backend for AI Audit Risk Analyzer (v2-prod).

Run locally:
    ./venv/bin/python -m uvicorn api.server:app --host 127.0.0.1 --port 8000
"""

from __future__ import annotations

import math
import os
import re
import socket
import tempfile
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Callable, Literal
from urllib.parse import urlparse

# MUST run before importing crewai / OpenInference instrumentors.
os.environ.setdefault("CREWAI_DISABLE_TELEMETRY", "true")
os.environ.setdefault("CREWAI_TRACING_ENABLED", "false")

from dotenv import load_dotenv
from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

REPO_ROOT = Path(__file__).resolve().parent.parent
UI_DIR = REPO_ROOT / "ui"
SAMPLE_PROCUREMENT_PATH = REPO_ROOT / "sample_docs" / "procurement_process.txt"
load_dotenv(dotenv_path=REPO_ROOT / ".env")

from crew.orchestrator import DEFAULT_AUDIT_MODEL, configure_crewai_runtime, run_audit

configure_crewai_runtime()

from schemas.audit import AuditReport
from services.ingestion import (
    ALLOWED_EXTENSIONS,
    MAX_DOCUMENT_BYTES,
    DocumentTooLargeError,
    EmptyDocumentError,
    UnsupportedFileTypeError,
)
from services.repository import AuditRepository
from services.telemetry import init_telemetry


class ReviewDecisionRequest(BaseModel):
    decision: Literal["APPROVED", "REJECTED"]
    reviewer: str = Field(min_length=1, max_length=120)
    notes: str | None = Field(default=None, max_length=2000)


class HealthResponse(BaseModel):
    status: Literal["ok", "degraded"]
    db_ok: bool
    mcp_url: str | None
    mcp_reachable: bool
    phoenix_endpoint: str | None
    model: str


class AuditListResponse(BaseModel):
    count: int
    items: list[dict[str, Any]]


_RATE_LIMIT_MARKERS = (
    "429",
    "resource_exhausted",
    "rate limit",
    "ratelimit",
    "too many requests",
    "quota exceeded",
)
_DAILY_QUOTA_MARKERS = (
    "per day",
    "perday",
    "requests per day",
    "generaterequestsperday",
    "daily quota",
    "rpd",
)
_RETRY_DELAY_PATTERNS = (
    re.compile(r"['\"]?retryDelay['\"]?\s*[:=]\s*['\"]?(\d+(?:\.\d+)?)\s*s", re.IGNORECASE),
    re.compile(r"['\"]?retry_after['\"]?\s*[:=]\s*['\"]?(\d+(?:\.\d+)?)", re.IGNORECASE),
    re.compile(r"retry\s+(?:in|after)\s+(\d+(?:\.\d+)?)\s*s", re.IGNORECASE),
)


def _iter_exception_messages(exc: Exception) -> str:
    parts: list[str] = []
    seen: set[int] = set()
    cur: BaseException | None = exc
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        parts.append(str(cur))
        cur = cur.__cause__ or cur.__context__
    return "\n".join(parts)


def extract_rate_limit_info(exc: Exception) -> tuple[bool, int, bool]:
    """Inspect an exception chain for upstream 429 / RESOURCE_EXHAUSTED limits.

    Returns `(is_rate_limit, retry_after_seconds, is_daily_quota)`.
    """
    combined = _iter_exception_messages(exc)
    low = combined.lower()
    if not any(m in low for m in _RATE_LIMIT_MARKERS):
        return False, 0, False

    retry_after = 45
    for pat in _RETRY_DELAY_PATTERNS:
        match = pat.search(combined)
        if match:
            try:
                parsed = math.ceil(float(match.group(1)))
                retry_after = max(5, min(300, parsed))
            except ValueError:
                retry_after = 45
            break

    is_daily = any(m in low for m in _DAILY_QUOTA_MARKERS) and (
        "perminute" not in low.replace(" ", "").replace("_", "")
        or "perday" in low.replace(" ", "").replace("_", "")
    )
    return True, retry_after, is_daily


_UNAVAILABLE_MARKERS = (
    "503",
    "unavailable",
    "overloaded",
    "service unavailable",
    "high demand",
    "temporarily unavailable",
)


def is_service_unavailable_error(exc: Exception) -> bool:
    """Detect upstream Gemini 503 UNAVAILABLE / overloaded errors across exception chains."""
    low = _iter_exception_messages(exc).lower()
    return any(m in low for m in _UNAVAILABLE_MARKERS)


def check_mcp_reachable(mcp_url: str | None, timeout: float = 1.5) -> bool:
    """Lightweight TCP reachability check — never raises if MCP server is offline."""
    if not mcp_url:
        return False
    try:
        parsed = urlparse(mcp_url)
        host = parsed.hostname
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if not host:
            return False
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def create_app(
    *,
    db_path: str | Path | None = None,
    audit_runner: Callable[..., AuditReport] | None = None,
    enable_telemetry: bool | None = None,
) -> FastAPI:
    """Build configured FastAPI instance (supports DI for deterministic tests)."""
    repo = AuditRepository(db_path=db_path)
    runner = audit_runner or run_audit

    if enable_telemetry is None:
        resolved_telemetry = os.getenv("AUDIT_DISABLE_TELEMETRY_INIT", "").lower() != "true"
    else:
        resolved_telemetry = enable_telemetry

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        repo.init_db()
        if resolved_telemetry:
            endpoint = os.getenv("PHOENIX_COLLECTOR_ENDPOINT", "").strip() or None
            init_telemetry(endpoint=endpoint, enable_exporter=bool(endpoint))
        yield

    application = FastAPI(
        title="AI Audit Risk Analyzer API",
        version="2.0.0-prod",
        description="HarborPort Logistics multi-agent audit API with typed schemas, MCP v2 tools, HITL gates, and OpenInference tracing.",
        lifespan=lifespan,
    )
    application.state.repo = repo

    if UI_DIR.is_dir():
        application.mount("/static", StaticFiles(directory=str(UI_DIR)), name="static")

    @application.get("/", include_in_schema=False)
    def serve_workbench() -> FileResponse:
        index_path = UI_DIR / "index.html"
        if not index_path.is_file():
            raise HTTPException(status_code=404, detail="Workbench UI not found.")
        return FileResponse(str(index_path), media_type="text/html; charset=utf-8")

    @application.get("/v1/samples/procurement")
    def get_sample_procurement() -> FileResponse:
        if not SAMPLE_PROCUREMENT_PATH.is_file():
            raise HTTPException(status_code=404, detail="Sample procurement document not found.")
        return FileResponse(
            str(SAMPLE_PROCUREMENT_PATH),
            media_type="text/plain; charset=utf-8",
            filename="procurement_process.txt",
        )

    @application.get("/health", response_model=HealthResponse)
    def health() -> HealthResponse:
        db_ok = repo.ping()
        mcp_url = os.getenv("MCP_SERVER_URL", "http://127.0.0.1:8001/mcp").strip() or None
        mcp_ok = check_mcp_reachable(mcp_url)
        phoenix_endpoint = os.getenv("PHOENIX_COLLECTOR_ENDPOINT", "").strip() or None
        model = os.getenv("AUDIT_MODEL") or DEFAULT_AUDIT_MODEL
        status: Literal["ok", "degraded"] = "ok" if (db_ok and mcp_ok) else "degraded"
        return HealthResponse(
            status=status,
            db_ok=db_ok,
            mcp_url=mcp_url,
            mcp_reachable=mcp_ok,
            phoenix_endpoint=phoenix_endpoint,
            model=model,
        )

    @application.post("/v1/audits", response_model=AuditReport)
    def create_audit(file: UploadFile = File(...)) -> AuditReport:
        filename = Path(file.filename or "upload.txt").name
        ext = Path(filename).suffix.lower()
        if ext not in ALLOWED_EXTENSIONS:
            raise HTTPException(
                status_code=422,
                detail=f"Unsupported file type '{ext}'. Allowed types: {sorted(ALLOWED_EXTENSIONS)}",
            )

        payload = file.file.read(MAX_DOCUMENT_BYTES + 1)
        if len(payload) > MAX_DOCUMENT_BYTES:
            raise HTTPException(
                status_code=422,
                detail=f"Document exceeds maximum allowed size ({MAX_DOCUMENT_BYTES:,} bytes).",
            )
        if not payload:
            raise HTTPException(
                status_code=422,
                detail="Uploaded file is empty (0 bytes).",
            )
        if ext in (".txt", ".md") and not payload.decode("utf-8", errors="replace").strip():
            raise HTTPException(
                status_code=422,
                detail="Document contains no readable text (empty or whitespace-only).",
            )

        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(delete=False, suffix=ext) as tmp:
                tmp.write(payload)
                tmp_path = Path(tmp.name)

            mcp_url = os.getenv("MCP_SERVER_URL", "").strip() or None
            model = os.getenv("AUDIT_MODEL") or DEFAULT_AUDIT_MODEL
            report = runner(
                file_path=tmp_path,
                filename=filename,
                model=model,
                mcp_url=mcp_url if check_mcp_reachable(mcp_url) else None,
                enable_telemetry=resolved_telemetry,
                persist_index=True,
                raise_on_empty=True,
            )
            repo.save_report(report)
            return report
        except (EmptyDocumentError, DocumentTooLargeError, UnsupportedFileTypeError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except Exception as exc:
            is_rl, retry_after, is_daily = extract_rate_limit_info(exc)
            if is_rl:
                return JSONResponse(
                    status_code=429,
                    content={
                        "detail": (
                            f"Upstream LLM rate limit exceeded (429 RESOURCE_EXHAUSTED). "
                            f"Retry after {retry_after}s."
                        ),
                        "retry_after": retry_after,
                        "is_daily_quota": is_daily,
                    },
                    headers={"Retry-After": str(retry_after)},
                )
            if is_service_unavailable_error(exc):
                return JSONResponse(
                    status_code=503,
                    content={
                        "detail": (
                            "Upstream LLM service is temporarily unavailable or overloaded "
                            "(503 UNAVAILABLE). Please retry shortly."
                        ),
                        "retry_after": 15,
                    },
                    headers={"Retry-After": "15"},
                )
            raise
        finally:
            if tmp_path is not None and tmp_path.exists():
                tmp_path.unlink(missing_ok=True)

    @application.get("/v1/audits", response_model=AuditListResponse)
    def list_audits(limit: int = Query(default=50, ge=1, le=200)) -> AuditListResponse:
        items = repo.list_reports(limit=limit)
        return AuditListResponse(count=len(items), items=items)

    @application.get("/v1/audits/{audit_id}", response_model=AuditReport)
    def get_audit(audit_id: str) -> AuditReport:
        report = repo.get_report(audit_id)
        if report is None:
            raise HTTPException(status_code=404, detail=f"Audit '{audit_id}' not found.")
        return report

    @application.post("/v1/audits/{audit_id}/review", response_model=AuditReport)
    def review_audit(audit_id: str, body: ReviewDecisionRequest) -> AuditReport:
        updated = repo.record_human_review(
            audit_id,
            decision=body.decision,
            reviewer=body.reviewer,
            notes=body.notes,
        )
        if updated is None:
            raise HTTPException(status_code=404, detail=f"Audit '{audit_id}' not found.")
        return updated

    return application


app = create_app()
