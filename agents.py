"""Backwards-compatible CrewAI agent factories delegating to `crew.orchestrator`."""

from __future__ import annotations

from typing import Any

from crew.orchestrator import create_audit_agents, get_audit_llm


def get_llm() -> Any:
    """Return configured CrewAI native Gemini LLM (`AUDIT_MODEL` or `gemini/gemini-3.5-flash-lite`)."""
    return get_audit_llm()


def create_agents() -> tuple[Any, Any, Any, Any]:
    """Create the 4 capped, least-privilege audit crew agents."""
    return create_audit_agents(verbose=True)
