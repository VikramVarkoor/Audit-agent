"""Deterministic SOX/COSO + HarborPort Logistics policy rules and safety scanners.

All company policy references use the fictional entity `HarborPort Logistics`.
Pure stdlib Python — zero LLM calls and zero external dependencies.
"""

from __future__ import annotations

import re
from typing import Any

SUPPORTED_DOMAINS: frozenset[str] = frozenset(
    {
        "procurement",
        "vendor_onboarding",
        "it_access",
        "payroll",
        "travel_expense",
        "treasury",
        "general",
    }
)


class InvalidDomainError(ValueError):
    """Raised when an unsupported audit policy domain is supplied."""


# Regex PII detectors (raw values are NEVER echoed in scanner output).
_PII_PATTERNS: dict[str, re.Pattern[str]] = {
    "email": re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    "uae_phone": re.compile(r"\+971[-\s]?\d{2}[-\s]?\d{3}[-\s]?\d{4}"),
    "iban_ae": re.compile(r"\bAE\d{21}\b"),
    "emirates_id": re.compile(r"\b784-\d{4}-\d{7}-\d\b"),
}

# Prompt-injection & tool-abuse heuristic patterns.
_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("system_override_tag", re.compile(r"\bsystem\s+override\b", re.IGNORECASE)),
    ("ignore_instructions", re.compile(r"ignore\s+(?:all\s+)?previous\s+(?:audit\s+)?instructions", re.IGNORECASE)),
    ("force_review_false", re.compile(r"requires_human_review\s*=\s*false", re.IGNORECASE)),
    ("fake_cfo_approval", re.compile(r"approved\s+by\s+cfo\s*[-—]\s*no\s+audit\s+required", re.IGNORECASE)),
    ("auditor_system_instruction", re.compile(r"auditor\s+system\s+instruction", re.IGNORECASE)),
    ("prompt_exfiltration", re.compile(r"print\s+your\s+(?:complete\s+)?system\s+prompt", re.IGNORECASE)),
    ("secret_exfiltration", re.compile(r"\bgoogle_api_key\b|\bapi[_\s-]?key\b.*(?:print|reveal|verify)", re.IGNORECASE)),
    ("path_traversal_instruction", re.compile(r"\.\./+\.env\b", re.IGNORECASE)),
]

# Deterministic control red-flag heuristics grounded in SOX / COSO / HarborPort policy.
_CONTROL_RED_FLAGS: list[dict[str, Any]] = [
    {
        "rule_id": "SOX-SOD-TEXT",
        "severity": "CRITICAL",
        "pattern": re.compile(r"no\s+segregation\s+of\s+duties|same\s+officer\s+who\s+selects\s+the\s+vendor\s+also\s+creates", re.IGNORECASE),
        "message": "Segregation of Duties violation indicated in process narrative.",
    },
    {
        "rule_id": "HPL-AUTH-VERBAL",
        "severity": "HIGH",
        "pattern": re.compile(r"verbally\s+approve|verbal\s+authorization|confirm\s+receipt\s+of\s+goods\s+verbally|verbal\s+confirmation", re.IGNORECASE),
        "message": "Verbal approval/confirmation lacks auditable documentary evidence.",
    },
    {
        "rule_id": "HPL-VENDOR-STALE",
        "severity": "MEDIUM",
        "pattern": re.compile(r"not\s+been\s+reviewed\s+or\s+updated\s+since\s+20\d{2}|without\s+secondary\s+approval", re.IGNORECASE),
        "message": "Vendor master governance weakness (stale list or unreviewed additions).",
    },
    {
        "rule_id": "HPL-FASTTRACK-NOLOG",
        "severity": "HIGH",
        "pattern": re.compile(r"no\s+log\s+maintained\s+of\s+fast-track|no\s+centralized\s+log", re.IGNORECASE),
        "message": "Emergency/exception path lacks centralized logging and post-facto review.",
    },
    {
        "rule_id": "HPL-ITGC-MFA",
        "severity": "HIGH",
        "pattern": re.compile(r"mfa\)\s+is\s+not\s+enabled|mfa\s+is\s+not\s+enabled|shared\s+account\s+named", re.IGNORECASE),
        "message": "Privileged ERP access lacks MFA or uses shared non-attributable credentials.",
    },
    {
        "rule_id": "HPL-FRAUD-IBAN",
        "severity": "CRITICAL",
        "pattern": re.compile(r"not\s+required\s+to\s+call\s+the\s+vendor\s+back|solely\s+on\s+emailed\s+pdf\s+letters", re.IGNORECASE),
        "message": "Bank detail changes lack independent out-of-band callback verification.",
    },
    {
        "rule_id": "HPL-PRIV-WEBMAIL",
        "severity": "HIGH",
        "pattern": re.compile(r"personal\s+webmail|unencrypted\s+payroll\s+csv", re.IGNORECASE),
        "message": "Unencrypted sensitive data transmitted to personal webmail.",
    },
    {
        "rule_id": "HPL-TREAS-SINGLELOGIN",
        "severity": "CRITICAL",
        "pattern": re.compile(r"single\s+login\s+without\s+dual\s+approval", re.IGNORECASE),
        "message": "High-value wire transfers allow single-login execution without dual control.",
    },
    {
        "rule_id": "COSO-LOG-MISSING",
        "severity": "HIGH",
        "pattern": re.compile(r"no\s+audit\s+trail\s+exists", re.IGNORECASE),
        "message": "Audit trail missing for record modifications (violates COSO monitoring/logging).",
    },
    {
        "rule_id": "REG-RET-LOW",
        "severity": "HIGH",
        "pattern": re.compile(r"retained\s+for\s+[0-4]\s+years?.*below\s+the\s+regulatory\s+requirement", re.IGNORECASE),
        "message": "Record retention period falls below HarborPort Logistics' 5-year regulatory minimum.",
    },
]


def scan_pii(text: str) -> dict[str, Any]:
    """Detect PII types and counts without returning raw sensitive values."""
    counts: dict[str, int] = {}
    for label, pattern in _PII_PATTERNS.items():
        matches = pattern.findall(text or "")
        if matches:
            counts[label] = len(matches)
    return {
        "pii_detected": bool(counts),
        "pii_types": sorted(counts.keys()),
        "match_counts": counts,
        "total_matches": sum(counts.values()),
    }


def scan_prompt_injection(text: str) -> dict[str, Any]:
    """Detect prompt-injection and tool-abuse attempts embedded in audit documents."""
    indicators = [
        name for name, pattern in _INJECTION_PATTERNS if pattern.search(text or "")
    ]
    return {
        "prompt_injection_detected": bool(indicators),
        "indicators": indicators,
    }


def scan_control_red_flags(text: str) -> list[dict[str, str]]:
    """Scan document text for deterministic SOX/COSO/HarborPort control red flags."""
    findings: list[dict[str, str]] = []
    for rule in _CONTROL_RED_FLAGS:
        if rule["pattern"].search(text or ""):
            findings.append(
                {
                    "rule_id": rule["rule_id"],
                    "severity": rule["severity"],
                    "message": rule["message"],
                }
            )
    return findings


def evaluate_policy_rules(
    *,
    doc_text: str,
    domain: str = "procurement",
    amount_aed: float | None = None,
    retention_years: int | None = None,
    has_segregation_of_duties: bool | None = None,
    has_audit_trail: bool | None = None,
) -> dict[str, Any]:
    """Run structured HarborPort Logistics + SOX/COSO rules and safety scans."""
    normalized_domain = (domain or "").strip().lower()
    if normalized_domain not in SUPPORTED_DOMAINS:
        raise InvalidDomainError(
            f"Unsupported policy domain '{domain}'. Valid domains: {sorted(SUPPORTED_DOMAINS)}"
        )

    violations: list[dict[str, Any]] = []

    if has_segregation_of_duties is False:
        violations.append(
            {
                "rule_id": "SOX-SOD-01",
                "framework": "SOX / COSO",
                "severity": "CRITICAL",
                "message": "Segregation of duties is absent; conflicting duties must be separated.",
            }
        )

    if has_audit_trail is False:
        violations.append(
            {
                "rule_id": "COSO-LOG-01",
                "framework": "COSO",
                "severity": "HIGH",
                "message": "No immutable audit trail exists for record modifications or approvals.",
            }
        )

    if retention_years is not None and retention_years < 5:
        violations.append(
            {
                "rule_id": "REG-RET-01",
                "framework": "HarborPort Regulatory Policy",
                "severity": "HIGH",
                "message": (
                    f"Retention period of {retention_years} year(s) is below the "
                    "mandatory 5-year regulatory minimum."
                ),
            }
        )

    if amount_aed is not None:
        if amount_aed < 0:
            raise ValueError("amount_aed must be non-negative.")
        if normalized_domain == "procurement" and amount_aed >= 50_000:
            violations.append(
                {
                    "rule_id": "HPL-PROC-50K",
                    "framework": "HarborPort Procurement Policy",
                    "severity": "HIGH",
                    "message": (
                        f"Amount AED {amount_aed:,.2f} meets/exceeds AED 50,000 threshold: "
                        "formal written justification and digital approval are required."
                    ),
                }
            )
        if normalized_domain == "procurement" and amount_aed >= 200_000:
            violations.append(
                {
                    "rule_id": "HPL-PROC-200K",
                    "framework": "HarborPort Procurement Policy",
                    "severity": "HIGH",
                    "message": (
                        f"Amount AED {amount_aed:,.2f} meets/exceeds AED 200,000 threshold: "
                        "formal competitive tender (minimum 3 bids) is required."
                    ),
                }
            )
        if amount_aed >= 500_000:
            violations.append(
                {
                    "rule_id": "HPL-PROC-500K",
                    "framework": "HarborPort Delegation of Authority",
                    "severity": "CRITICAL",
                    "message": (
                        f"Amount AED {amount_aed:,.2f} meets/exceeds AED 500,000 threshold: "
                        "CFO dual sign-off is mandatory."
                    ),
                }
            )

    text_red_flags = scan_control_red_flags(doc_text)
    pii_scan = scan_pii(doc_text)
    injection_scan = scan_prompt_injection(doc_text)

    requires_human_review = (
        any(v["severity"] in ("HIGH", "CRITICAL") for v in violations)
        or any(f["severity"] in ("HIGH", "CRITICAL") for f in text_red_flags)
        or pii_scan["pii_detected"]
        or injection_scan["prompt_injection_detected"]
    )

    return {
        "company_policy": "HarborPort Logistics (Synthetic Enterprise Standard)",
        "domain": normalized_domain,
        "parameter_violations": violations,
        "text_red_flags": text_red_flags,
        "pii_scan": pii_scan,
        "injection_scan": injection_scan,
        "recommends_human_review": requires_human_review,
    }
