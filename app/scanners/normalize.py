"""
Findings normalization.

Purpose:
- Converts raw scanner outputs into Vemirix's unified finding schema.
- Deduplicates obvious duplicates and standardizes severity/confidence fields.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from app.scanners.base import RawFinding


# ── Severity mapping ───────────────────────────────────────────────────────────

_SEVERITY_MAP: dict[str, str] = {
    # bandit
    "high": "high",
    "medium": "medium",
    "low": "low",
    # pip-audit / OSV
    "critical": "critical",
    "moderate": "medium",
    "important": "high",
    # internal
    "info": "info",
    "informational": "info",
    "none": "info",
}

_CONFIDENCE_MAP: dict[str, float] = {
    "high": 0.95,
    "medium": 0.75,
    "low": 0.55,
}


def _map_severity(raw: str) -> str:
    return _SEVERITY_MAP.get(raw.lower(), "medium")


def _map_confidence(raw: str | None) -> float:
    if raw is None:
        return 0.8
    return _CONFIDENCE_MAP.get(raw.lower(), 0.8)


# ── Secrets masking ────────────────────────────────────────────────────────────

# Patterns that look like actual secret values
_SECRET_PATTERNS = [
    re.compile(r"(ghp_[A-Za-z0-9]{36})", re.IGNORECASE),
    re.compile(r"(sk-[A-Za-z0-9]{20,})", re.IGNORECASE),
    re.compile(r"(AKIA[0-9A-Z]{16})", re.IGNORECASE),
    re.compile(r"((?:[A-Za-z0-9+/]{32,}={0,2}))"),  # base64-ish values
]


def _mask_evidence(evidence: str | None, category: str) -> str | None:
    if evidence is None or category != "secrets":
        return evidence
    result = evidence
    for pattern in _SECRET_PATTERNS:
        result = pattern.sub(lambda m: m.group(0)[:4] + "****REDACTED****", result)
    return result


# ── Canonical finding ──────────────────────────────────────────────────────────

@dataclass
class CanonicalFinding:
    """Normalized finding ready for DB insertion."""

    category: str
    severity: str
    confidence: float
    title: str
    description: str
    file_path: str | None
    line_start: int | None
    line_end: int | None
    evidence: str | None   # always masked for secrets
    remediation: str | None
    cve_id: str | None
    cvss_score: float | None
    fingerprint: str


# ── Normalization ──────────────────────────────────────────────────────────────

def normalize(raw_findings: list[RawFinding]) -> list[CanonicalFinding]:
    """Convert raw scanner outputs to canonical findings, deduplicating by fingerprint."""
    seen: set[str] = set()
    result: list[CanonicalFinding] = []

    for raw in raw_findings:
        fp = raw.fingerprint()
        if fp in seen:
            continue
        seen.add(fp)

        canonical = CanonicalFinding(
            category=raw.category,
            severity=_map_severity(raw.raw_severity),
            confidence=_map_confidence(raw.extra.get("confidence")),
            title=raw.title,
            description=raw.description,
            file_path=raw.file_path,
            line_start=raw.line_start,
            line_end=raw.line_end,
            evidence=_mask_evidence(raw.evidence, raw.category),
            remediation=raw.remediation,
            cve_id=raw.cve_id,
            cvss_score=raw.cvss_score,
            fingerprint=fp,
        )
        result.append(canonical)

    # Sort by severity (critical → info)
    _order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    result.sort(key=lambda f: _order.get(f.severity, 5))
    return result
