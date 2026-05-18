"""
Risk scoring logic.

Purpose:
- Computes a 0–100 risk score for a repo based on severity, confidence, and context.
- Produces a score that feels consistent and useful across scans over time.
"""
from __future__ import annotations

from dataclasses import dataclass

from app.scanners.normalize import CanonicalFinding

# Base weight per severity level
_SEVERITY_WEIGHTS: dict[str, float] = {
    "critical": 25.0,
    "high": 12.0,
    "medium": 5.0,
    "low": 1.5,
    "info": 0.3,
}

# Diminishing returns: each additional finding of the same severity adds less
_DIMINISHING_FACTOR = 0.85

# Max possible raw score (saturates around this)
_MAX_RAW = 120.0


@dataclass
class RiskBreakdown:
    score: int                          # 0–100
    label: str                          # "Critical" | "High" | "Moderate" | "Low" | "Minimal"
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    info_count: int
    top_contributors: list[str]         # titles of highest-impact findings


def _label(score: int) -> str:
    if score >= 80:
        return "Critical"
    if score >= 60:
        return "High"
    if score >= 40:
        return "Moderate"
    if score >= 20:
        return "Low"
    return "Minimal"


def compute_risk_score(findings: list[CanonicalFinding]) -> RiskBreakdown:
    """Compute a 0–100 risk score from a list of canonical findings."""
    if not findings:
        return RiskBreakdown(
            score=0, label="Minimal",
            critical_count=0, high_count=0, medium_count=0, low_count=0, info_count=0,
            top_contributors=[],
        )

    # Count by severity
    counts: dict[str, int] = {k: 0 for k in _SEVERITY_WEIGHTS}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    # Calculate weighted score with diminishing returns per severity bucket
    raw_score = 0.0
    for sev, base_weight in _SEVERITY_WEIGHTS.items():
        n = counts.get(sev, 0)
        if n == 0:
            continue
        # First finding = full weight, each subsequent × 0.85
        bucket_score = sum(base_weight * (_DIMINISHING_FACTOR ** i) for i in range(n))
        raw_score += bucket_score

    # Normalize to 0–100
    normalized = min(100, int((raw_score / _MAX_RAW) * 100))

    # Confidence adjustment: lower overall confidence reduces score slightly
    avg_confidence = sum(f.confidence for f in findings) / len(findings)
    if avg_confidence < 0.7:
        normalized = int(normalized * 0.9)

    # Top contributors: highest severity findings by title (up to 5)
    sorted_findings = sorted(
        [f for f in findings if not f.suppressed if hasattr(f, "suppressed") else True],
        key=lambda f: (
            ["critical", "high", "medium", "low", "info"].index(f.severity),
            -f.confidence,
        ),
    )
    top_contributors = [f.title for f in sorted_findings[:5]]

    return RiskBreakdown(
        score=normalized,
        label=_label(normalized),
        critical_count=counts["critical"],
        high_count=counts["high"],
        medium_count=counts["medium"],
        low_count=counts["low"],
        info_count=counts["info"],
        top_contributors=top_contributors,
    )
