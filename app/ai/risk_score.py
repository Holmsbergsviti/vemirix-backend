"""
Risk scoring logic.

Purpose:
- Computes a 0-100 risk score for a repo from its findings.
- Deterministic: no model participates, and the same commit always scores the
  same. That promise is on the marketing site and must stay true.

## What the number means

The score answers one question: **how exposed is this repository right now?**
It is not a code-quality grade and not a count of work outstanding. Volume of
lint is not exposure, and the calibration below encodes that.

Higher is worse. One leaked live credential is the anchor for "Critical".

## Why it is shaped this way

The previous version divided a weighted sum by a fixed ceiling of 40 and
clipped at 100. Two criticals reached 46.25, so **every repository with two
criticals, or five highs, scored exactly 100** - as did one with two hundred
findings. Measured against real packages, it rated Pygments, a syntax
highlighter, at 97/Critical on the strength of nine medium lint notes.

The replacement has three properties the old one lacked:

1. **No ceiling to hit.** The raw total is mapped through `1 - e^(-raw/k)`,
   which approaches 100 asymptotically. The score always moves when a finding
   is fixed, everywhere on the scale.
2. **Severity dominates volume.** A medium finding is worth 1/26th of a
   critical, and each severity bucket decays so that the tenth medium adds
   almost nothing. Noise cannot impersonate an emergency.
3. **Confidence is folded in per finding**, not applied as a cliff. The old
   code multiplied the whole score by 0.9 when mean confidence fell below 0.7,
   a step change that could never fire while every finding reported 0.80.

## Calibration

The constants were chosen by measurement, not taste. The anchors below are the
specification - `tests/test_risk_score.py` asserts every one of them, so a
change to the constants that breaks the intended meaning fails the build.

| Repository | Score | Band |
|---|---|---|
| Nothing found | 0 | Minimal |
| A single lint nit | 1 | Minimal |
| 25 medium + 60 low, no credentials | 17 | Minimal |
| One SQL injection | 48 | Moderate |
| One leaked live credential | 81 | Critical |
| Two leaked live credentials | 95 | Critical |
| 42 criticals and 80 highs | 100 | Critical |
| Six highs, nothing critical | 76 | High |

The score is capped at the top of the worst open severity's band: no critical
means at most 79, no high at most 59, and so on. Before version 3, six highs
scored 91, above one leaked live credential. The curve's constant scales with
the cap, so a single finding scores as before and every fix still moves the
number; only volume is held below the next band.

Measured against real packages: Pygments 60, Bandit 42, rich 9, stevedore 5.

## A limit worth stating

On a bounded 0-100 scale where one critical reads 81, nineteen points are left
to express everything worse. From roughly four criticals upward the score reads
99-100 and stops resolving: 4 and 40 are the same number. That is arithmetic,
not a defect in the curve, and no choice of constants avoids it without moving
the anchor.

The consequence is worth being explicit about, because it shapes what the score
is good for. It moves on the **last mile**:

    0 criticals   0
    1 critical   81
    2 criticals  95
    4 criticals  99
    40 criticals 99

Going from forty to four is invisible here; going from one to none is the whole
scale. For a leaked credential that is the right emphasis - one is the
difference between breached and not - but it means **the score is the wrong
place to look for remediation progress in bulk**. That belongs in the severity
counts and the scan-over-scan delta, which carry it without distortion.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field

from app.scanners.normalize import CanonicalFinding

# Points a single finding of each severity is worth at full confidence.
# The critical:high ratio is deliberately steep. A leaked live credential and a
# missing request timeout are not the same kind of fact about a codebase.
_SEVERITY_WEIGHTS: dict[str, float] = {
    "critical": 52.0,
    "high": 22.0,
    "medium": 2.0,
    "low": 0.4,
    "info": 0.05,
}

# Per-bucket decay: the nth finding of a severity is worth `decay ** (n-1)` of
# the first. Lower severities decay faster, because a long tail of lint says
# less about exposure with every entry, while a second leaked key says almost
# as much as the first.
_DECAY: dict[str, float] = {
    "critical": 0.85,
    "high": 0.80,
    "medium": 0.70,
    "low": 0.60,
    "info": 0.50,
}

# Curve constant for raw -> 0-100. Larger flattens the curve and lowers every
# score; it is set so one full-confidence critical lands just inside Critical.
_CURVE_K = 30.0

_SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")

# The highest score a repository can reach given its worst open severity: the
# top of that severity's band. Six highs used to reach 91, above one leaked
# live credential (81); a number in the Critical band with nothing critical
# open is volume impersonating an emergency, which this scale exists to stop.
_SCORE_CAP: dict[str, int] = {
    "critical": 100,
    "high": 79,
    "medium": 59,
    "low": 39,
    "info": 19,
}

# Bumped whenever the constants or the shape above change, so a score stored
# under an older formula is never silently compared with a newer one.
# 3 (Dec 2026): capped per worst severity (_SCORE_CAP).
SCORE_VERSION = 3


@dataclass
class RiskBreakdown:
    score: int                          # 0-100
    label: str                          # "Critical" | "High" | "Moderate" | "Low" | "Minimal"
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    info_count: int
    top_contributors: list[str] = field(default_factory=list)
    score_version: int = SCORE_VERSION


# The most a band can say for a given worst open severity. The score adds up
# volume (six highs reach 91), but "Critical risk" over "0 critical" reads as a
# contradiction: the band names the kind of problem, so it never claims a worse
# kind than any finding has. The number itself is left alone.
_BAND_CAP: dict[str | None, str] = {
    "critical": "Critical",
    "high": "High",
    "medium": "Moderate",
    "low": "Low",
    "info": "Minimal",
    None: "Minimal",
}
_BAND_ORDER = ("Minimal", "Low", "Moderate", "High", "Critical")


def worst_severity(severities) -> str | None:
    """The most severe of `severities` (any iterable of severity strings), or None."""
    present = set(severities)
    return next((s for s in _SEVERITY_ORDER if s in present), None)


def band_for_score(score: int, worst: str | None = "critical") -> str:
    """
    The band a 0-100 score falls in, capped at the worst open severity
    (`worst`, None when nothing is open). Public because the report service and
    the frontend both need it, and three copies of a threshold is how they drift.
    """
    band = _label(score)
    cap = _BAND_CAP.get(worst, "Critical")
    return band if _BAND_ORDER.index(band) <= _BAND_ORDER.index(cap) else cap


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


def _raw_total(findings: list[CanonicalFinding]) -> float:
    """
    Weighted, confidence-scaled, per-bucket-decayed sum of the findings.

    Within a bucket the most confident findings are counted first, so the decay
    discounts the weakest evidence rather than whichever happened to be last in
    the list. Without that, the score would depend on scanner ordering.
    """
    buckets: dict[str, list[float]] = {s: [] for s in _SEVERITY_ORDER}
    for f in findings:
        if getattr(f, "suppressed", False):
            continue
        buckets.setdefault(f.severity, []).append(max(0.0, min(1.0, f.confidence)))

    total = 0.0
    for severity, confidences in buckets.items():
        weight = _SEVERITY_WEIGHTS.get(severity, _SEVERITY_WEIGHTS["medium"])
        decay = _DECAY.get(severity, _DECAY["medium"])
        for i, confidence in enumerate(sorted(confidences, reverse=True)):
            total += weight * confidence * (decay ** i)
    return total


def compute_risk_score(findings: list[CanonicalFinding]) -> RiskBreakdown:
    """Compute a 0-100 risk score from a list of canonical findings."""
    counts = {s: 0 for s in _SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    if not findings:
        return RiskBreakdown(
            score=0, label="Minimal",
            critical_count=0, high_count=0, medium_count=0, low_count=0, info_count=0,
            top_contributors=[],
        )

    sorted_findings = sorted(
        (f for f in findings if not getattr(f, "suppressed", False)),
        key=lambda f: (_SEVERITY_ORDER.index(f.severity), -f.confidence),
    )
    worst = worst_severity(f.severity for f in sorted_findings)

    # The curve approaches the cap for the worst severity instead of 100. The
    # constant is scaled with the cap so the slope at zero is unchanged: one
    # finding scores as it did, and only a pile of them is held below the
    # next band. The score still moves with every fix.
    cap = _SCORE_CAP.get(worst, 100) if worst else 100
    k = _CURVE_K * cap / 100
    score = int(round(cap * (1 - math.exp(-_raw_total(findings) / k))))
    score = max(0, min(cap, score))

    return RiskBreakdown(
        score=score,
        label=band_for_score(score, worst),
        critical_count=counts["critical"],
        high_count=counts["high"],
        medium_count=counts["medium"],
        low_count=counts["low"],
        info_count=counts["info"],
        top_contributors=[f.title for f in sorted_findings[:5]],
    )
