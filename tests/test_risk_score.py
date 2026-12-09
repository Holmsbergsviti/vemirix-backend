"""
Calibration tests for the risk score.

These are not example-based sanity checks; they are the **specification**. The
score is the entire free tier, so what it says about a repository has to be
decided deliberately and then pinned. A change to the weights, the decay or the
curve constant that alters any of these meanings fails the build, and should —
at which point the question is whether the new meaning is better, not whether
the test is inconvenient.

The previous formula failed most of these. It divided by a fixed ceiling of 40
and clipped, so two criticals -- or five highs, or a pile of lint -- all scored
exactly 100.
"""
from __future__ import annotations

import pytest

from app.ai.risk_score import SCORE_VERSION, compute_risk_score
from app.scanners.normalize import CanonicalFinding

# Confidence a scanner actually reports for each severity in practice.
_TYPICAL_CONFIDENCE = {
    "critical": 0.95, "high": 0.9, "medium": 0.75, "low": 0.7, "info": 0.55,
}


def repo(**counts: int) -> list[CanonicalFinding]:
    """A repository described by how many findings of each severity it has."""
    return [
        CanonicalFinding(
            scanner="test", category="secrets", severity=severity,
            confidence=_TYPICAL_CONFIDENCE[severity], title=f"{severity} {i}",
            description="", fingerprint=f"{severity}-{i}",
        )
        for severity, n in counts.items()
        for i in range(n)
    ]


# ── The anchors ───────────────────────────────────────────────────────────────

@pytest.mark.parametrize(("name", "findings", "low", "high"), [
    ("nothing found",                  repo(),                       0, 0),
    ("a single lint nit",              repo(low=1),                  0, 12),
    ("one medium finding",             repo(medium=1),               0, 25),
    ("hygiene debt, no exposure",      repo(medium=25, low=60),      0, 39),
    ("one SQL injection",              repo(high=1),                40, 62),
    ("one leaked live credential",     repo(critical=1),            80, 90),
    ("two leaked live credentials",    repo(critical=2),            90, 99),
    ("everything on fire",             repo(critical=42, high=80),  99, 100),
])
def test_calibration_anchor(name, findings, low, high):
    score = compute_risk_score(findings).score
    assert low <= score <= high, f"{name}: scored {score}, expected {low}-{high}"


def test_volume_of_noise_cannot_impersonate_an_emergency():
    """
    85 lint findings must not outrank one leaked credential.

    This is the failure that prompted the rewrite: the old formula scored a
    syntax-highlighting library at 97/Critical on the strength of its lint.
    """
    noise = compute_risk_score(repo(medium=25, low=60)).score
    exposure = compute_risk_score(repo(critical=1)).score
    assert noise < exposure - 40


# ── Properties the shape has to have ─────────────────────────────────────────

def test_score_is_monotonic_in_severity_count():
    previous = -1
    for n in range(0, 40):
        score = compute_risk_score(repo(critical=n)).score
        assert score >= previous, f"score fell when a critical was added at n={n}"
        previous = score


def test_the_last_mile_of_remediation_is_where_the_score_moves():
    """
    Getting from four criticals to zero is visible; getting from forty to four
    is not. Both are deliberate.

    Nineteen points separate "one critical" (81) from the ceiling, so the top
    of the scale cannot resolve large counts -- that is arithmetic, not a bug,
    and the severity counts carry what the score cannot. What the score must do
    is reward *elimination*, because for a leaked credential the difference
    between one and none is the difference between breached and not.
    """
    scores = {n: compute_risk_score(repo(critical=n)).score for n in (0, 1, 2, 4, 20, 40)}
    assert scores[0] == 0
    assert scores[4] - scores[2] >= 3
    assert scores[2] - scores[1] >= 10
    assert scores[1] - scores[0] >= 50
    # And the top of the scale is honestly flat rather than falsely precise.
    assert scores[40] - scores[4] <= 2


def test_fixing_findings_lowers_the_score():
    before = compute_risk_score(repo(critical=3, high=6, medium=20)).score
    after = compute_risk_score(repo(critical=1, high=2, medium=5)).score
    assert after < before


def test_severity_outranks_count():
    """One critical beats any quantity of mediums."""
    assert compute_risk_score(repo(critical=1)).score > compute_risk_score(repo(medium=200)).score


def test_lower_confidence_lowers_the_score():
    """Confidence scales each finding, rather than stepping the whole score."""
    def at(confidence: float) -> int:
        findings = repo(critical=2)
        for f in findings:
            f.confidence = confidence
        return compute_risk_score(findings).score

    assert at(0.55) < at(0.75) < at(0.95)


def test_ordering_does_not_change_the_score():
    """Decay must discount the weakest evidence, not whatever came last."""
    findings = repo(critical=1, high=3, medium=5)
    forwards = compute_risk_score(findings).score
    backwards = compute_risk_score(list(reversed(findings))).score
    assert forwards == backwards


def test_suppressed_findings_do_not_count():
    findings = repo(critical=2)
    findings[0].suppressed = True          # type: ignore[attr-defined]
    assert compute_risk_score(findings).score < compute_risk_score(repo(critical=2)).score


# ── Bands and bookkeeping ────────────────────────────────────────────────────

@pytest.mark.parametrize(("findings", "band"), [
    (repo(), "Minimal"),
    (repo(high=1), "Moderate"),
    (repo(critical=1), "Critical"),
])
def test_band_matches_score(findings, band):
    assert compute_risk_score(findings).label == band


def test_no_critical_means_no_critical_score():
    """
    Six highs scored 91 under version 2, above one leaked live credential (81),
    while the report said "0 critical" (toolshed, Dec 2026). The score is now
    capped at the top of the worst severity's band and still moves with fixes.
    """
    six = compute_risk_score(repo(high=6, low=1))
    assert 60 <= six.score <= 79 and six.label == "High"
    assert compute_risk_score(repo(high=5)).score < six.score
    assert compute_risk_score(repo(high=40)).score <= 79
    assert compute_risk_score(repo(medium=200)).score <= 59
    assert compute_risk_score(repo(critical=1)).score > compute_risk_score(repo(high=40)).score
    assert compute_risk_score(repo(critical=1, high=6)).label == "Critical"


def test_counts_are_reported_even_when_severities_are_absent():
    breakdown = compute_risk_score(repo(critical=1, low=2))
    assert (breakdown.critical_count, breakdown.high_count, breakdown.low_count) == (1, 0, 2)
    assert breakdown.info_count == 0


def test_breakdown_carries_the_score_version():
    """A score is only comparable with another of the same version."""
    assert compute_risk_score(repo(critical=1)).score_version == SCORE_VERSION
