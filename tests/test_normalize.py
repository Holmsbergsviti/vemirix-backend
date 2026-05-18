"""
Tests for the scanner normalization layer and risk scoring.

Covers:
- normalize() happy path
- fingerprint stability (same input → same fingerprint)
- fingerprint uniqueness (different location → different fingerprint)
- secrets evidence masking
- deduplication (same fingerprint = one canonical finding)
- RiskScore calculation
"""
from __future__ import annotations

import pytest

from app.scanners.base import RawFinding
from app.scanners.normalize import normalize
from app.ai.risk_score import compute_risk_score


def _raw(**kwargs) -> RawFinding:
    defaults = dict(
        scanner="test",
        category="sast",
        title="Test Issue",
        description="A test finding",
        severity="medium",
        confidence=0.8,
        file_path="app/main.py",
        line_start=10,
        evidence="some code here",
    )
    defaults.update(kwargs)
    return RawFinding(**defaults)


def test_normalize_returns_canonical():
    findings = normalize([_raw()])
    assert len(findings) == 1
    f = findings[0]
    assert f.category == "sast"
    assert f.severity == "medium"
    assert f.fingerprint  # non-empty


def test_fingerprint_is_stable():
    f1 = normalize([_raw()])
    f2 = normalize([_raw()])
    assert f1[0].fingerprint == f2[0].fingerprint


def test_fingerprint_differs_by_location():
    f1 = normalize([_raw(file_path="a.py", line_start=1)])
    f2 = normalize([_raw(file_path="b.py", line_start=1)])
    assert f1[0].fingerprint != f2[0].fingerprint


def test_deduplication():
    raw = _raw()
    findings = normalize([raw, raw, raw])
    assert len(findings) == 1


def test_secrets_evidence_masked():
    raw = _raw(category="secrets", evidence="sk-realkey12345")
    findings = normalize([raw])
    assert "sk-realkey12345" not in findings[0].evidence
    assert "REDACTED" in findings[0].evidence.upper()


def test_severity_normalization():
    for sev in ("critical", "high", "medium", "low", "info"):
        f = normalize([_raw(severity=sev)])
        assert f[0].severity == sev


def test_normalize_empty():
    assert normalize([]) == []


# ── Risk Score Tests ──────────────────────────────────────────────────────────

def test_risk_score_zero_findings():
    result = compute_risk_score([])
    assert result.score == 0


def test_risk_score_max_one_critical():
    from app.scanners.normalize import CanonicalFinding
    findings = [
        CanonicalFinding(
            scanner="s", category="secrets", title="Key", description="",
            severity="critical", confidence=1.0, fingerprint="abc",
        )
    ]
    result = compute_risk_score(findings)
    assert result.score > 50
    assert result.critical_count == 1


def test_risk_score_is_capped_at_100():
    from app.scanners.normalize import CanonicalFinding
    findings = [
        CanonicalFinding(
            scanner="s", category="sast", title=f"Issue {i}", description="",
            severity="critical", confidence=1.0, fingerprint=f"fp{i}",
        )
        for i in range(50)
    ]
    result = compute_risk_score(findings)
    assert result.score <= 100


def test_risk_score_low_confidence_reduces_score():
    from app.scanners.normalize import CanonicalFinding
    high_conf = [
        CanonicalFinding(
            scanner="s", category="sast", title="Issue", description="",
            severity="high", confidence=1.0, fingerprint="fp1",
        )
    ]
    low_conf = [
        CanonicalFinding(
            scanner="s", category="sast", title="Issue", description="",
            severity="high", confidence=0.2, fingerprint="fp1",
        )
    ]
    r1 = compute_risk_score(high_conf)
    r2 = compute_risk_score(low_conf)
    assert r1.score > r2.score
