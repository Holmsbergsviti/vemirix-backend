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

from app.ai.risk_score import compute_risk_score
from app.scanners.base import RawFinding
from app.scanners.normalize import normalize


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


# ── Masking is not conditional on category ────────────────────────────────────
#
# Regression tests for the defect found on 20.09.2026: _mask_evidence() only
# ran when category == "secrets", so Bandit's hardcoded-password checks (filed
# under "auth") persisted the raw source line — the credential in clear text —
# to the database and rendered it in the UI.

def test_auth_category_evidence_is_masked():
    raw = _raw(category="auth", evidence='PASSWORD = "hunter2correcthorse"')
    findings = normalize([raw])
    assert "hunter2correcthorse" not in findings[0].evidence
    assert "REDACTED" in findings[0].evidence.upper()


def test_named_credential_masked_in_every_category():
    token = "ghp_7Bn2QwE9rT4yU6iO1pA3sD5fG8hJ0kL2zX4c"
    for category in ("secrets", "auth", "sast", "configuration", "other"):
        findings = normalize([_raw(category=category, evidence=f"client = Github({token})")])
        assert token not in findings[0].evidence, category


def test_sast_evidence_stays_readable():
    """Masking must not mangle ordinary code into uselessness."""
    code = "subprocess.run(cmd, shell=True)"
    findings = normalize([_raw(category="sast", evidence=code)])
    assert findings[0].evidence == code


# ── Confidence comes from the scanner, not the dataclass default ──────────────

def test_confidence_is_read_from_scanner_judgement():
    for label, expected in (("high", 0.95), ("medium", 0.75), ("low", 0.55)):
        findings = normalize([_raw(extra={"confidence": label})])
        assert findings[0].confidence == expected, label


def test_confidence_falls_back_when_scanner_is_silent():
    findings = normalize([_raw(confidence=0.42)])
    assert findings[0].confidence == 0.42


# ── One credential, one finding ───────────────────────────────────────────────

def test_credential_duplicates_collapse_to_most_specific():
    """
    Four detectors firing on one hardcoded key is one problem and one fix.
    The most specific detector wins because it names what to rotate.
    """
    from app.scanners.base import (
        SPECIFICITY_ENTROPY,
        SPECIFICITY_KEYWORD_ASSIGNMENT,
        SPECIFICITY_NAMED_CREDENTIAL,
    )
    findings = normalize([
        _raw(category="secrets", title="High-entropy string", severity="medium",
             specificity=SPECIFICITY_ENTROPY),
        _raw(category="secrets", title="Generic password in assignment", severity="high",
             specificity=SPECIFICITY_KEYWORD_ASSIGNMENT),
        _raw(category="secrets", title="Stripe Secret Key detected", severity="critical",
             specificity=SPECIFICITY_NAMED_CREDENTIAL),
    ])
    assert len(findings) == 1
    assert findings[0].title == "Stripe Secret Key detected"


def test_distinct_sast_findings_on_one_line_are_both_kept():
    """
    requests.get(url, verify=False) is a TLS failure AND a missing timeout.
    Collapsing them would hide one problem behind another.
    """
    findings = normalize([
        _raw(category="configuration", title="request_with_no_cert_validation (B501)"),
        _raw(category="sast", title="request_without_timeout (B113)"),
    ])
    assert len(findings) == 2
