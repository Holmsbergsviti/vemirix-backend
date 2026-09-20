"""
Dependency scanner tests.

Fixtures here mirror the shape OSV actually returns, taken from a real
response. The previous version of this file invented `{"score": "7.5"}`; OSV
sends a CVSS vector string, so the fixture asserted the same wrong belief the
code held and the bug it should have caught survived to production.

Covers:
- requirements.txt / pyproject.toml / lockfile resolution
- severity derived from a CVSS vector, from a GitHub label, and when absent
- OSV lookup wired into RawFinding output (the network call is mocked)
- dependencies that cannot be resolved are reported, not passed over
"""
from __future__ import annotations

from pathlib import Path

import pytest

from app.scanners.python import deps as deps_module
from app.scanners.python.deps import DepsScanner, _cvss_to_severity, _severity_for

# A real OSV response body, trimmed. Note `score` is a vector, not a number.
DOTENV_VULN = {
    "id": "GHSA-mf9w-mj56-hr94",
    "summary": "python-dotenv: Symlink following in set_key allows arbitrary file overwrite",
    "details": "The rewrite() context manager follows symbolic links...",
    "aliases": ["CVE-2026-28684", "PYSEC-2026-2270"],
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:L/AC:L/PR:L/UI:R/S:U/C:N/I:H/A:H"}],
    "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.2.2"}]}]}],
}


# ── Severity ──────────────────────────────────────────────────────────────────

def test_cvss_to_severity_bands():
    assert _cvss_to_severity(9.5) == "critical"
    assert _cvss_to_severity(7.5) == "high"
    assert _cvss_to_severity(5.0) == "medium"
    assert _cvss_to_severity(1.0) == "low"
    assert _cvss_to_severity(None) == "medium"


def test_severity_is_computed_from_the_cvss_vector():
    severity, score, confidence, basis = _severity_for(DOTENV_VULN)
    assert (severity, score, confidence) == ("medium", 6.6, "high")
    assert "6.6" in basis


def test_a_critical_advisory_is_not_flattened_to_medium():
    """The bug this file exists for: every advisory used to come out medium."""
    vuln = {"severity": [{"type": "CVSS_V3",
                          "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}
    severity, score, _, _ = _severity_for(vuln)
    assert severity == "critical"
    assert score == 9.8


def test_falls_back_to_the_advisory_label_when_cvss_is_unparseable():
    """CVSS v4 advisories carry no v3 vector; GitHub's own label still applies."""
    vuln = {
        "severity": [{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N"}],
        "affected": [{"database_specific": {"severity": "HIGH"}}],
    }
    severity, score, confidence, basis = _severity_for(vuln)
    assert (severity, score, confidence) == ("high", None, "high")
    assert "no parseable CVSS" in basis


def test_missing_severity_is_declared_rather_than_asserted():
    severity, score, confidence, basis = _severity_for({"id": "X"})
    assert (severity, score, confidence) == ("medium", None, "low")
    assert "defaulted" in basis


# ── Resolution ────────────────────────────────────────────────────────────────

def test_parse_requirements_separates_pins_from_ranges(tmp_path: Path):
    req = tmp_path / "requirements.txt"
    req.write_text(
        "requests==2.19.0\n# a comment\n-r other.txt\njinja2==2.10\n"
        "flask>=2.0\nurllib3~=1.26\nboto3\n"
    )
    pinned, loose = deps_module._parse_requirements_txt(req)
    assert pinned == {"requests": "2.19.0", "jinja2": "2.10"}
    assert loose == {"flask", "urllib3", "boto3"}


def test_lockfile_overrides_a_manifest_range(tmp_path: Path):
    """A lockfile records what is installed; a manifest records what is allowed."""
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "x"\ndependencies = ["python-dotenv>=1.0.1"]\n'
    )
    (tmp_path / "uv.lock").write_text(
        '[[package]]\nname = "python-dotenv"\nversion = "1.0.1"\n'
    )
    resolved, unresolved, source, _manifest = DepsScanner(tmp_path)._collect()
    assert resolved == {"python-dotenv": "1.0.1"}
    assert unresolved == set()
    assert source == "uv.lock"


def test_unresolved_dependencies_are_reported_not_silently_skipped(tmp_path: Path, monkeypatch):
    """
    An empty dependency report reads as a clean bill of health. It must not be
    what a project gets for declaring ranges without a lockfile -- which is how
    most modern Python projects are laid out.
    """
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "x"\ndependencies = ["python-dotenv>=1.0.1", "httpx>=0.27"]\n'
    )
    monkeypatch.setattr(deps_module, "_query_osv", lambda p, v: [])
    findings = DepsScanner(tmp_path).scan()
    assert len(findings) == 1
    assert "not pinned" in findings[0].title
    assert "python-dotenv" in findings[0].evidence
    assert findings[0].severity == "low"


# ── End to end ────────────────────────────────────────────────────────────────

def test_scanner_reports_a_vulnerable_package(tmp_path: Path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("python-dotenv==1.0.1\n")

    def fake_query(package: str, version: str):
        assert (package, version) == ("python-dotenv", "1.0.1")
        return [DOTENV_VULN]

    monkeypatch.setattr(deps_module, "_query_osv", fake_query)

    findings = DepsScanner(tmp_path).scan()
    assert len(findings) == 1
    f = findings[0]
    assert f.category == "dependencies"
    assert f.severity == "medium"           # 6.6
    assert f.cvss_score == 6.6              # used to be None, always
    assert f.cve_id == "CVE-2026-28684"
    assert "1.2.2" in (f.remediation or "")
    assert "python-dotenv" in f.title


def test_scanner_clean_when_nothing_is_vulnerable(tmp_path: Path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("requests==2.31.0\n")
    monkeypatch.setattr(deps_module, "_query_osv", lambda p, v: [])
    assert DepsScanner(tmp_path).scan() == []


@pytest.mark.parametrize("lockname,content,expected", [
    ("poetry.lock", '[[package]]\nname = "requests"\nversion = "2.19.0"\n', {"requests": "2.19.0"}),
    ("Pipfile.lock", '{"default": {"requests": {"version": "==2.19.0"}}}', {"requests": "2.19.0"}),
])
def test_lockfile_formats(tmp_path: Path, lockname, content, expected):
    (tmp_path / lockname).write_text(content)
    assert deps_module._parse_lockfile(tmp_path / lockname) == expected
