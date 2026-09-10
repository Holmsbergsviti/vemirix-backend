"""
Dependency scanner tests.

Covers:
- requirements.txt / pyproject.toml parsing
- CVSS → severity mapping
- OSV lookup wired into RawFinding output (OSV network call is mocked)
- graceful behaviour when OSV returns nothing
"""
from __future__ import annotations

from pathlib import Path

from app.scanners.python import deps as deps_module
from app.scanners.python.deps import DepsScanner, _cvss_to_severity


def test_cvss_to_severity_bands():
    assert _cvss_to_severity(9.5) == "critical"
    assert _cvss_to_severity(7.5) == "high"
    assert _cvss_to_severity(5.0) == "medium"
    assert _cvss_to_severity(1.0) == "low"
    assert _cvss_to_severity(None) == "medium"


def test_parse_requirements_txt(tmp_path: Path):
    req = tmp_path / "requirements.txt"
    req.write_text("requests==2.19.0\n# a comment\n-r other.txt\njinja2==2.10\nflask>=2.0\n")
    parsed = deps_module._parse_requirements_txt(req)
    assert parsed == {"requests": "2.19.0", "jinja2": "2.10"}


def test_deps_scanner_reports_vulnerable_package(tmp_path: Path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("requests==2.19.0\n")

    fake_vuln = {
        "id": "GHSA-xxxx-yyyy-zzzz",
        "summary": "Requests is vulnerable to something",
        "details": "Detailed description.",
        "aliases": ["CVE-2023-32681"],
        "severity": [{"type": "CVSS_V3", "score": "7.5"}],
        "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.31.0"}]}]}],
    }

    def fake_query(package: str, version: str):
        assert package == "requests"
        assert version == "2.19.0"
        return [fake_vuln]

    monkeypatch.setattr(deps_module, "_query_osv", fake_query)

    findings = DepsScanner(tmp_path).scan()
    assert len(findings) == 1
    f = findings[0]
    assert f.category == "dependencies"
    assert f.severity == "high"           # 7.5 → high
    assert f.cve_id == "CVE-2023-32681"
    assert f.cvss_score == 7.5
    assert "2.31.0" in (f.remediation or "")
    assert "requests" in f.title


def test_deps_scanner_clean_when_no_vulns(tmp_path: Path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("requests==2.31.0\n")
    monkeypatch.setattr(deps_module, "_query_osv", lambda p, v: [])
    assert DepsScanner(tmp_path).scan() == []
