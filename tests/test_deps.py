"""
Dependency scanner tests.

Fixtures mirror the shapes the real files and the real API use. The previous
version of this file invented `{"score": "7.5"}`; OSV sends a CVSS vector
string, so the fixture asserted the same wrong belief the code held and the bug
it should have caught survived to production.

Covers:
- manifest and lockfile parsing for every supported ecosystem
- lockfiles winning over manifests, and unresolved ranges being reported
- severity from a CVSS vector, from a GitHub label, and when absent
- OSV lookup wired into RawFinding output (the network call is mocked)
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.scanners.ecosystems import normalize_version, parse_lockfile, parse_manifest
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
    assert (severity, score) == ("critical", 9.8)


def test_falls_back_to_the_advisory_label_when_cvss_is_unparseable():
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


# ── Ecosystems ────────────────────────────────────────────────────────────────

LOCKFILE_CASES = [
    ("package-lock.json", "npm", json.dumps({"lockfileVersion": 3, "packages": {
        "": {"name": "app", "version": "1.0.0"},
        "node_modules/express": {"version": "4.17.1"},
        "node_modules/@babel/core": {"version": "7.23.0"}}}),
     {"express": "4.17.1", "@babel/core": "7.23.0"}),
    ("yarn.lock", "npm",
     'express@^4.17.1:\n  version "4.17.1"\n  resolved "https://..."\n',
     {"express": "4.17.1"}),
    ("go.mod", "Go",
     "module example.com/a\n\ngo 1.22\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.1\n"
     "\tgolang.org/x/crypto v0.17.0 // indirect\n)\n",
     {"github.com/gin-gonic/gin": "1.9.1", "golang.org/x/crypto": "0.17.0"}),
    ("Gemfile.lock", "RubyGems",
     "GEM\n  remote: https://rubygems.org/\n  specs:\n    actionpack (7.0.4)\n"
     "      rack (>= 2.2.0)\n    nokogiri (1.13.10)\n",
     {"actionpack": "7.0.4", "nokogiri": "1.13.10"}),
    ("Cargo.lock", "crates.io",
     '[[package]]\nname = "serde"\nversion = "1.0.193"\n',
     {"serde": "1.0.193"}),
    ("composer.lock", "Packagist",
     json.dumps({"packages": [{"name": "monolog/monolog", "version": "v2.9.1"}]}),
     {"monolog/monolog": "2.9.1"}),
    ("packages.lock.json", "NuGet",
     json.dumps({"dependencies": {"net8.0": {"Newtonsoft.Json": {"resolved": "13.0.1"}}}}),
     {"newtonsoft.json": "13.0.1"}),
    ("poetry.lock", "PyPI",
     '[[package]]\nname = "requests"\nversion = "2.19.0"\n',
     {"requests": "2.19.0"}),
    ("Pipfile.lock", "PyPI",
     json.dumps({"default": {"requests": {"version": "==2.19.0"}}}),
     {"requests": "2.19.0"}),
    ("pubspec.lock", "Pub",
     'packages:\n'
     '  http:\n'
     '    dependency: "direct main"\n'
     '    description:\n'
     '      name: http\n'
     '    source: hosted\n'
     '    version: "1.2.0"\n'
     '  path_provider:\n'
     '    dependency: transitive\n'
     '    source: hosted\n'
     '    version: "2.1.1"\n',
     {"http": "1.2.0", "path_provider": "2.1.1"}),
    ("mix.lock", "Hex",
     '%{\n'
     '  "plug": {:hex, :plug, "1.14.0", "hash", [:mix], [], "hexpm", "hash2"},\n'
     '  "jason": {:hex, :jason, "1.4.1", "hash", [:mix], [], "hexpm", "hash2"},\n'
     '}\n',
     {"plug": "1.14.0", "jason": "1.4.1"}),
    ("Package.resolved", "SwiftURL",
     json.dumps({"pins": [
         {"identity": "swift-nio", "kind": "remoteSourceControl",
          "location": "https://github.com/apple/swift-nio.git",
          "state": {"version": "2.62.0"}},
     ], "version": 2}),
     {"github.com/apple/swift-nio": "2.62.0"}),
]


@pytest.mark.parametrize(("filename", "ecosystem", "content", "expected"), LOCKFILE_CASES)
def test_lockfile_parsers(tmp_path: Path, filename, ecosystem, content, expected):
    path = tmp_path / filename
    path.write_text(content)
    found_ecosystem, packages = parse_lockfile(path)
    assert found_ecosystem == ecosystem
    for name, version in expected.items():
        assert packages.get(name) == version, f"{name} in {filename}"


def test_pubspec_lock_keeps_only_hosted_packages(tmp_path: Path):
    """Git, path and SDK deps have no pub.dev version, so they are left out."""
    path = tmp_path / "pubspec.lock"
    path.write_text(
        "packages:\n"
        "  http:\n"
        "    source: hosted\n"
        "    version: \"1.2.0\"\n"
        "  my_pkg:\n"
        "    source: git\n"
        "    version: \"0.0.0\"\n"
        "  flutter:\n"
        "    source: sdk\n"
        "    version: \"0.0.0\"\n"
    )
    _, packages = parse_lockfile(path)
    assert packages == {"http": "1.2.0"}


def test_mix_lock_keeps_only_hex_packages(tmp_path: Path):
    """A :git dependency has no Hex release to look up."""
    path = tmp_path / "mix.lock"
    path.write_text(
        '%{\n'
        '  "plug": {:hex, :plug, "1.14.0", "h", [:mix], [], "hexpm", "h2"},\n'
        '  "my_dep": {:git, "https://github.com/me/my_dep.git", "abc123", []},\n'
        '}\n'
    )
    _, packages = parse_lockfile(path)
    assert packages == {"plug": "1.14.0"}


def test_package_resolved_v1_and_branch_pins(tmp_path: Path):
    """v1 nests pins under object.pins; a branch pin has no version to use."""
    path = tmp_path / "Package.resolved"
    path.write_text(json.dumps({"object": {"pins": [
        {"package": "swift-nio", "repositoryURL": "https://github.com/apple/swift-nio.git",
         "state": {"version": "2.62.0"}},
        {"package": "edge", "repositoryURL": "https://github.com/x/edge.git",
         "state": {"branch": "main", "revision": "deadbeef"}},
    ]}, "version": 1}))
    _, packages = parse_lockfile(path)
    assert packages == {"github.com/apple/swift-nio": "2.62.0"}


def test_go_versions_are_normalised_for_osv():
    """
    go.mod writes `v1.9.1`; OSV records Go ranges unprefixed. Querying with the
    prefix matches nothing, which in a vulnerability scanner reads as "safe".
    Checked against GHSA-h395-qcrw-5vmq, whose fixed version is "1.7.7".
    """
    assert normalize_version("Go", "v1.9.1") == "1.9.1"
    assert normalize_version("Packagist", "v2.9.1") == "2.9.1"
    assert normalize_version("npm", "4.17.1") == "4.17.1"
    assert normalize_version("PyPI", "2.19.0") == "2.19.0"


MANIFEST_CASES = [
    ("requirements.txt", "PyPI", "requests==2.19.0\nflask>=2.0\nboto3\n",
     {"requests": "2.19.0"}, {"flask", "boto3"}),
    ("package.json", "npm",
     json.dumps({"dependencies": {"express": "^4.17.1", "left-pad": "1.3.0"},
                 "devDependencies": {"jest": "~29.0.0"}}),
     {"left-pad": "1.3.0"}, {"express", "jest"}),
    ("pom.xml", "Maven",
     "<project><dependencies>"
     "<dependency><groupId>org.springframework</groupId><artifactId>spring-core</artifactId>"
     "<version>5.3.20</version></dependency>"
     "<dependency><groupId>com.fasterxml</groupId><artifactId>jackson</artifactId>"
     "<version>${jackson.version}</version></dependency>"
     "</dependencies></project>",
     {"org.springframework:spring-core": "5.3.20"}, {"com.fasterxml:jackson"}),
]


@pytest.mark.parametrize(("filename", "ecosystem", "content", "pinned", "loose"), MANIFEST_CASES)
def test_manifest_parsers(tmp_path: Path, filename, ecosystem, content, pinned, loose):
    path = tmp_path / filename
    path.write_text(content)
    found_ecosystem, found_pinned, found_loose = parse_manifest(path)
    assert found_ecosystem == ecosystem
    assert found_pinned == pinned
    assert found_loose == loose


# ── Resolution across ecosystems ──────────────────────────────────────────────

def test_a_polyglot_repository_is_resolved_per_ecosystem(tmp_path: Path):
    """A repo with Python, JavaScript and Go is all three, not one of them."""
    (tmp_path / "requirements.txt").write_text("requests==2.19.0\n")
    (tmp_path / "package-lock.json").write_text(json.dumps(
        {"lockfileVersion": 3, "packages": {"node_modules/express": {"version": "4.17.1"}}}))
    (tmp_path / "go.mod").write_text("module a\n\nrequire github.com/gin-gonic/gin v1.9.1\n")

    packages, unresolved, sources = DepsScanner(tmp_path)._collect()

    by_ecosystem = {(p.ecosystem, p.name): p.version for p in packages}
    assert by_ecosystem[("PyPI", "requests")] == "2.19.0"
    assert by_ecosystem[("npm", "express")] == "4.17.1"
    assert by_ecosystem[("Go", "github.com/gin-gonic/gin")] == "1.9.1"
    assert unresolved == {}
    assert set(sources) == {"PyPI", "npm", "Go"}


def test_lockfile_overrides_a_manifest_range(tmp_path: Path):
    """A lockfile records what is installed; a manifest what is allowed."""
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"express": "^4.17.1"}}))
    (tmp_path / "package-lock.json").write_text(json.dumps(
        {"lockfileVersion": 3, "packages": {"node_modules/express": {"version": "4.17.1"}}}))

    packages, unresolved, _ = DepsScanner(tmp_path)._collect()
    assert [(p.ecosystem, p.name, p.version) for p in packages] == [("npm", "express", "4.17.1")]
    assert unresolved == {}


def test_unresolved_dependencies_are_reported_per_ecosystem(tmp_path: Path, monkeypatch):
    """
    An empty dependency report reads as a clean bill of health. It must not be
    what a project gets for declaring ranges without a lockfile.
    """
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"express": "^4.17.1"}}))
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "x"\ndependencies = ["httpx>=0.27"]\n')
    monkeypatch.setattr(deps_module, "_query_osv", lambda p, v, e="PyPI": [])

    findings = DepsScanner(tmp_path).scan()
    titles = " | ".join(f.title for f in findings)
    assert "JavaScript" in titles and "Python" in titles
    assert all(f.severity == "low" for f in findings)


# ── End to end ────────────────────────────────────────────────────────────────

def test_scanner_reports_a_vulnerable_package(tmp_path: Path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("python-dotenv==1.0.1\n")

    def fake_query(package: str, version: str, ecosystem: str = "PyPI"):
        assert (package, version, ecosystem) == ("python-dotenv", "1.0.1", "PyPI")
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


def test_an_npm_package_is_queried_against_the_npm_ecosystem(tmp_path: Path, monkeypatch):
    """Querying npm packages against PyPI would quietly find nothing, forever."""
    (tmp_path / "package-lock.json").write_text(json.dumps(
        {"lockfileVersion": 3, "packages": {"node_modules/lodash": {"version": "4.17.20"}}}))
    seen: list[tuple[str, str, str]] = []

    def fake_query(package: str, version: str, ecosystem: str = "PyPI"):
        seen.append((package, version, ecosystem))
        return []

    monkeypatch.setattr(deps_module, "_query_osv", fake_query)
    DepsScanner(tmp_path).scan()
    assert seen == [("lodash", "4.17.20", "npm")]


def test_scanner_clean_when_nothing_is_vulnerable(tmp_path: Path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("requests==2.31.0\n")
    monkeypatch.setattr(deps_module, "_query_osv", lambda p, v, e="PyPI": [])
    assert DepsScanner(tmp_path).scan() == []
