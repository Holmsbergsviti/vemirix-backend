"""
Python dependency scanner.

Purpose:
- Parses requirements.txt and pyproject.toml for pinned packages.
- Queries the OSV (Open Source Vulnerabilities) API for known CVEs.
- Returns RawFinding per vulnerable package with CVE and CVSS data.
"""
from __future__ import annotations

import re
from pathlib import Path

import httpx

from app.scanners.base import RawFinding, ScannerBase

_OSV_API = "https://api.osv.dev/v1/query"

# Severity mapping based on CVSS score
def _cvss_to_severity(score: float | None) -> str:
    if score is None:
        return "medium"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def _parse_requirements_txt(path: Path) -> dict[str, str]:
    """Returns {package_name: version} from requirements.txt."""
    packages: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line or line.startswith(("#", "-r", "--")):
            continue
        match = re.match(r"^([A-Za-z0-9_\-\.]+)==([^\s;]+)", line)
        if match:
            packages[match.group(1).lower()] = match.group(2)
    return packages


def _parse_pyproject_toml(path: Path) -> dict[str, str]:
    """Extracts pinned deps from pyproject.toml [project.dependencies]."""
    try:
        import tomllib  # Python 3.11+
    except ImportError:
        import tomli as tomllib  # type: ignore

    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}

    packages: dict[str, str] = {}
    deps: list[str] = data.get("project", {}).get("dependencies", [])
    for dep in deps:
        match = re.match(r"^([A-Za-z0-9_\-\.]+)==([^\s;,\]]+)", dep)
        if match:
            packages[match.group(1).lower()] = match.group(2)
    return packages


def _query_osv(package: str, version: str) -> list[dict]:
    """Synchronous OSV query for a single package version."""
    try:
        resp = httpx.post(
            _OSV_API,
            json={"version": version, "package": {"name": package, "ecosystem": "PyPI"}},
            timeout=10.0,
        )
        resp.raise_for_status()
        return resp.json().get("vulns", [])
    except Exception:
        return []


def _extract_cvss(vuln: dict) -> float | None:
    for sev in vuln.get("severity", []):
        if sev.get("type") == "CVSS_V3":
            score_str = sev.get("score", "")
            # CVSS v3 score is in the vector string format or plain float
            try:
                return float(score_str)
            except (ValueError, TypeError):
                pass
    return None


class DepsScanner(ScannerBase):
    name = "deps"

    def scan(self) -> list[RawFinding]:
        findings: list[RawFinding] = []
        packages: dict[str, str] = {}

        # Discover dependency files. Ignored paths are skipped so a
        # vendored or virtualenv-local requirements file does not get scored as
        # the application's own dependency set.
        for req_file in self.repo_path.rglob("requirements*.txt"):
            if self._is_ignored(req_file):
                continue
            packages.update(_parse_requirements_txt(req_file))

        pyproject = self.repo_path / "pyproject.toml"
        if pyproject.exists():
            packages.update(_parse_pyproject_toml(pyproject))

        for pkg_name, version in packages.items():
            vulns = _query_osv(pkg_name, version)
            for vuln in vulns:
                vuln_id = vuln.get("id", "UNKNOWN")
                aliases = vuln.get("aliases", [])
                cve_id = next((a for a in aliases if a.startswith("CVE-")), None)
                cvss = _extract_cvss(vuln)
                severity = _cvss_to_severity(cvss)

                summary = vuln.get("summary", "Vulnerable dependency detected")
                details = vuln.get("details", "")

                # Find fix version
                affected = vuln.get("affected", [{}])
                fix_versions = []
                for aff in affected:
                    for rng in aff.get("ranges", []):
                        for evt in rng.get("events", []):
                            if "fixed" in evt:
                                fix_versions.append(evt["fixed"])

                fix_hint = (
                    f"Upgrade to {fix_versions[0]}" if fix_versions
                    else "Upgrade to the latest version"
                )

                findings.append(RawFinding(
                    scanner=self.name,
                    severity=severity,
                    category="dependencies",
                    title=f"{pkg_name}=={version} — {vuln_id}",
                    description=(
                        f"{summary}\n\n{details}".strip()
                    ),
                    file_path="requirements.txt",
                    evidence=f"{pkg_name}=={version}",
                    remediation=fix_hint + f". See: https://osv.dev/vulnerability/{vuln_id}",
                    cve_id=cve_id,
                    cvss_score=cvss,
                    extra={"confidence": "high", "vuln_id": vuln_id},
                ))

        return findings
