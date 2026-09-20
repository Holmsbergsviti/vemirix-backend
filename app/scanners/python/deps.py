"""
Python dependency scanner.

Purpose:
- Works out which package versions a repository actually installs.
- Queries OSV (Open Source Vulnerabilities) for known advisories.
- Returns a RawFinding per vulnerable package with CVE and CVSS data.

This is the highest-precision scanner in the product, and the only one whose
findings are facts rather than inference: a CVE plus a version match is either
true or it is not. Two things previously undermined that.

**Severity was never computed.** OSV reports severity as a CVSS *vector string*;
the old code called `float()` on it, which raises, so `cvss_score` was always
null and every advisory fell back to `medium`. A 9.8 remote code execution and
a 4.1 information leak were reported identically. See `app/scanners/cvss.py`.

**Only `==` pins were visible.** Both manifest parsers required an exact pin, so
a project declaring `python-dotenv>=1.0.1` -- or resolving through a lockfile,
which is how most projects now work -- was reported as having no dependencies at
all. Silence read as safety. Lockfiles are now preferred as authoritative, and a
manifest whose versions cannot be resolved produces an explicit finding saying
so rather than nothing.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import httpx

from app.scanners.base import RawFinding, ScannerBase
from app.scanners.cvss import base_score

_OSV_API = "https://api.osv.dev/v1/query"

# GitHub advisories carry a severity label even when no CVSS vector is parseable.
_GHSA_SEVERITY = {
    "CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium",
    "MEDIUM": "medium", "LOW": "low",
}

_REQ_EXACT = re.compile(r"^([A-Za-z0-9_\-\.]+)\s*==\s*([^\s;,\[\]]+)")
_REQ_ANY = re.compile(r"^([A-Za-z0-9_\-\.]+)\s*(\[[^\]]*\])?\s*([<>=!~].*)?$")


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


def _severity_for(vuln: dict) -> tuple[str, float | None, str, str]:
    """
    Decide a vulnerability's severity, and say what that decision rests on.

    Returns (severity, cvss_score, confidence, basis). The basis is shown to the
    user: a severity derived from a CVSS vector and one defaulted because the
    advisory carried no severity at all should not look alike in a report.
    """
    for entry in vuln.get("severity", []) or []:
        raw = entry.get("score", "")
        kind = (entry.get("type") or "").upper()
        if kind in ("CVSS_V3", "CVSS_V31", "CVSS_V30"):
            score = base_score(raw)
            if score is not None:
                return _cvss_to_severity(score), score, "high", f"CVSS v3 base score {score}"
        # Some mirrors put a bare number here. Accept it rather than lose it.
        try:
            score = float(raw)
        except (TypeError, ValueError):
            continue
        if 0.0 <= score <= 10.0:
            return _cvss_to_severity(score), score, "high", f"CVSS base score {score} ({kind or 'unspecified'})"

    # No parseable CVSS -- common for CVSS v4-only advisories. GitHub's own
    # label is a judgement by the advisory curators and is better than a guess.
    for aff in vuln.get("affected", []) or []:
        label = (aff.get("database_specific", {}) or {}).get("severity")
        if label and label.upper() in _GHSA_SEVERITY:
            sev = _GHSA_SEVERITY[label.upper()]
            return sev, None, "high", f"advisory severity {label.upper()} (no parseable CVSS vector)"
    label = (vuln.get("database_specific", {}) or {}).get("severity")
    if label and str(label).upper() in _GHSA_SEVERITY:
        sev = _GHSA_SEVERITY[str(label).upper()]
        return sev, None, "high", f"advisory severity {str(label).upper()} (no parseable CVSS vector)"

    return "medium", None, "low", "the advisory carries no severity data; defaulted to medium"


# ── Manifests and lockfiles ────────────────────────────────────────────────

def _parse_requirements_txt(path: Path) -> tuple[dict[str, str], set[str]]:
    """Return ({package: exact_version}, {packages named without an exact pin})."""
    pinned: dict[str, str] = {}
    loose: set[str] = set()
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith(("-r", "-c", "--", "-e", ".", "/")):
            continue
        exact = _REQ_EXACT.match(line)
        if exact:
            pinned[exact.group(1).lower()] = exact.group(2)
            continue
        any_match = _REQ_ANY.match(line)
        if any_match:
            loose.add(any_match.group(1).lower())
    return pinned, loose


def _parse_pyproject_toml(path: Path) -> tuple[dict[str, str], set[str]]:
    try:
        import tomllib
    except ImportError:  # Python < 3.11
        import tomli as tomllib  # type: ignore

    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}, set()

    specs: list[str] = list(data.get("project", {}).get("dependencies", []) or [])
    for group in (data.get("project", {}).get("optional-dependencies", {}) or {}).values():
        specs.extend(group or [])
    # Poetry keeps its own table.
    poetry = data.get("tool", {}).get("poetry", {})
    for key in ("dependencies", "dev-dependencies"):
        for name, spec in (poetry.get(key, {}) or {}).items():
            if name.lower() == "python":
                continue
            version = spec if isinstance(spec, str) else (spec or {}).get("version", "")
            specs.append(f"{name}{version}")

    pinned: dict[str, str] = {}
    loose: set[str] = set()
    for spec in specs:
        spec = str(spec).split(";", 1)[0].strip()
        exact = _REQ_EXACT.match(spec)
        if exact:
            pinned[exact.group(1).lower()] = exact.group(2)
            continue
        any_match = _REQ_ANY.match(spec)
        if any_match:
            loose.add(any_match.group(1).lower())
    return pinned, loose


def _parse_lockfile(path: Path) -> dict[str, str]:
    """
    Resolved versions from a lockfile. These are authoritative: they are what
    the project installs, which is the only thing worth asking OSV about.
    """
    name = path.name.lower()
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return {}

    if name == "pipfile.lock":
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return {}
        out: dict[str, str] = {}
        for section in ("default", "develop"):
            for pkg, meta in (data.get(section, {}) or {}).items():
                version = str((meta or {}).get("version", "")).lstrip("=")
                if version:
                    out[pkg.lower()] = version
        return out

    if name in ("uv.lock", "poetry.lock", "pdm.lock"):
        try:
            import tomllib
        except ImportError:
            import tomli as tomllib  # type: ignore
        try:
            data = tomllib.loads(text)
        except Exception:
            return {}
        return {
            str(p.get("name", "")).lower(): str(p.get("version", ""))
            for p in (data.get("package", []) or [])
            if p.get("name") and p.get("version")
        }

    return {}


_LOCKFILES = ("uv.lock", "poetry.lock", "pdm.lock", "Pipfile.lock")


# ── OSV ────────────────────────────────────────────────────────────────────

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


def _fix_versions(vuln: dict) -> list[str]:
    out: list[str] = []
    for aff in vuln.get("affected", []) or []:
        for rng in aff.get("ranges", []) or []:
            for evt in rng.get("events", []) or []:
                if "fixed" in evt:
                    out.append(evt["fixed"])
    return out


class DepsScanner(ScannerBase):
    name = "deps"

    def _collect(self) -> tuple[dict[str, str], set[str], str | None, str]:
        """Resolve packages to scan. Lockfiles win; manifests fill the gaps."""
        locked: dict[str, str] = {}
        lock_source: str | None = None
        manifests: list[str] = []
        for lockname in _LOCKFILES:
            for lock in self.repo_path.rglob(lockname):
                if self._is_ignored(lock):
                    continue
                found = _parse_lockfile(lock)
                if found:
                    locked.update(found)
                    lock_source = lock_source or self._relative(lock)

        pinned: dict[str, str] = {}
        loose: set[str] = set()
        for req in self.repo_path.rglob("requirements*.txt"):
            if self._is_ignored(req):
                continue
            exact, ranges = _parse_requirements_txt(req)
            pinned.update(exact)
            loose |= ranges
            manifests.append(self._relative(req))

        pyproject = self.repo_path / "pyproject.toml"
        if pyproject.exists() and not self._is_ignored(pyproject):
            exact, ranges = _parse_pyproject_toml(pyproject)
            pinned.update(exact)
            loose |= ranges
            manifests.append(self._relative(pyproject))

        resolved = {**pinned, **locked}          # a lockfile overrides a manifest
        unresolved = {n for n in loose if n not in resolved}
        return resolved, unresolved, lock_source, (manifests[0] if manifests else "pyproject.toml")

    def scan(self) -> list[RawFinding]:
        findings: list[RawFinding] = []
        packages, unresolved, lock_source, manifest = self._collect()

        for pkg_name, version in packages.items():
            for vuln in _query_osv(pkg_name, version):
                vuln_id = vuln.get("id", "UNKNOWN")
                aliases = vuln.get("aliases", []) or []
                cve_id = next((a for a in aliases if a.startswith("CVE-")), None)
                severity, cvss, confidence, basis = _severity_for(vuln)

                summary = vuln.get("summary", "Vulnerable dependency detected")
                details = vuln.get("details", "")
                fixes = _fix_versions(vuln)
                fix_hint = f"Upgrade to {fixes[0]}" if fixes else "Upgrade to the latest version"

                findings.append(RawFinding(
                    scanner=self.name,
                    severity=severity,
                    category="dependencies",
                    title=f"{pkg_name}=={version} — {vuln_id}",
                    description=(
                        f"{summary}\n\n{details}\n\nSeverity basis: {basis}."
                        + (f"\nResolved from {lock_source}." if lock_source else "")
                    ).strip(),
                    file_path=lock_source or "requirements.txt",
                    evidence=f"{pkg_name}=={version}",
                    remediation=f"{fix_hint}. See: https://osv.dev/vulnerability/{vuln_id}",
                    cve_id=cve_id,
                    cvss_score=cvss,
                    extra={"confidence": confidence, "vuln_id": vuln_id},
                ))

        if unresolved:
            shown = ", ".join(sorted(unresolved)[:12])
            more = f" and {len(unresolved) - 12} more" if len(unresolved) > 12 else ""
            findings.append(RawFinding(
                scanner=self.name,
                severity="low",
                category="dependencies",
                title=f"{len(unresolved)} dependencies are not pinned to an exact version",
                description=(
                    "These dependencies are declared as ranges with no lockfile resolving "
                    "them, so the versions actually installed are unknown and cannot be "
                    "checked against the vulnerability database:\n\n"
                    f"{shown}{more}.\n\n"
                    "This is reported rather than passed over in silence: an empty "
                    "dependency report would otherwise read as a clean bill of health "
                    "for packages that were never looked at."
                ),
                file_path=manifest,
                evidence=shown,
                remediation=(
                    "Commit a lockfile (uv.lock, poetry.lock, pdm.lock or Pipfile.lock), "
                    "or pin exact versions. A lockfile is preferred: it records what is "
                    "installed rather than what is permitted."
                ),
                extra={"confidence": "high"},
            ))

        return findings
