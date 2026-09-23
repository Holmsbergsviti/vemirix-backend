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

import httpx

from app.scanners.base import RawFinding, ScannerBase
from app.scanners.cvss import base_score
from app.scanners.ecosystems import (
    ECOSYSTEM_LABELS,
    LOCKFILES,
    MANIFESTS,
    Package,
    parse_lockfile,
    parse_manifest,
)

_OSV_API = "https://api.osv.dev/v1/query"

# GitHub advisories carry a severity label even when no CVSS vector is parseable.
_GHSA_SEVERITY = {
    "CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium",
    "MEDIUM": "medium", "LOW": "low",
}

# ── Severity ───────────────────────────────────────────────────────────────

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


# ── OSV ────────────────────────────────────────────────────────────────────

def _query_osv(package: str, version: str, ecosystem: str = "PyPI") -> list[dict]:
    """Synchronous OSV query for a single package version in one ecosystem."""
    try:
        resp = httpx.post(
            _OSV_API,
            json={"version": version, "package": {"name": package, "ecosystem": ecosystem}},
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

    def _collect(self) -> tuple[list[Package], dict[str, set[str]], dict[str, str]]:
        """
        Resolve every dependency this repository installs, in any ecosystem.

        Returns (packages, {ecosystem: unresolved names}, {ecosystem: source file}).
        Lockfiles win over manifests: one records what is installed, the other
        what is permitted, and only the first is what runs.
        """
        locked: dict[str, dict[str, str]] = {}
        pinned: dict[str, dict[str, str]] = {}
        loose: dict[str, set[str]] = {}
        sources: dict[str, str] = {}

        for path in self.repo_path.rglob("*"):
            if not path.is_file() or self._is_ignored(path):
                continue
            name = path.name.lower()

            if name in LOCKFILES:
                ecosystem, found = parse_lockfile(path)
                if found:
                    locked.setdefault(ecosystem, {}).update(found)
                    sources.setdefault(ecosystem, self._relative(path))
                continue

            is_requirements = name.startswith("requirements") and name.endswith(".txt")
            if name in MANIFESTS or is_requirements:
                ecosystem, exact, ranges = parse_manifest(path)
                if not ecosystem:
                    continue
                pinned.setdefault(ecosystem, {}).update(exact)
                loose.setdefault(ecosystem, set()).update(ranges)
                sources.setdefault(ecosystem, self._relative(path))

        packages: list[Package] = []
        unresolved: dict[str, set[str]] = {}
        for ecosystem in set(locked) | set(pinned) | set(loose):
            resolved = {**pinned.get(ecosystem, {}), **locked.get(ecosystem, {})}
            packages.extend(
                Package(ecosystem, n, v) for n, v in resolved.items() if v
            )
            still_loose = {n for n in loose.get(ecosystem, set()) if n not in resolved}
            if still_loose:
                unresolved[ecosystem] = still_loose

        return packages, unresolved, sources

    def scan(self) -> list[RawFinding]:
        findings: list[RawFinding] = []
        packages, unresolved, sources = self._collect()

        for pkg in packages:
            for vuln in _query_osv(pkg.name, pkg.version, pkg.ecosystem):
                vuln_id = vuln.get("id", "UNKNOWN")
                aliases = vuln.get("aliases", []) or []
                cve_id = next((a for a in aliases if a.startswith("CVE-")), None)
                severity, cvss, confidence, basis = _severity_for(vuln)

                summary = vuln.get("summary", "Vulnerable dependency detected")
                details = vuln.get("details", "")
                fixes = _fix_versions(vuln)
                fix_hint = f"Upgrade to {fixes[0]}" if fixes else "Upgrade to the latest version"
                source = sources.get(pkg.ecosystem, "dependencies")

                findings.append(RawFinding(
                    scanner=self.name,
                    severity=severity,
                    category="dependencies",
                    title=f"{pkg.name}@{pkg.version} — {vuln_id}",
                    description=(
                        f"{summary}\n\n{details}\n\n"
                        f"Ecosystem: {ECOSYSTEM_LABELS.get(pkg.ecosystem, pkg.ecosystem)} "
                        f"({pkg.ecosystem}). Severity basis: {basis}.\n"
                        f"Resolved from {source}."
                    ).strip(),
                    file_path=source,
                    evidence=f"{pkg.name}@{pkg.version}",
                    remediation=f"{fix_hint}. See: https://osv.dev/vulnerability/{vuln_id}",
                    cve_id=cve_id,
                    cvss_score=cvss,
                    extra={"confidence": confidence, "vuln_id": vuln_id,
                           "ecosystem": pkg.ecosystem},
                ))

        for ecosystem, names in unresolved.items():
            shown = ", ".join(sorted(names)[:12])
            more = f" and {len(names) - 12} more" if len(names) > 12 else ""
            label = ECOSYSTEM_LABELS.get(ecosystem, ecosystem)
            findings.append(RawFinding(
                scanner=self.name,
                severity="low",
                category="dependencies",
                title=f"{len(names)} {label} dependencies are not pinned to an exact version",
                description=(
                    f"These {label} dependencies are declared as ranges with no lockfile "
                    "resolving them, so the versions actually installed are unknown and "
                    "cannot be checked against the vulnerability database:\n\n"
                    f"{shown}{more}.\n\n"
                    "This is reported rather than passed over in silence: an empty "
                    "dependency report would otherwise read as a clean bill of health "
                    "for packages that were never looked at."
                ),
                file_path=sources.get(ecosystem, "dependencies"),
                evidence=shown,
                remediation=(
                    "Commit a lockfile, or pin exact versions. A lockfile is preferred: "
                    "it records what is installed rather than what is permitted, and it "
                    "covers transitive dependencies the manifest never names."
                ),
                extra={"confidence": "high", "ecosystem": ecosystem},
            ))

        return findings
