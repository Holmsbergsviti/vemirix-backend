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

from dataclasses import dataclass

import httpx

from app.scanners.base import RawFinding, ScannerBase
from app.scanners.cvss import base_score
from app.scanners.dep_context import NpmContext, Placement, build_npm_context, load_manifest
from app.scanners.dep_judgement import (
    SEVERITY_ORDER,
    EndOfLife,
    end_of_life_for,
    judge_advisory,
    step_down,
    version_tuple,
    worst,
)
from app.scanners.ecosystems import (
    ECOSYSTEM_LABELS,
    LOCKFILES,
    MANIFESTS,
    Package,
    gradle_scopes,
    parse_lockfile,
    parse_manifest,
)
from app.scanners.npm_tree import TREE_PARSERS, NpmTree

_GRADLE_SCOPED = frozenset({"gradle.lockfile", "build.gradle", "build.gradle.kts"})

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

def _query_osv(package: str, version: str, ecosystem: str = "PyPI") -> list[dict] | None:
    """
    Synchronous OSV query for a single package version in one ecosystem.

    None when OSV could not be asked (network, 5xx): the caller reports that,
    because "no advisories" and "never checked" must not look the same.
    """
    try:
        resp = httpx.post(
            _OSV_API,
            json={"version": version, "package": {"name": package, "ecosystem": ecosystem}},
            timeout=10.0,
        )
        resp.raise_for_status()
        return resp.json().get("vulns", [])
    except Exception:
        return None


def _fix_versions(vuln: dict) -> list[str]:
    out: list[str] = []
    for aff in vuln.get("affected", []) or []:
        for rng in aff.get("ranges", []) or []:
            for evt in rng.get("events", []) or []:
                if "fixed" in evt:
                    out.append(evt["fixed"])
    return out


@dataclass
class _Advisory:
    vuln_id: str
    cve_id: str | None
    summary: str
    severity: str           # as published
    judged: str             # after the judgement for this repository
    confidence: str
    note: str | None
    cvss: float | None
    fixed: str | None       # first fixed version above the installed one


@dataclass
class _Vulnerable:
    package: Package
    advisories: list[_Advisory]
    placement: Placement | None

    @property
    def severity(self) -> str:
        severity = worst(a.judged for a in self.advisories)
        if self.placement and self.placement.scope == "dev":
            severity = step_down(severity, 2)
        return severity


def _first_fix_above(vuln: dict, installed: str) -> str | None:
    have = version_tuple(installed)
    above = [f for f in _fix_versions(vuln) if version_tuple(f) > have]
    return min(above, key=version_tuple) if above else None


def _count(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


class DepsScanner(ScannerBase):
    name = "deps"

    def _collect(self) -> tuple[list[Package], dict[str, set[str]], dict[str, str]]:
        """
        Resolve every dependency this repository installs, in any ecosystem.

        Returns (packages, {ecosystem: unresolved names}, {ecosystem: source file}).
        Lockfiles win over manifests: one records what is installed, the other
        what is permitted, and only the first is what runs. npm lockfiles
        also leave their dependency graph on `self.npm_tree`, and every
        package.json on `self.npm_manifests`, for working out where a package
        runs.
        """
        locked: dict[str, dict[str, set[str]]] = {}
        pinned: dict[str, dict[str, str]] = {}
        loose: dict[str, set[str]] = {}
        sources: dict[str, str] = {}
        lock_sources: dict[str, str] = {}
        self.npm_tree: NpmTree | None = None
        self.npm_manifests: dict[str, dict] = {}
        gradle_runtime: set[str] = set()
        gradle_dev: set[str] = set()

        for path in sorted(self.repo_path.rglob("*")):
            if not path.is_file() or self._is_ignored(path):
                continue
            name = path.name.lower()

            if name in _GRADLE_SCOPED:
                runtime, dev = gradle_scopes(path)
                gradle_runtime |= runtime
                gradle_dev |= dev

            if name in LOCKFILES:
                ecosystem, found = parse_lockfile(path)
                versions = locked.setdefault(ecosystem, {})
                for pkg, version in found.items():
                    versions.setdefault(pkg, set()).add(version)
                tree = self._npm_tree_from(path) if name in TREE_PARSERS else None
                if tree is not None:
                    for pkg, version in tree.packages:
                        versions.setdefault(pkg, set()).add(version)
                    if self.npm_tree is None:
                        self.npm_tree = NpmTree()
                    self.npm_tree.merge(tree)
                if versions:
                    lock_sources.setdefault(ecosystem, self._relative(path))
                continue

            if name == "package.json":
                self.npm_manifests[self._relative(path.parent) or "."] = load_manifest(path)

            is_requirements = name.startswith("requirements") and name.endswith(".txt")
            if name in MANIFESTS or is_requirements:
                ecosystem, exact, ranges = parse_manifest(path)
                if not ecosystem:
                    continue
                pinned.setdefault(ecosystem, {}).update(exact)
                loose.setdefault(ecosystem, set()).update(ranges)
                sources.setdefault(ecosystem, self._relative(path))

        # Only test or compiler configurations use these, in every Gradle file.
        self.gradle_dev = gradle_dev - gradle_runtime
        sources.update(lock_sources)   # name the file the versions came from
        packages: list[Package] = []
        unresolved: dict[str, set[str]] = {}
        for ecosystem in sorted(set(locked) | set(pinned) | set(loose)):
            resolved: dict[str, set[str]] = {n: {v} for n, v in pinned.get(ecosystem, {}).items() if v}
            resolved.update({n: vs for n, vs in locked.get(ecosystem, {}).items() if vs})
            packages.extend(
                Package(ecosystem, n, v) for n, vs in sorted(resolved.items()) for v in sorted(vs) if v
            )
            still_loose = {n for n in loose.get(ecosystem, set()) if n not in resolved}
            if still_loose:
                unresolved[ecosystem] = still_loose

        return packages, unresolved, sources

    def _npm_tree_from(self, path) -> NpmTree | None:
        try:
            tree = TREE_PARSERS[path.name.lower()](path.read_text(encoding="utf-8", errors="ignore"))
        except Exception:
            return None
        if tree is None:
            return None
        # Importer keys are relative to the lockfile; make them relative to the repo.
        base = self._relative(path.parent)
        if base and base != ".":
            def rebase(key: str) -> str:
                return base if key in (".", "") else f"{base}/{key}"

            for imp in tree.importers.values():
                imp.links_runtime = {rebase(k) for k in imp.links_runtime}
                imp.links_dev = {rebase(k) for k in imp.links_dev}
            tree.importers = {rebase(k): v for k, v in tree.importers.items()}
        return tree

    def _judge(self, pkg: Package, vulns: list[dict], placement: Placement | None) -> list[_Advisory]:
        out: list[_Advisory] = []
        for vuln in vulns:
            severity, cvss, _, _ = _severity_for(vuln)
            summary = (vuln.get("summary") or vuln.get("details") or "").strip().splitlines()[0:1]
            text = f"{vuln.get('summary', '')}\n{vuln.get('details', '')}"
            judgement = judge_advisory(severity, text, browser_only=bool(placement and placement.browser_only))
            aliases = vuln.get("aliases", []) or []
            out.append(_Advisory(
                vuln_id=vuln.get("id", "UNKNOWN"),
                cve_id=next((a for a in aliases if a.startswith("CVE-")), None),
                summary=(summary[0] if summary else "No summary published")[:240],
                severity=severity, judged=judgement.severity, confidence=judgement.confidence,
                note=judgement.note, cvss=cvss, fixed=_first_fix_above(vuln, pkg.version),
            ))
        order = {s: i for i, s in enumerate(reversed(SEVERITY_ORDER))}
        return sorted(out, key=lambda a: (order.get(a.judged, 9), -(a.cvss or 0), a.vuln_id))

    def scan(self) -> list[RawFinding]:
        packages, unresolved, sources = self._collect()
        npm = build_npm_context(self.repo_path, self.npm_tree, self.npm_manifests)

        vulnerable: list[_Vulnerable] = []
        unchecked: list[Package] = []
        for pkg in packages:
            vulns = _query_osv(pkg.name, pkg.version, pkg.ecosystem)
            if vulns is None:
                unchecked.append(pkg)
                continue
            if not vulns:
                continue
            placement = self._place(pkg, npm)
            vulnerable.append(_Vulnerable(pkg, self._judge(pkg, vulns, placement), placement))

        findings: list[RawFinding] = []
        findings.extend(self._end_of_life(packages, vulnerable, npm, sources))
        findings.extend(self._package_finding(v, sources) for v in vulnerable)
        findings.extend(self._unresolved(unresolved, sources))
        if unchecked:
            findings.append(self._unchecked(unchecked))
        return findings

    def _unchecked(self, packages: list[Package]) -> RawFinding:
        """The vulnerability database could not be reached for some packages."""
        names = sorted({f"{p.name}@{p.version}" for p in packages})
        shown = ", ".join(names[:12]) + (f" and {len(names) - 12} more" if len(names) > 12 else "")
        return RawFinding(
            scanner=self.name,
            severity="info",
            category="dependencies",
            title=f"Dependency check incomplete: {len(names)} packages could not be checked",
            description=(
                "The vulnerability database (OSV) did not answer for these packages, so "
                "they were not checked for known vulnerabilities in this scan:\n\n"
                f"{shown}.\n\n"
                "This is reported so that a short dependency report is not read as a "
                "clean one."
            ),
            file_path=None,
            evidence=shown,
            remediation="Nothing to fix in your code. Run the scan again later.",
            extra={"confidence": "high"},
        )

    def _place(self, pkg: Package, npm: NpmContext) -> Placement | None:
        if pkg.ecosystem == "npm":
            return npm.place(pkg.name)
        if pkg.ecosystem == "Maven" and pkg.name in self.gradle_dev:
            return Placement(scope="dev", direct=True, browser_only=False)
        return None

    # ── Findings ──────────────────────────────────────────────────────────────

    def _package_finding(self, v: _Vulnerable, sources: dict[str, str]) -> RawFinding:
        pkg, advisories, placement = v.package, v.advisories, v.placement
        severity = v.severity
        top = next(a for a in advisories if a.judged == worst(x.judged for x in advisories))
        confidence = top.confidence
        context: list[str] = []
        if placement and placement.scope == "dev":
            confidence = "low"
            context.append(
                "Only development, build or install tooling depends on this package, so it "
                "does not ship to users. Severity is lowered two steps; it still matters on "
                "developer machines and CI.")
        elif placement and not placement.direct and placement.via:
            if confidence == "high":
                confidence = "medium"
            context.append(
                f"Pulled in by {', '.join(placement.via)}. The installed version is certain; "
                "whether your code reaches the vulnerable function is not.")
        if placement and placement.browser_only:
            context.append("Only browser bundles use this package.")

        lines = []
        for a in advisories:
            rating = a.severity if a.judged == a.severity else f"{a.severity}, counted as {a.judged}: {a.note}"
            ref = " · ".join(x for x in (a.cve_id, f"CVSS {a.cvss}" if a.cvss else None) if x)
            fix = f" Fixed in {a.fixed}." if a.fixed else " No fixed release yet."
            summary = a.summary if a.summary.endswith((".", "!", "?")) else a.summary + "."
            lines.append(f"- {a.vuln_id}{f' ({ref})' if ref else ''}, {rating}. {summary}{fix}")

        fixes = [a.fixed for a in advisories if a.fixed]
        target = max(fixes, key=version_tuple) if fixes else None
        unfixed = [a.vuln_id for a in advisories if not a.fixed]
        if target:
            remediation = f"Upgrade {pkg.name} to {target} or later; that clears every advisory listed"
            if unfixed:
                remediation = (f"Upgrade {pkg.name} to {target} or later. {', '.join(unfixed)} "
                               "has no fixed release yet")
        else:
            remediation = f"No fixed release of {pkg.name} exists yet; watch the advisories or replace the package"
        if placement and placement.via and not placement.direct:
            remediation += f". If it cannot be upgraded directly, upgrade {placement.via[0]}"

        n = len(advisories)
        label = ECOSYSTEM_LABELS.get(pkg.ecosystem, pkg.ecosystem)
        source = sources.get(pkg.ecosystem, "dependencies")
        dev = " (dev only)" if placement and placement.scope == "dev" else ""
        return RawFinding(
            scanner=self.name,
            severity=severity,
            category="dependencies",
            title=f"{pkg.name}@{pkg.version} — {_count(n, 'known vulnerability', 'known vulnerabilities')}{dev}",
            description="\n\n".join([
                f"{_count(n, 'published advisory affects', 'published advisories affect')} "
                f"{pkg.name} {pkg.version}.",
                *context,
                "\n".join(lines),
                f"Ecosystem: {label} ({pkg.ecosystem}). Resolved from {source}.",
            ]),
            file_path=source,
            evidence=f"{pkg.name}@{pkg.version}",
            remediation=f"{remediation}. See: https://osv.dev/vulnerability/{top.vuln_id}",
            cve_id=top.cve_id or next((a.cve_id for a in advisories if a.cve_id), None),
            cvss_score=max((a.cvss for a in advisories if a.cvss is not None), default=None),
            extra={
                "confidence": confidence, "vuln_id": top.vuln_id,
                "vuln_ids": [a.vuln_id for a in advisories], "ecosystem": pkg.ecosystem,
                **({"scope": placement.scope, "browser_only": placement.browser_only,
                    "via": placement.via} if placement else {}),
            },
        )

    def _end_of_life(
        self, packages: list[Package], vulnerable: list[_Vulnerable], npm: NpmContext,
        sources: dict[str, str],
    ) -> list[RawFinding]:
        """One finding per unsupported framework, absorbing what only it pulls in."""
        findings: list[RawFinding] = []
        seen: set[str] = set()
        for pkg in packages:
            eol = end_of_life_for(pkg.ecosystem, pkg.name, pkg.version)
            if not eol or eol.label in seen:
                continue
            seen.add(eol.label)
            names = {p.name for p in packages if p.ecosystem == eol.ecosystem}
            family = eol.family(names)
            folded = [
                v for v in vulnerable
                if v.package.ecosystem == eol.ecosystem and (
                    v.package.name in family
                    or (eol.ecosystem == "npm" and npm.only_through(v.package.name, family))
                )
            ]
            for v in folded:
                vulnerable.remove(v)
            findings.append(self._eol_finding(eol, pkg, folded, npm, sources))
        return findings

    def _eol_finding(
        self, eol: EndOfLife, pkg: Package, folded: list[_Vulnerable], npm: NpmContext,
        sources: dict[str, str],
    ) -> RawFinding:
        advisories = sum(len(v.advisories) for v in folded)
        worst_seen = worst(v.severity for v in folded) if folded else "info"
        severity = "high" if SEVERITY_ORDER.index(worst_seen) >= SEVERITY_ORDER.index("high") else "medium"
        placement = self._place(pkg, npm)
        if placement and placement.scope == "dev":
            severity = step_down(severity, 2)
        major = ".".join(str(x) for x in version_tuple(pkg.version)[: len(eol.supported_from)]) or pkg.version
        parts = [
            f"{eol.label} {major} (installed: {pkg.name} {pkg.version}) stopped receiving security "
            f"fixes {eol.since}. New vulnerabilities in it will not be patched.",
        ]
        if folded:
            parts.append(
                f"{_count(len(folded), 'vulnerable package', 'vulnerable packages')} with "
                f"{_count(advisories, 'known advisory', 'known advisories')} "
                f"sit under it and go away with the upgrade, so they are listed here rather than "
                f"as separate findings:")
            parts.append("\n".join(
                f"- {v.package.name}@{v.package.version}: {_count(len(v.advisories), 'advisory', 'advisories')}, "
                f"worst {v.severity} ({', '.join(a.vuln_id for a in v.advisories[:3])}"
                f"{', ...' if len(v.advisories) > 3 else ''})"
                for v in sorted(folded, key=lambda v: (-SEVERITY_ORDER.index(v.severity), v.package.name))
            ))
        return RawFinding(
            scanner=self.name,
            severity=severity,
            category="dependencies",
            title=f"{eol.label} {major} is past end of life",
            description="\n\n".join(parts),
            file_path=sources.get(pkg.ecosystem, "dependencies"),
            evidence=f"{pkg.name}@{pkg.version}",
            remediation=(
                f"Upgrade to {eol.upgrade_to}. Read the migration guide first: a new major "
                "version has breaking changes, so run the test suite against it before deploying."
            ),
            extra={
                "confidence": "high", "ecosystem": pkg.ecosystem, "end_of_life": eol.label,
                "vuln_ids": [a.vuln_id for v in folded for a in v.advisories],
                "folded_packages": [f"{v.package.name}@{v.package.version}" for v in folded],
            },
        )

    def _unresolved(self, unresolved: dict[str, set[str]], sources: dict[str, str]) -> list[RawFinding]:
        findings: list[RawFinding] = []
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
