"""
Blind check on public vulnerable apps that are not in the labelled corpus.

The corpus in evals/corpus was written alongside the rules, so its 100% is a
regression guard, not an accuracy figure. This is the other half: apps written
by other people, pinned to a commit, labelled once and then left alone. A rule
change that helps the corpus but not these is tuning, not progress.

    python -m evals.external            # clone (cached), scan, report
    python -m evals.external --check    # exit 1 if a labelled issue is missed or a clean file fires
    python -m evals.external --only govwa,vulpy

An issue's `match` is a substring, or a list of alternatives, looked for
(case-insensitive) in the finding's title, rule id, CWE and category. A `deps` entry is a
package that must come back from the dependency scanner as vulnerable (or be
named inside an end-of-life finding). OSV is asked live; where api.osv.dev is
unreachable the public OSV data dumps are used instead (evals/osv_offline.py).

Needs network for the first clone; not run in CI.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from app.scanners.python import deps as deps_module
from app.scanners.python.deps import DepsScanner
from app.scanners.python.sast import SASTScanner
from app.scanners.python.secrets import SecretsScanner
from evals.osv_offline import OfflineOSV

HERE = Path(__file__).parent
CACHE = Path(tempfile.gettempdir()) / "vemirix-external-evals"
_LINE_SLACK = 2


def _checkout(name: str, url: str, commit: str) -> Path:
    dest = CACHE / name
    if not (dest / ".git").exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "init", "-q", str(dest)], check=True)
        subprocess.run(["git", "-C", str(dest), "remote", "add", "origin", url], check=True)
    subprocess.run(["git", "-C", str(dest), "fetch", "-q", "--depth", "1", "origin", commit], check=True)
    subprocess.run(["git", "-C", str(dest), "checkout", "-q", "--force", commit], check=True)
    return dest


def _findings(path: Path) -> list[tuple[str, int | None, str]]:
    out = []
    for scanner in (SecretsScanner(path), SASTScanner(path)):
        for f in scanner.scan():
            cwe = " ".join(re.findall(r"CWE-\d+", f.remediation or ""))
            out.append((f.file_path or "", f.line_start, f"{f.title} {f.extra.get('test_id', '')} {cwe} {f.category}"))
    return out


_live_osv = deps_module._query_osv
_offline: OfflineOSV | None = None


def _osv(package: str, version: str, ecosystem: str = "PyPI") -> list[dict] | None:
    global _offline
    vulns = _live_osv(package, version, ecosystem)
    if vulns is not None:
        return vulns
    _offline = _offline or OfflineOSV(CACHE)
    try:
        return _offline.query(package, version, ecosystem)
    except Exception:
        return None


def _vulnerable_packages(path: Path) -> list[str]:
    deps_module._query_osv = _osv
    try:
        found = DepsScanner(path).scan()
    finally:
        deps_module._query_osv = _live_osv
    return [f"{f.evidence or ''}\n{f.title}\n{f.description}" for f in found if f.category == "dependencies"]


def _matches(match: str | list[str], title: str) -> bool:
    options = [match] if isinstance(match, str) else match
    return any(m.lower() in title.lower() for m in options)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--only", help="comma-separated repo names")
    args = ap.parse_args()
    spec = json.loads((HERE / "external.json").read_text())
    if args.only:
        wanted = set(args.only.split(","))
        spec["repos"] = [r for r in spec["repos"] if r["name"] in wanted]

    found_total = labelled_total = 0
    problems: list[str] = []
    for repo in spec["repos"]:
        path = _checkout(repo["name"], repo["url"], repo["commit"])
        findings = _findings(path)
        hit = 0
        for issue in repo["issues"]:
            ok = any(
                file == issue["file"] and line is not None and abs(line - issue["line"]) <= _LINE_SLACK
                and _matches(issue["match"], title)
                for file, line, title in findings
            )
            hit += ok
            if not ok:
                problems.append(f"MISS  {repo['name']}: {issue['file']}:{issue['line']} ({issue['match']})")
        if repo.get("deps"):
            vulnerable = _vulnerable_packages(path)
            for dep in repo["deps"]:
                ok = any(re.search(rf"(^|\s|`){re.escape(dep['package'])}@", text) for text in vulnerable)
                hit += ok
                if not ok:
                    problems.append(f"MISS  {repo['name']}: dependency {dep['package']} not reported vulnerable")
        for clean in repo.get("clean", []):
            for file, line, title in findings:
                if file == clean["file"] and _matches(clean["match"], title):
                    problems.append(f"FALSE {repo['name']}: {file}:{line} {title.strip()} ({clean['why']})")
        found_total += hit
        labelled = len(repo["issues"]) + len(repo.get("deps", []))
        labelled_total += labelled
        print(f"{repo['name']:<28} {hit}/{labelled} labelled issues, {len(findings)} code findings")

    print(f"\nrecall on labelled issues: {found_total}/{labelled_total}")
    for p in problems:
        print(p)
    return 1 if args.check and problems else 0


if __name__ == "__main__":
    sys.exit(main())
