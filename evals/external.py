"""
Blind check on public vulnerable apps that are not in the labelled corpus.

The corpus in evals/corpus was written alongside the rules, so its 100% is a
regression guard, not an accuracy figure. This is the other half: apps written
by other people, pinned to a commit, labelled once and then left alone. A rule
change that helps the corpus but not these is tuning, not progress.

    python -m evals.external            # clone (cached), scan, report
    python -m evals.external --check    # exit 1 if a labelled issue is missed or a clean file fires

Needs network for the first clone; not run in CI.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from app.scanners.python.sast import SASTScanner
from app.scanners.python.secrets import SecretsScanner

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
            out.append((f.file_path or "", f.line_start, f"{f.title} {f.extra.get('test_id', '')}"))
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    spec = json.loads((HERE / "external.json").read_text())

    found_total = labelled_total = 0
    problems: list[str] = []
    for repo in spec["repos"]:
        path = _checkout(repo["name"], repo["url"], repo["commit"])
        findings = _findings(path)
        hit = 0
        for issue in repo["issues"]:
            ok = any(
                file == issue["file"] and line is not None and abs(line - issue["line"]) <= _LINE_SLACK
                and issue["match"] in title
                for file, line, title in findings
            )
            hit += ok
            if not ok:
                problems.append(f"MISS  {repo['name']}: {issue['file']}:{issue['line']} ({issue['match']})")
        for clean in repo.get("clean", []):
            for file, line, title in findings:
                if file == clean["file"] and clean["match"] in title:
                    problems.append(f"FALSE {repo['name']}: {file}:{line} {title.strip()} ({clean['why']})")
        found_total += hit
        labelled_total += len(repo["issues"])
        note = f"  not covered: {repo['not_covered']}" if repo.get("not_covered") else ""
        print(f"{repo['name']:<22} {hit}/{len(repo['issues'])} labelled issues, {len(findings)} findings{note}")

    print(f"\nrecall on labelled issues: {found_total}/{labelled_total}")
    for p in problems:
        print(p)
    return 1 if args.check and problems else 0


if __name__ == "__main__":
    sys.exit(main())
