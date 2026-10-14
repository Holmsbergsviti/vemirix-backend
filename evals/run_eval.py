"""
Vemirix quality harness.

Runs the scanners against a labelled corpus and reports precision, recall and
duplication. This is the measurement the roadmap's signal-quality work is scored
against — every later change to a scanner, and the Phase v3 triage agent, has to
move these numbers or it has not been shown to help.

    python -m evals.run_eval                    # score the corpus
    python -m evals.run_eval --json report.json # machine-readable report
    python -m evals.run_eval --check            # non-zero exit on regression (CI)
    python -m evals.run_eval --update-baseline  # accept current numbers
    python -m evals.run_eval --label PATH       # emit a labels skeleton for any repo
    python -m evals.run_eval --agent            # scanners + AI triage agent (needs an API key)

Deliberately does not touch the API, the database or the queue: it drives
`app.scanners` directly, so it runs in CI in seconds with no services.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import subprocess
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.scanners.base import IgnoreRules  # noqa: E402
from app.scanners.history import GitHistorySecretsScanner  # noqa: E402
from app.scanners.normalize import CanonicalFinding, normalize  # noqa: E402
from app.scanners.python.sast import SASTScanner  # noqa: E402
from app.scanners.python.secrets import SecretsScanner  # noqa: E402
from evals.metrics import CaseResult, aggregate, score_case  # noqa: E402

CORPUS = Path(__file__).parent / "corpus"
# Git-history cases. A repository cannot be committed inside this one, so each
# case is a list of commits that is replayed into a temporary repository.
HISTORY_CORPUS = Path(__file__).parent / "history"
BASELINE = Path(__file__).parent / "baseline.json"
# The agent's numbers are kept apart from the scanners': they cost money and
# need an API key to produce, so CI cannot gate on them, and a model update can
# move them without any change in this repository.
AGENT_BASELINE = Path(__file__).parent / "agent_baseline.json"

# Called with (checkout, scanner findings); returns the findings to score.
Triage = Callable[[Path, list[CanonicalFinding]], list[CanonicalFinding]]

# The dependency scanner is excluded by default: it queries OSV over the
# network, so including it would make the harness slow, flaky, and dependent on
# an external service's uptime for a CI gate. Score it separately when needed.
SCANNERS = (SecretsScanner, SASTScanner)


def scan_dir(path: Path, *, history: bool = False) -> list[CanonicalFinding]:
    # One set of ignore rules shared by every scanner, exactly as the worker
    # builds them — so the harness measures the pipeline the product runs.
    ignore = IgnoreRules.for_repo(path)
    raw: list[Any] = []
    for scanner_cls in SCANNERS:
        raw.extend(scanner_cls(path, ignore=ignore).scan())
    if history:
        live = {f.extra["value_digest"] for f in raw if "value_digest" in f.extra}
        raw.extend(GitHistorySecretsScanner(path, ignore=ignore, live_digests=live).scan())
    return normalize(raw)


def build_history_repo(case: dict[str, Any], target: Path) -> None:
    """Replay a history case's commits into an empty repository at `target`."""
    env = {
        **os.environ,
        # Ignore the developer's own git config (signing, hooks, templates).
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "eval", "GIT_AUTHOR_EMAIL": "eval@example.com",
        "GIT_COMMITTER_NAME": "eval", "GIT_COMMITTER_EMAIL": "eval@example.com",
    }

    def git(*args: str) -> None:
        subprocess.run(["git", "-C", str(target), *args], check=True, env=env, capture_output=True)

    git("init", "-q")
    for commit in case["commits"]:
        for rel, content in commit["files"].items():
            path = target / rel
            if content is None:
                path.unlink()
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content)
        git("add", "-A")
        git("commit", "-q", "--allow-empty", "-m", commit["message"])


def run_corpus(triage: Triage | None = None) -> tuple[list[CaseResult], dict[str, Any]]:
    results: list[CaseResult] = []
    for case_dir in sorted(p for p in CORPUS.iterdir() if p.is_dir()):
        labels_file = case_dir / "labels.json"
        if not labels_file.exists():
            print(f"  ! {case_dir.name}: no labels.json, skipped", file=sys.stderr)
            continue
        labels = json.loads(labels_file.read_text())
        findings = scan_dir(case_dir)
        if triage:
            findings = triage(case_dir, findings)
        results.append(_score(case_dir.name, labels, findings))
    for case_file in sorted(HISTORY_CORPUS.glob("*.json")):
        case = json.loads(case_file.read_text())
        with tempfile.TemporaryDirectory(prefix="vemirix-eval-") as tmp:
            repo = Path(tmp)
            build_history_repo(case, repo)
            findings = scan_dir(repo, history=True)
            if triage:
                findings = triage(repo, findings)
        results.append(_score(case.get("case", case_file.stem), case, findings))
    return results, aggregate(results)


def _score(case: str, labels: dict[str, Any], findings: list[CanonicalFinding]) -> CaseResult:
    """Score what is reported. Findings the agent dismissed are scored separately, as its own record."""
    result = score_case(case, labels, [f for f in findings if not f.suppressed])
    dismissed = [f for f in findings if f.suppressed]
    if dismissed:
        judged = score_case(case, labels, dismissed)
        # A dismissed real issue is the agent's worst mistake; a dismissed
        # trap is exactly its job.
        result.wrongly_dismissed = [
            {"label_id": m.label_id, "file": m.file, "line": m.line} for m in judged.true_positives
        ]
        result.rightly_dismissed = [fp["trap_id"] for fp in judged.false_positives]
    return result


def make_agent_triage(provider_name: str | None, model_profile: str) -> tuple[Triage, list[Any]]:
    """A Triage callback that runs the real agent, and the list its stats are collected in."""
    from app.ai.agent.triage import TriageAgent
    from app.ai.providers.router import get_provider

    provider = get_provider(provider_name)
    runs: list[Any] = []

    def triage(repo: Path, findings: list[CanonicalFinding]) -> list[CanonicalFinding]:
        result = asyncio.run(
            TriageAgent(provider, model_profile=model_profile).run(repo, findings, IgnoreRules.for_repo(repo))
        )
        runs.append(result.stats)
        return result.findings

    return triage, runs


# ── Reporting ──────────────────────────────────────────────────────────────

def print_report(results: list[CaseResult], summary: dict[str, Any]) -> None:
    print("\nVemirix scanner quality\n" + "=" * 62)

    for r in results:
        print(f"\n{r.case}")
        print(
            f"  reported {r.reported_total:>3}   "
            f"found {len(r.true_positives)}/{r.expected_total}   "
            f"false positives {len(r.false_positives)}   "
            f"duplicates {len(r.duplicates)}"
        )
        for fn in r.false_negatives:
            print(f"    MISSED    {fn['file']}:{fn.get('line', '?')}  {fn['note']}")
        for fp in r.false_positives:
            print(f"    WRONG     [{fp['severity']}] {fp['file']}:{fp['line']}  {fp['title']}")
            print(f"              why: {fp['why_wrong']}")
        for d in r.duplicates:
            print(f"    DUPLICATE {d['file']}:{d['line']}  {d['title']}  (already counted as {d['label_id']})")
        for u in r.unlabelled:
            print(f"    UNLABELLED [{u['severity']}] {u['file']}:{u['line']}  {u['title']}")
        for w in r.wrongly_dismissed:
            print(f"    DISMISSED A REAL ISSUE  {w['file']}:{w['line']}  ({w['label_id']})")
        for t in r.rightly_dismissed:
            print(f"    dismissed trap          {t}")

    print("\n" + "=" * 62)
    print(f"  precision            {summary['precision']:.1%}   (of judged reports, how many were real)")
    print(f"  recall               {summary['recall']:.1%}   (of real issues, how many were found)")
    print(f"  F1                   {summary['f1']:.1%}")
    print(f"  reports per issue    {summary['reports_per_issue']}   (1.00 is ideal; higher means noise)")
    print(
        f"  tp {summary['true_positives']}  fn {summary['false_negatives']}  "
        f"fp {summary['false_positives']}  dup {summary['duplicates']}  "
        f"unlabelled {summary['unlabelled']}"
    )

    if summary["severity_mismatches"]:
        print("\n  Severity disagreements (label vs scanner):")
        for m in summary["severity_mismatches"]:
            direction = "UNDER-rated" if m["delta"] < 0 else "OVER-rated"
            print(f"    {m['label_id']:26} expected {m['expected']:8} got {m['reported']:8}  {direction}")
    print()


def emit_label_skeleton(target: Path) -> None:
    """
    Print a labels.json skeleton for a real repository.

    This is the on-ramp for hand-labelling: scan a repo you know, mark each
    finding real or not, and the result drops into the corpus in the format the
    harness already scores. Every entry starts in `expected` — moving one to
    `traps` is the act of calling it a false positive.
    """
    findings = scan_dir(target)
    skeleton = {
        "case": target.name,
        "description": f"Hand-labelled findings from {target}. REVIEW EVERY ENTRY.",
        "_instructions": (
            "For each entry decide: is this genuinely exploitable in this codebase? "
            "If yes, keep it under 'expected' and set the severity you would defend. "
            "If no, move the whole entry to 'traps' and replace 'note' with why it is wrong. "
            "Delete this key when done."
        ),
        "expected": [
            {
                "id": f"{f.category}-{i:03d}",
                "file": f.file_path,
                "line": f.line_start,
                "category": f.category,
                "severity": f.severity,
                "note": f.title,
            }
            for i, f in enumerate(findings, start=1)
        ],
        "traps": [],
    }
    print(json.dumps(skeleton, indent=2))


# ── Baseline gate ──────────────────────────────────────────────────────────

def check_against_baseline(summary: dict[str, Any], baseline: Path = BASELINE) -> int:
    if not baseline.exists():
        print("No baseline recorded. Run with --update-baseline first.", file=sys.stderr)
        return 1

    base = json.loads(baseline.read_text())["summary"]
    failed = False

    # Precision and recall may not fall. Duplicates and false positives may not
    # rise. Tolerance is deliberately zero: the corpus is deterministic, so any
    # movement is a real change in behaviour and should be looked at.
    for metric, higher_is_better in (("precision", True), ("recall", True), ("f1", True)):
        now, was = summary[metric], base[metric]
        if higher_is_better and now < was:
            print(f"REGRESSION  {metric}: {was:.1%} -> {now:.1%}", file=sys.stderr)
            failed = True
    for metric in ("false_positives", "duplicates"):
        if summary[metric] > base[metric]:
            print(f"REGRESSION  {metric}: {base[metric]} -> {summary[metric]}", file=sys.stderr)
            failed = True

    if failed:
        print(
            "\nIf the change is intended, re-run with --update-baseline and say why "
            "in the commit message.",
            file=sys.stderr,
        )
        return 1

    improved = [
        m for m in ("precision", "recall", "f1") if summary[m] > base[m]
    ]
    print(
        f"OK  precision {summary['precision']:.1%}  recall {summary['recall']:.1%}  "
        f"fp {summary['false_positives']}  dup {summary['duplicates']}"
        + (f"  (improved: {', '.join(improved)} — consider --update-baseline)" if improved else "")
    )
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Vemirix scanner quality harness")
    ap.add_argument("--json", metavar="PATH", help="write the full report as JSON")
    ap.add_argument("--check", action="store_true", help="exit non-zero on regression")
    ap.add_argument("--update-baseline", action="store_true", help="record current metrics as the baseline")
    ap.add_argument("--label", metavar="REPO", help="emit a labels skeleton for a repository")
    ap.add_argument("--quiet", action="store_true", help="summary only")
    ap.add_argument(
        "--agent", action="store_true",
        help="run the AI triage agent on each case's findings (calls a model; needs an API key)",
    )
    ap.add_argument("--provider", choices=["anthropic", "openai"], help="provider for --agent")
    ap.add_argument("--profile", default="balanced", choices=["fast", "balanced", "best"])
    args = ap.parse_args()

    if args.label:
        emit_label_skeleton(Path(args.label).resolve())
        return 0

    triage, runs = (None, [])
    if args.agent:
        triage, runs = make_agent_triage(args.provider, args.profile)
    baseline = AGENT_BASELINE if args.agent else BASELINE

    results, summary = run_corpus(triage)
    if args.agent:
        from app.ai.agent.prompts import PROMPT_VERSION
        summary["agent"] = {
            "prompt_version": PROMPT_VERSION,
            "provider": args.provider or "default",
            "profile": args.profile,
            "wrongly_dismissed": sum(len(r.wrongly_dismissed) for r in results),
            "rightly_dismissed": sum(len(r.rightly_dismissed) for r in results),
            "steps": sum(s.steps for s in runs),
            "prompt_tokens": sum(s.prompt_tokens for s in runs),
            "completion_tokens": sum(s.completion_tokens for s in runs),
            "stopped": sorted({reason for s in runs for reason in s.stopped}),
        }

    if not args.quiet:
        print_report(results, summary)
    if args.agent:
        a = summary["agent"]
        print(
            f"  agent {a['prompt_version']}: {a['steps']} turns, "
            f"{a['prompt_tokens']:,} in / {a['completion_tokens']:,} out tokens, "
            f"dismissed {a['rightly_dismissed']} traps and {a['wrongly_dismissed']} real issues"
            + (f", stopped early: {', '.join(a['stopped'])}" if a["stopped"] else "")
        )

    report = {
        "summary": summary,
        "cases": [
            {
                "case": r.case,
                "reported_total": r.reported_total,
                "expected_total": r.expected_total,
                "true_positives": len(r.true_positives),
                "false_negatives": r.false_negatives,
                "false_positives": r.false_positives,
                "duplicates": r.duplicates,
                "unlabelled": r.unlabelled,
            }
            for r in results
        ],
    }

    if args.json:
        Path(args.json).write_text(json.dumps(report, indent=2) + "\n")
        print(f"report written to {args.json}")

    if args.update_baseline:
        baseline.write_text(json.dumps(report, indent=2) + "\n")
        print(f"baseline updated: {baseline}")
        return 0

    if args.check:
        return check_against_baseline(summary, baseline)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
