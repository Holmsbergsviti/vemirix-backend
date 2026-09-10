"""
Report service tests.

Covers build_report_context():
- suppressed findings are excluded
- severity counts are correct and findings are severity-sorted
- executive_summary / fix_plan JSON is parsed
- risk label mapping
"""
from __future__ import annotations

import json

from app.models.finding import Finding
from app.models.repo import Repo
from app.models.scan_job import ScanJob
from app.services.report_service import _risk_label, build_report_context


def _finding(severity: str, title: str, suppressed: bool = False) -> Finding:
    return Finding(
        id=title,
        scan_job_id="job-1",
        category="sast",
        severity=severity,
        confidence=0.9,
        title=title,
        description="desc",
        fingerprint=f"fp-{title}",
        suppressed=suppressed,
    )


def _job() -> ScanJob:
    repo = Repo(
        id="repo-1", workspace_id="ws-1", github_repo_id=1,
        owner="octo", name="hello", full_name="octo/hello",
        is_private=False, default_branch="main",
    )
    job = ScanJob(id="job-1", repo_id="repo-1", status="succeeded", mode="safe", risk_score=72)
    job.repo = repo
    job.commit_hash = "abcdef1234"
    job.branch = "main"
    job.executive_summary = json.dumps({"overview": "ok", "top_risks": ["a"], "immediate_actions": ["b"]})
    job.fix_plan = json.dumps({"summary": "s", "steps": []})
    job.findings = [
        _finding("low", "low-1"),
        _finding("critical", "crit-1"),
        _finding("high", "high-1"),
        _finding("medium", "supp", suppressed=True),
    ]
    return job


def test_risk_label_bands():
    assert _risk_label(85) == "Critical"
    assert _risk_label(65) == "High"
    assert _risk_label(45) == "Moderate"
    assert _risk_label(25) == "Low"
    assert _risk_label(5) == "Minimal"


def test_build_report_context_excludes_suppressed_and_sorts():
    ctx = build_report_context(_job())
    # suppressed one dropped → 3 findings
    assert ctx["findings_count"] == 3
    assert [f.severity for f in ctx["findings"]] == ["critical", "high", "low"]
    assert ctx["critical_count"] == 1
    assert ctx["high_count"] == 1
    assert ctx["medium_count"] == 0
    assert ctx["low_count"] == 1


def test_build_report_context_parses_json_blocks():
    ctx = build_report_context(_job())
    assert ctx["repo_name"] == "octo/hello"
    assert ctx["risk_label"] == "High"      # score 72
    assert ctx["executive_summary"]["overview"] == "ok"
    assert ctx["fix_plan"]["summary"] == "s"
