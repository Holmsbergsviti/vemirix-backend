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
from pathlib import Path

import pytest
from httpx import AsyncClient

from app.ai.risk_score import band_for_score
from app.models.finding import Finding
from app.models.repo import Repo
from app.models.scan_job import ScanJob
from app.services.report_service import build_report_context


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
    job = ScanJob(id="job-1", repo_id="repo-1", status="succeeded", mode="standard", risk_score=72)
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
    assert band_for_score(85) == "Critical"
    assert band_for_score(65) == "High"
    assert band_for_score(45) == "Moderate"
    assert band_for_score(25) == "Low"
    assert band_for_score(5) == "Minimal"
    # Capped at the worst open finding.
    assert band_for_score(91, "high") == "High"
    assert band_for_score(45, "low") == "Low"
    assert band_for_score(10, None) == "Minimal"
    assert band_for_score(91, "critical") == "Critical"


def test_the_report_uses_the_same_bands_as_the_score():
    """
    The report service kept its own copy of these thresholds, which is two
    copies too many -- the frontend has one as well. A band shown on a PDF that
    disagrees with the one shown in the UI is the kind of inconsistency nobody
    reports and everybody notices.
    """
    from app.ai.risk_score import _label

    for score in (0, 19, 20, 39, 40, 59, 60, 79, 80, 100):
        assert band_for_score(score) == _label(score)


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


# ── The report endpoint ───────────────────────────────────────────────────────
#
# These exist because the failure they cover was invisible to every other test.
# The worker wrote the PDF to its own container's disk and the API looked for it
# on its own, so downloads failed for every scan ever run while the unit tests
# for rendering and for storage both passed. Neither one crossed the boundary
# where the bug lived.

async def _succeeded_scan(db_session, workspace, *, pdf_path=None):
    from app.db.base import new_uuid
    from app.models.finding import Finding
    from app.models.repo import Repo
    from app.models.scan_job import ScanJob

    repo = Repo(
        id=new_uuid(), workspace_id=workspace.id, github_repo_id=4242,
        full_name="acme/billing-api", owner="acme", name="billing-api",
        is_private=True, default_branch="main",
    )
    db_session.add(repo)
    await db_session.flush()

    job = ScanJob(
        id=new_uuid(), repo_id=repo.id, status="succeeded", mode="standard",
        risk_score=81, score_version=2, findings_count=1, critical_count=1,
        commit_hash="8c41f0a", branch="main", pdf_path=pdf_path,
    )
    db_session.add(job)
    await db_session.flush()

    db_session.add(Finding(
        id=new_uuid(), scan_job_id=job.id, category="secrets", severity="critical",
        confidence=0.95, title="Stripe live secret key committed to source",
        description="A Stripe live-mode secret key is hardcoded.",
        file_path="app/payments/stripe_client.py", line_start=14,
        evidence='STRIPE_SECRET_KEY = "sk_l****REDACTED****"',
        remediation="Revoke and rotate the key.", fingerprint="fp-report-1",
    ))
    await db_session.commit()
    return job


@pytest.mark.asyncio
async def test_report_downloads_with_nothing_stored_on_disk(
    client: AsyncClient, auth_headers, test_workspace, db_session
):
    """
    The scan has no pdf_path and no file exists anywhere. A report must still
    download, because it is rendered from the database on request.
    """
    job = await _succeeded_scan(db_session, test_workspace, pdf_path=None)

    resp = await client.get(f"/api/v1/scans/{job.id}/report", headers=auth_headers)

    assert resp.status_code == 200, resp.text
    assert resp.headers["content-type"] == "application/pdf"
    assert resp.content.startswith(b"%PDF-"), "not a PDF"
    assert len(resp.content) > 1000
    assert job.id[:8] in resp.headers["content-disposition"]


@pytest.mark.asyncio
async def test_report_does_not_read_a_stale_path_from_another_container(
    client: AsyncClient, auth_headers, test_workspace, db_session
):
    """
    A pdf_path left over from the old behaviour points at a file on the
    worker's filesystem. The API must ignore it and render, not 500.
    """
    job = await _succeeded_scan(
        db_session, test_workspace, pdf_path="/tmp/vemirix-clones/reports/gone.pdf"
    )

    resp = await client.get(f"/api/v1/scans/{job.id}/report", headers=auth_headers)

    assert resp.status_code == 200, resp.text
    assert resp.content.startswith(b"%PDF-")


@pytest.mark.asyncio
async def test_report_refuses_a_scan_that_has_not_succeeded(
    client: AsyncClient, auth_headers, test_workspace, db_session
):
    from app.db.base import new_uuid
    from app.models.repo import Repo
    from app.models.scan_job import ScanJob

    repo = Repo(
        id=new_uuid(), workspace_id=test_workspace.id, github_repo_id=4343,
        full_name="acme/other", owner="acme", name="other",
        is_private=False, default_branch="main",
    )
    db_session.add(repo)
    await db_session.flush()
    job = ScanJob(id=new_uuid(), repo_id=repo.id, status="running", mode="standard")
    db_session.add(job)
    await db_session.commit()

    resp = await client.get(f"/api/v1/scans/{job.id}/report", headers=auth_headers)
    assert resp.status_code == 404
    assert "running" in resp.text


@pytest.mark.asyncio
async def test_report_requires_auth(client: AsyncClient, test_workspace, db_session):
    job = await _succeeded_scan(db_session, test_workspace)
    resp = await client.get(f"/api/v1/scans/{job.id}/report")
    assert resp.status_code == 401


# ── The rendered document ─────────────────────────────────────────────────────
#
# The report used to be the dark web UI pasted onto paper: it read like a
# screenshot, had no description of the project, and wrapped every long token
# with `word-break: break-all`, which split ordinary words mid-letter.

def _render_html(ctx: dict) -> str:
    from app.services.report_service import _jinja_env

    return _jinja_env.get_template("report.html").render(**ctx)


def test_breakable_escapes_and_offers_break_points_only_after_separators():
    from app.services.report_service import _breakable

    out = str(_breakable("src/<app>/very_long_name.py"))
    assert out == "src/<wbr>&lt;app&gt;/<wbr>very_<wbr>long_<wbr>name.<wbr>py"


def test_report_describes_the_project():
    job = _job()
    job.repo.description = "Billing service for the merchant portal."
    ctx = build_report_context(job)

    assert ctx["repo_description"] == "Billing service for the merchant portal."
    assert ctx["repo_private"] is False
    assert ctx["scan_mode"] == "standard"

    html = _render_html(ctx)
    assert "Project overview" in html
    assert "Billing service for the merchant portal." in html
    assert "Scope of this assessment" in html


def test_only_code_evidence_may_break_inside_a_word():
    css = (Path(__file__).parent.parent / "app" / "templates" / "report.css").read_text()
    rules = [r for r in css.split("}") if "break-all" in r and not r.strip().startswith("/*")]
    assert len(rules) == 1 and "pre.evidence" in rules[0]


def test_a_scan_with_nothing_optional_still_renders():
    """No findings, no AI output, no description, not finished: still a report."""
    repo = Repo(
        id="repo-2", workspace_id="ws-1", github_repo_id=2,
        owner="octo", name="empty", full_name="octo/empty",
        is_private=True, default_branch="main",
    )
    job = ScanJob(id="job-2", repo_id="repo-2", status="succeeded", mode="standard", risk_score=0)
    job.repo = repo
    job.findings = []

    html = _render_html(build_report_context(job))
    assert "octo/empty" in html
    assert "no description on GitHub" in html
    assert "Detailed findings" not in html


_MAP = {
    "services": [{"id": "shop", "name": "shop", "root": "", "stack": ["Python", "Flask"]}],
    "nodes": [
        {"id": "shop:views", "category": "component", "label": "OrderViews", "tag": "CONTROLLER",
         "file": "app/views.py", "line": 1},
        {"id": "shop:ext:stripe", "category": "external", "kind": "external", "label": "api.stripe.com"},
    ],
    "flows": [{"kind": "http", "name": "POST /orders", "http": {"verb": "POST", "path": "/orders"},
               "entry": "shop:views", "steps": []}],
}


def test_the_report_shows_the_architecture_map():
    job = _job()
    for f in job.findings:
        f.arch_node_id = "shop:views"
    ctx = build_report_context(job, _MAP)
    assert ctx["architecture"]["entry_point_count"] == 1
    # Only open findings count: three of the four.
    assert ctx["architecture"]["components_with_findings"][0]["findings"] == 3
    html = _render_html(ctx)
    assert "How the code fits together" in html
    # (paths and hosts get break points inside them, so only whole words are checked)
    assert "HTTP routes" in html and "Talks to" in html and "OrderViews" in html and "stripe" in html
    # A scan without a map renders as before.
    assert "How the code fits together" not in _render_html(build_report_context(_job()))


def test_the_report_groups_findings_like_the_archlens_report():
    job = _job()
    job.findings[0].file_path = "app/a.py"
    job.findings[1].file_path = "app/a.py"
    job.findings[1].arch_node_id = "shop:views"
    ctx = build_report_context(job, _MAP)

    # Numbered worst first, grouped by severity, open findings only.
    assert [n for n, _ in ctx["numbered"]] == [1, 2, 3]
    assert [sev for sev, _ in ctx["severity_groups"]] == ["critical", "high", "low"]
    assert ctx["by_type"] == [{
        "label": "Code weaknesses", "worst": "critical", "count": 3,
        "counts": [("critical", 1), ("high", 1), ("low", 1)],
    }]
    assert ctx["by_file"]["rows"] == [{"path": "app/a.py", "counts": [("critical", 1), ("low", 1)]}]
    assert ctx["by_file"]["elsewhere"] == 1
    assert ctx["component_names"]["shop:views"] == "OrderViews"

    html = _render_html(ctx)
    assert "Findings by type" in html and "Where they are" in html and "All findings" in html
    assert 'id="F-1"' in html and 'href="#F-1"' in html
    # The finding card names the component it sits in.
    assert "OrderViews" in html.split('id="F-1"')[1]


def test_by_type_splits_a_mixed_type_by_severity():
    from app.services.report_service import _by_type

    job = _job()
    job.findings = [
        Finding(id=f"s{i}", scan_job_id="job-1", category="secrets", severity=sev, confidence=0.9,
                title=f"s{i}", description="d", fingerprint=f"fp-s{i}", suppressed=False)
        for i, sev in enumerate(["high", "high", "low", "low", "low"])
    ]
    (row,) = _by_type(job.findings)
    assert row["worst"] == "high" and row["count"] == 5
    assert row["counts"] == [("high", 2), ("low", 3)]


def test_summary_does_not_force_a_page_after_the_index():
    html = _render_html(build_report_context(_job()))
    assert '<section class="flow-section">' in html
    assert html.index("All findings") < html.index("flow-section")
