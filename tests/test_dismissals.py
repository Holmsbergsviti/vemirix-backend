"""
Dismissing findings.

Covers:
- dismissing takes the finding out of the score and the default list
- the dismissal is kept for the repository and applied to later scans, even
  after the line moved
- restoring counts it again, also for an AI-triage dismissal
- removing a repository dismissal; access control
"""
from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient

from app.db.base import new_uuid
from app.models.finding import Finding
from app.models.repo import Repo
from app.models.scan_job import ScanJob, ScanStatus
from app.scanners.normalize import CanonicalFinding
from app.services.suppression_service import apply_to_findings


async def _scan(db_session, workspace) -> tuple[Repo, ScanJob, Finding, Finding]:
    repo = Repo(
        id=new_uuid(), workspace_id=workspace.id, github_repo_id=int(uuid.uuid4().int % 10**9),
        full_name="t/d", owner="t", name="d", is_private=False, default_branch="main",
    )
    db_session.add(repo)
    job = ScanJob(
        id=new_uuid(), repo_id=repo.id, status=ScanStatus.SUCCEEDED, mode="standard",
        risk_score=90, findings_count=2, critical_count=1, high_count=1,
    )
    db_session.add(job)
    critical = Finding(
        id=new_uuid(), scan_job_id=job.id, category="secrets", severity="critical",
        confidence=0.9, title="AWS key", description="d", file_path="tests/fixture.py",
        line_start=3, fingerprint="fp1",
    )
    high = Finding(
        id=new_uuid(), scan_job_id=job.id, category="sast", severity="high",
        confidence=0.9, title="SQL injection", description="d", file_path="app/db.py",
        line_start=10, fingerprint="fp2", suppressed=True,
        suppressed_reason="AI triage: parameterised", agent_verdict="not_exploitable",
    )
    db_session.add_all([critical, high])
    await db_session.commit()
    # The high one was dismissed by triage, so the stored counts are the critical only.
    job.findings_count, job.high_count = 1, 0
    await db_session.commit()
    return repo, job, critical, high


@pytest.mark.asyncio
async def test_dismiss_rescored_listed_and_restored(
    client: AsyncClient, auth_headers, test_workspace, db_session
):
    repo, job, critical, _ = await _scan(db_session, test_workspace)

    resp = await client.post(
        f"/api/v1/scans/{job.id}/findings/{critical.id}/dismiss",
        json={"kind": "false_positive", "reason": "test fixture"}, headers=auth_headers,
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["finding"]["suppressed"] is True
    assert "false positive" in body["finding"]["suppressed_reason"]
    assert "test fixture" in body["finding"]["suppressed_reason"]
    assert body["scan"]["critical_count"] == 0
    assert body["scan"]["findings_count"] == 0
    assert body["scan"]["risk_score"] == 0

    listed = await client.get(f"/api/v1/scans/{job.id}/findings", headers=auth_headers)
    assert listed.json() == []

    dismissals = await client.get(
        f"/api/v1/workspaces/{test_workspace.id}/repos/{repo.id}/dismissals", headers=auth_headers,
    )
    assert [d["title"] for d in dismissals.json()] == ["AWS key"]
    assert dismissals.json()[0]["kind"] == "false_positive"

    restored = await client.delete(
        f"/api/v1/scans/{job.id}/findings/{critical.id}/dismiss", headers=auth_headers,
    )
    assert restored.status_code == 200
    assert restored.json()["finding"]["suppressed"] is False
    assert restored.json()["scan"]["critical_count"] == 1
    assert restored.json()["scan"]["risk_score"] > 0
    dismissals = await client.get(
        f"/api/v1/workspaces/{test_workspace.id}/repos/{repo.id}/dismissals", headers=auth_headers,
    )
    assert dismissals.json() == []


@pytest.mark.asyncio
async def test_restoring_an_ai_dismissal_counts_it(
    client: AsyncClient, auth_headers, test_workspace, db_session
):
    _, job, _, high = await _scan(db_session, test_workspace)
    resp = await client.delete(
        f"/api/v1/scans/{job.id}/findings/{high.id}/dismiss", headers=auth_headers,
    )
    assert resp.status_code == 200
    assert resp.json()["scan"]["high_count"] == 1
    assert resp.json()["scan"]["findings_count"] == 2


@pytest.mark.asyncio
async def test_a_dismissal_carries_to_later_scans_after_the_line_moved(
    client: AsyncClient, auth_headers, test_workspace, db_session
):
    repo, job, critical, _ = await _scan(db_session, test_workspace)
    await client.post(
        f"/api/v1/scans/{job.id}/findings/{critical.id}/dismiss",
        json={"kind": "accepted_risk"}, headers=auth_headers,
    )

    def cf(title, path, line):
        return CanonicalFinding(
            scanner="secrets", category="secrets", severity="critical", confidence=0.9,
            title=title, description="d", fingerprint=f"{title}{line}", file_path=path,
            line_start=line,
        )

    later = [cf("AWS key", "tests/fixture.py", 40), cf("AWS key", "app/real.py", 3)]
    assert await apply_to_findings(db_session, repo, later) == 1
    assert later[0].suppressed and "accepted risk" in later[0].suppressed_reason
    assert "Test User" in later[0].suppressed_reason
    assert not later[1].suppressed


@pytest.mark.asyncio
async def test_removing_a_dismissal_stops_it_applying(
    client: AsyncClient, auth_headers, test_workspace, db_session
):
    repo, job, critical, _ = await _scan(db_session, test_workspace)
    await client.post(
        f"/api/v1/scans/{job.id}/findings/{critical.id}/dismiss",
        json={"kind": "false_positive"}, headers=auth_headers,
    )
    base = f"/api/v1/workspaces/{test_workspace.id}/repos/{repo.id}/dismissals"
    dismissal_id = (await client.get(base, headers=auth_headers)).json()[0]["id"]
    assert (await client.delete(f"{base}/{dismissal_id}", headers=auth_headers)).status_code == 204
    assert (await client.delete(f"{base}/{dismissal_id}", headers=auth_headers)).status_code == 404

    later = [CanonicalFinding(
        scanner="secrets", category="secrets", severity="critical", confidence=0.9,
        title="AWS key", description="d", fingerprint="x", file_path="tests/fixture.py",
    )]
    assert await apply_to_findings(db_session, repo, later) == 0


@pytest.mark.asyncio
async def test_bad_kind_and_outsiders_are_refused(
    client: AsyncClient, auth_headers, test_workspace, db_session
):
    _, job, critical, _ = await _scan(db_session, test_workspace)
    bad = await client.post(
        f"/api/v1/scans/{job.id}/findings/{critical.id}/dismiss",
        json={"kind": "meh"}, headers=auth_headers,
    )
    assert bad.status_code == 422

    other = await client.post(
        "/api/v1/auth/register",
        json={"email": f"o-{uuid.uuid4().hex[:6]}@example.com", "password": "SecurePass1!"},
    )
    headers = {"Authorization": f"Bearer {other.json()['tokens']['access_token']}"}
    resp = await client.post(
        f"/api/v1/scans/{job.id}/findings/{critical.id}/dismiss",
        json={"kind": "false_positive"}, headers=headers,
    )
    assert resp.status_code == 403

    wrong_scan = await client.post(
        f"/api/v1/scans/{job.id}/findings/{uuid.uuid4()}/dismiss",
        json={"kind": "false_positive"}, headers=auth_headers,
    )
    assert wrong_scan.status_code == 404
