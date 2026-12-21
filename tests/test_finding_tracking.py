"""
Finding assignment and status.

Covers:
- assigning to a member and moving the status; both shown on the findings list
- the state carries over to the same finding in a later scan, after the line moved
- only workspace members can be assigned, and only members can change it
- unassigning with an explicit null; leaving fields out keeps them
- a finding marked fixed that a later default-branch scan still reports reopens;
  a feature-branch scan or a PR check does not reopen it
"""
from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient

from app.db.base import new_uuid
from app.models.finding import Finding
from app.models.finding_tracking import FindingTracking
from app.models.repo import Repo
from app.models.scan_job import ScanJob, ScanStatus
from app.models.user import User
from app.models.workspace import Workspace, WorkspaceMember
from app.services.tracking_service import reopen_seen


def _finding(job: ScanJob, line: int = 10) -> Finding:
    return Finding(
        id=new_uuid(), scan_job_id=job.id, category="sast", severity="high",
        confidence=0.9, title="SQL injection", description="d", file_path="app/db.py",
        line_start=line, fingerprint=f"fp-{uuid.uuid4().hex[:8]}",
    )


async def _repo_scan(db_session, workspace) -> tuple[Repo, ScanJob, Finding]:
    repo = Repo(
        id=new_uuid(), workspace_id=workspace.id, github_repo_id=int(uuid.uuid4().int % 10**9),
        full_name="t/track", owner="t", name="track", is_private=False, default_branch="main",
    )
    db_session.add(repo)
    job = ScanJob(
        id=new_uuid(), repo_id=repo.id, status=ScanStatus.SUCCEEDED, mode="standard",
        branch="main", risk_score=70, findings_count=1, high_count=1,
    )
    db_session.add(job)
    f = _finding(job)
    db_session.add(f)
    await db_session.commit()
    return repo, job, f


async def _later_scan(db_session, repo, *, branch="main", pr_number=None, line=14):
    job = ScanJob(
        id=new_uuid(), repo_id=repo.id, status=ScanStatus.SUCCEEDED, mode="standard",
        branch=branch, pr_number=pr_number, findings_count=1, high_count=1,
        created_at=datetime.now(UTC) + timedelta(minutes=5),
    )
    db_session.add(job)
    f = _finding(job, line=line)
    db_session.add(f)
    await db_session.commit()
    return job, f


async def _member(db_session, workspace) -> User:
    u = User(id=new_uuid(), email=f"m-{uuid.uuid4().hex[:6]}@example.com", display_name="Mia", is_active=True)
    db_session.add(u)
    db_session.add(WorkspaceMember(workspace_id=workspace.id, user_id=u.id, role="member"))
    await db_session.commit()
    return u


@pytest.mark.asyncio
async def test_assign_status_and_carry_over(client: AsyncClient, auth_headers, test_workspace, db_session):
    repo, job, f = await _repo_scan(db_session, test_workspace)
    mia = await _member(db_session, test_workspace)
    url = f"/api/v1/scans/{job.id}/findings/{f.id}/tracking"

    listed = await client.get(f"/api/v1/scans/{job.id}/findings", headers=auth_headers)
    assert listed.json()[0]["status"] == "open"
    assert listed.json()[0]["assignee"] is None

    r = await client.patch(url, json={"assignee_id": mia.id, "status": "in_progress"}, headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "in_progress"
    assert r.json()["assignee"] == {"id": mia.id, "name": "Mia"}

    # Leaving assignee out keeps it.
    r = await client.patch(url, json={"status": "open"}, headers=auth_headers)
    assert r.json()["assignee"]["id"] == mia.id

    # A later scan, the line moved: same owner.
    job2, f2 = await _later_scan(db_session, repo)
    listed = await client.get(f"/api/v1/scans/{job2.id}/findings", headers=auth_headers)
    [row] = listed.json()
    assert row["id"] == f2.id
    assert row["assignee"]["id"] == mia.id

    # Explicit null unassigns.
    r = await client.patch(url, json={"assignee_id": None}, headers=auth_headers)
    assert r.json()["assignee"] is None
    assert r.json()["status"] == "open"


@pytest.mark.asyncio
async def test_only_members(client: AsyncClient, auth_headers, test_workspace, db_session):
    _, job, f = await _repo_scan(db_session, test_workspace)
    url = f"/api/v1/scans/{job.id}/findings/{f.id}/tracking"

    outsider = User(id=new_uuid(), email=f"o-{uuid.uuid4().hex[:6]}@example.com", is_active=True)
    db_session.add(outsider)
    await db_session.commit()
    r = await client.patch(url, json={"assignee_id": outsider.id}, headers=auth_headers)
    assert r.status_code == 422, r.text

    r = await client.patch(url, json={"status": "done"}, headers=auth_headers)
    assert r.status_code == 422

    # A scan in another workspace cannot be touched.
    other = Workspace(id=new_uuid(), name="Other", slug=f"other-{uuid.uuid4().hex[:6]}")
    db_session.add(other)
    await db_session.commit()
    _, ojob, of = await _repo_scan(db_session, other)
    r = await client.patch(
        f"/api/v1/scans/{ojob.id}/findings/{of.id}/tracking", json={"status": "fixed"},
        headers=auth_headers,
    )
    assert r.status_code in (403, 404)


@pytest.mark.asyncio
async def test_member_who_left_is_not_shown(client: AsyncClient, auth_headers, test_workspace, db_session):
    _, job, f = await _repo_scan(db_session, test_workspace)
    mia = await _member(db_session, test_workspace)
    url = f"/api/v1/scans/{job.id}/findings/{f.id}/tracking"
    await client.patch(url, json={"assignee_id": mia.id}, headers=auth_headers)

    m = await db_session.get(WorkspaceMember, (await db_session.execute(
        WorkspaceMember.__table__.select().where(WorkspaceMember.user_id == mia.id)
    )).first().id)
    await db_session.delete(m)
    await db_session.commit()
    listed = await client.get(f"/api/v1/scans/{job.id}/findings", headers=auth_headers)
    assert listed.json()[0]["assignee"] is None


@pytest.mark.asyncio
async def test_fixed_reopens_only_on_default_branch(
    client: AsyncClient, auth_headers, test_workspace, db_session
):
    repo, job, f = await _repo_scan(db_session, test_workspace)
    url = f"/api/v1/scans/{job.id}/findings/{f.id}/tracking"
    r = await client.patch(url, json={"status": "fixed"}, headers=auth_headers)
    assert r.json()["status"] == "fixed"

    # A feature branch or a PR check says nothing about the fix landing.
    feature, _ = await _later_scan(db_session, repo, branch="feature")
    assert await reopen_seen(db_session, feature, repo.default_branch) == 0
    pr, _ = await _later_scan(db_session, repo, pr_number=7)
    assert await reopen_seen(db_session, pr, repo.default_branch) == 0

    # A scan that started before it was marked fixed does not undo the mark.
    early = ScanJob(
        id=new_uuid(), repo_id=repo.id, status=ScanStatus.SUCCEEDED, mode="standard",
        branch="main", created_at=datetime.now(UTC) - timedelta(hours=1),
    )
    db_session.add(early)
    db_session.add(_finding(early))
    await db_session.commit()
    assert await reopen_seen(db_session, early, repo.default_branch) == 0

    main, f2 = await _later_scan(db_session, repo)
    assert await reopen_seen(db_session, main, repo.default_branch) == 1
    await db_session.commit()
    listed = await client.get(f"/api/v1/scans/{main.id}/findings", headers=auth_headers)
    assert listed.json()[0]["status"] == "open"
    assert listed.json()[0]["status_reopened"] is True

    # The next change clears the reopened flag.
    r = await client.patch(url, json={"status": "in_progress"}, headers=auth_headers)
    assert r.json()["status_reopened"] is False
    rows = (await db_session.execute(
        FindingTracking.__table__.select().where(FindingTracking.repo_id == repo.id)
    )).all()
    assert len(rows) == 1
