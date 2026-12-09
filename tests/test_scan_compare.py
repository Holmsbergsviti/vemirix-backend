"""Comparing a scan with an earlier one: new, fixed and unchanged findings."""
from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient

from app.db.base import new_uuid
from app.models.finding import Finding
from app.models.repo import Repo
from app.models.scan_job import ScanJob, ScanStatus


def _finding(job_id: str, fp: str, severity: str = "high", **extra) -> Finding:
    return Finding(
        id=new_uuid(), scan_job_id=job_id, category="sast", severity=severity,
        confidence=0.9, title=f"Issue {fp}", description="d", file_path="app/x.py",
        line_start=1, fingerprint=fp, **extra,
    )


def _job(repo_id: str, at: datetime, score: int, branch: str = "main", status=ScanStatus.SUCCEEDED):
    return ScanJob(
        id=new_uuid(), repo_id=repo_id, status=status, mode="standard", risk_score=score,
        branch=branch, created_at=at,
    )


async def _repo(db_session, workspace) -> Repo:
    repo = Repo(
        id=new_uuid(), workspace_id=workspace.id, github_repo_id=int(uuid.uuid4().int % 10**9),
        full_name="t/c", owner="t", name="c", is_private=False, default_branch="main",
    )
    db_session.add(repo)
    await db_session.flush()
    return repo


@pytest.mark.asyncio
async def test_compare_new_fixed_unchanged(
    client: AsyncClient, auth_headers, test_workspace, db_session
):
    repo = await _repo(db_session, test_workspace)
    t0 = datetime(2026, 12, 1, tzinfo=UTC)
    old = _job(repo.id, t0, 80)
    other_branch = _job(repo.id, t0 + timedelta(hours=1), 10, branch="dev")
    new = _job(repo.id, t0 + timedelta(days=1), 55)
    db_session.add_all([old, other_branch, new])
    await db_session.flush()
    db_session.add_all([
        _finding(old.id, "stays"), _finding(old.id, "fixed"),
        _finding(old.id, "dismissed-before", suppressed=True),
        _finding(other_branch.id, "elsewhere"),
        _finding(new.id, "stays"), _finding(new.id, "fresh", "critical"),
        _finding(new.id, "dismissed-before", suppressed=True),
    ])
    await db_session.commit()

    resp = await client.get(f"/api/v1/scans/{new.id}/compare", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["baseline"]["id"] == old.id  # same branch, not the newer dev scan
    assert [f["fingerprint"] for f in data["new"]] == ["fresh"]
    assert [f["fingerprint"] for f in data["fixed"]] == ["fixed"]
    assert data["unchanged"] == 1
    assert data["score_delta"] == -25

    # Against a chosen scan (any branch of the same repository).
    resp = await client.get(
        f"/api/v1/scans/{new.id}/compare", params={"against": other_branch.id}, headers=auth_headers,
    )
    assert resp.status_code == 200
    assert {f["fingerprint"] for f in resp.json()["new"]} == {"stays", "fresh"}


@pytest.mark.asyncio
async def test_compare_without_baseline_and_refusals(
    client: AsyncClient, auth_headers, test_workspace, db_session
):
    repo = await _repo(db_session, test_workspace)
    other = await _repo(db_session, test_workspace)
    t0 = datetime(2026, 12, 1, tzinfo=UTC)
    first = _job(repo.id, t0, 40)
    running = _job(repo.id, t0 + timedelta(days=1), 0, status=ScanStatus.RUNNING)
    foreign = _job(other.id, t0, 40)
    db_session.add_all([first, running, foreign])
    await db_session.flush()
    db_session.add(_finding(first.id, "a"))
    await db_session.commit()

    resp = await client.get(f"/api/v1/scans/{first.id}/compare", headers=auth_headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["baseline"] is None and data["score_delta"] is None
    assert [f["fingerprint"] for f in data["new"]] == ["a"]

    assert (await client.get(f"/api/v1/scans/{running.id}/compare", headers=auth_headers)).status_code == 422
    assert (await client.get(
        f"/api/v1/scans/{first.id}/compare", params={"against": foreign.id}, headers=auth_headers,
    )).status_code == 404
    assert (await client.get(
        f"/api/v1/scans/{first.id}/compare", params={"against": first.id}, headers=auth_headers,
    )).status_code == 422
