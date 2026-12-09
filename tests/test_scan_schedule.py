"""Scheduled scans: setting a schedule, which repositories are due, who they run as."""
from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, patch

import pytest
from httpx import AsyncClient

from app.core.errors import ForbiddenError, RateLimitError
from app.db.base import new_uuid
from app.models.repo import Repo
from app.models.scan_job import ScanJob, ScanStatus
from app.services.repo_service import due_scheduled_repos, run_due_scans


async def _repo(db_session, workspace, schedule="off", by=None) -> Repo:
    repo = Repo(
        id=new_uuid(), workspace_id=workspace.id, github_repo_id=int(uuid.uuid4().int % 10**9),
        full_name=f"t/{uuid.uuid4().hex[:6]}", owner="t", name="s", is_private=False,
        default_branch="main", scan_schedule=schedule, scheduled_by=by,
    )
    db_session.add(repo)
    await db_session.flush()
    return repo


@pytest.mark.asyncio
async def test_set_schedule_via_api(client: AsyncClient, auth_headers, test_workspace, db_session, test_user):
    repo = await _repo(db_session, test_workspace)
    await db_session.commit()
    url = f"/api/v1/workspaces/{test_workspace.id}/repos/{repo.id}/schedule"

    resp = await client.put(url, json={"schedule": "weekly"}, headers=auth_headers)
    assert resp.status_code == 200, resp.text
    assert resp.json()["scan_schedule"] == "weekly"
    assert repo.scheduled_by == test_user.id

    assert (await client.put(url, json={"schedule": "hourly"}, headers=auth_headers)).status_code == 422
    resp = await client.put(url, json={"schedule": "off"}, headers=auth_headers)
    assert resp.json()["scan_schedule"] == "off"
    assert repo.scheduled_by is None


@pytest.mark.asyncio
async def test_due_depends_on_interval_and_last_scan(db_session, test_workspace, test_user):
    now = datetime(2026, 12, 9, 12, 0, tzinfo=UTC)
    off = await _repo(db_session, test_workspace, "off")
    never = await _repo(db_session, test_workspace, "daily", test_user.id)
    fresh = await _repo(db_session, test_workspace, "daily", test_user.id)
    stale = await _repo(db_session, test_workspace, "daily", test_user.id)
    weekly = await _repo(db_session, test_workspace, "weekly", test_user.id)
    for repo, age in ((fresh, timedelta(hours=3)), (stale, timedelta(hours=24)), (weekly, timedelta(days=3))):
        db_session.add(ScanJob(
            id=new_uuid(), repo_id=repo.id, status=ScanStatus.FAILED, mode="standard",
            created_at=now - age,
        ))
    await db_session.commit()

    due = {r.id for r in await due_scheduled_repos(db_session, now)}
    assert never.id in due and stale.id in due
    assert off.id not in due and fresh.id not in due and weekly.id not in due


@pytest.mark.asyncio
async def test_run_due_scans_runs_as_the_member_and_isolates_failures(
    db_session, test_workspace, test_user
):
    ok = await _repo(db_session, test_workspace, "daily", test_user.id)
    busy = await _repo(db_session, test_workspace, "daily", test_user.id)
    gone = await _repo(db_session, test_workspace, "daily", test_user.id)
    await db_session.commit()

    ours = {ok.id, busy.id, gone.id}
    busy_id, gone_id, uid = busy.id, gone.id, test_user.id
    started_ids: list[str] = []

    async def fake_create(db, repo_id, user_id, mode="standard", **_):
        if repo_id not in ours:  # repositories other tests left on a schedule
            return
        assert user_id == uid and mode == "standard"
        started_ids.append(repo_id)
        if repo_id == busy_id:
            raise RateLimitError("A scan is already running for this repository.")
        if repo_id == gone_id:
            raise ForbiddenError("You do not have access to this repository.")

    with patch("app.services.scan_service.create_scan_job", new=AsyncMock(side_effect=fake_create)):
        await run_due_scans(db_session)
    assert set(started_ids) == ours

    await db_session.refresh(gone)
    await db_session.refresh(busy)
    await db_session.refresh(ok)
    assert gone.scan_schedule == "off" and gone.scheduled_by is None  # lost access: switched off
    assert busy.scan_schedule == "daily"  # busy: try again next tick
    assert ok.scan_schedule == "daily"
