"""
Scan pipeline reliability.

Covers:
- the GitHub token never reaches git's argv, the clone URL, or a stored error
- a clone that hangs is stopped
- the job is committed before it is queued; a failed enqueue fails the job
- scans whose worker died stop blocking their repository
- cancelling a running scan sticks, and a timed-out scan is marked failed
- the AI executive summary and fix plan are returned with the scan
"""
from __future__ import annotations

import asyncio
import base64
import json
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, patch

import pytest
from httpx import AsyncClient

from app.core.config import settings
from app.db.base import new_uuid
from app.models.repo import Repo
from app.models.scan_job import ScanJob, ScanStatus
from app.workers import tasks
from tests.conftest import TestSessionLocal

TOKEN = "ghu_secretsecretsecret"


async def _repo(db_session, workspace, github_id: int) -> Repo:
    repo = Repo(
        id=new_uuid(), workspace_id=workspace.id, github_repo_id=github_id,
        full_name="test/pipeline", owner="test", name="pipeline",
        is_private=True, default_branch="main",
    )
    db_session.add(repo)
    await db_session.commit()
    return repo


async def _job(db_session, repo: Repo, **fields) -> ScanJob:
    job = ScanJob(id=new_uuid(), repo_id=repo.id, mode="standard", branch="main", **fields)
    db_session.add(job)
    await db_session.commit()
    return job


async def _fresh(job_id: str) -> ScanJob:
    """The row as stored, read in a session of its own."""
    async with TestSessionLocal() as other:
        return await other.get(ScanJob, job_id)


class _Proc:
    def __init__(self, returncode=0, stdout=b"abc123\n", stderr=b"", hang=False):
        self.returncode = returncode
        self._out = (stdout, stderr)
        self._hang = hang
        self.killed = False

    async def communicate(self):
        if self._hang:
            await asyncio.sleep(3600)
        return self._out

    def kill(self):
        self.killed = True

    async def wait(self):
        return -9


# ── Clone ──────────────────────────────────────────────────────────────────


def test_clone_url_carries_no_credentials():
    from app.services.github_service import GitHubService

    assert GitHubService.clone_url("octo", "repo") == "https://github.com/octo/repo.git"


@pytest.mark.asyncio
async def test_token_goes_to_git_as_a_header_not_in_argv(tmp_path):
    calls = []

    async def fake_exec(*args, **kwargs):
        calls.append((args, kwargs))
        return _Proc()

    with patch("asyncio.create_subprocess_exec", new=fake_exec):
        await tasks._clone_repo(
            "https://github.com/o/r.git", tmp_path / "c", 1, "main", token=TOKEN,
        )
    args, kwargs = calls[0]
    assert not any(TOKEN in a for a in args)
    env = kwargs["env"]
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    assert env["GIT_CONFIG_KEY_0"] == "http.https://github.com/.extraheader"
    expected = base64.b64encode(f"x-access-token:{TOKEN}".encode()).decode()
    assert env["GIT_CONFIG_VALUE_0"] == f"AUTHORIZATION: basic {expected}"


@pytest.mark.asyncio
async def test_clone_error_never_contains_the_token(tmp_path):
    basic = base64.b64encode(f"x-access-token:{TOKEN}".encode()).decode()
    stderr = f"fatal: https://x-access-token:{TOKEN}@github.com/o/r.git {basic}".encode()

    async def fake_exec(*args, **kwargs):
        return _Proc(returncode=128, stderr=stderr)

    with patch("asyncio.create_subprocess_exec", new=fake_exec):
        with pytest.raises(RuntimeError) as err:
            await tasks._clone_repo("https://github.com/o/r.git", tmp_path / "c", token=TOKEN)
    assert TOKEN not in str(err.value)
    assert basic not in str(err.value)


@pytest.mark.asyncio
async def test_a_hanging_clone_is_killed(tmp_path, monkeypatch):
    proc = _Proc(hang=True)

    async def fake_exec(*args, **kwargs):
        return proc

    monkeypatch.setattr(tasks, "CLONE_TIMEOUT_SECONDS", 0.05)
    with patch("asyncio.create_subprocess_exec", new=fake_exec):
        with pytest.raises(RuntimeError, match="did not finish"):
            await tasks._clone_repo("https://github.com/o/r.git", tmp_path / "c")
    assert proc.killed


# ── Admission ──────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_job_is_committed_before_it_is_queued(
    client: AsyncClient, auth_headers, test_workspace, db_session
):
    """The worker reads the job in its own session, possibly within milliseconds."""
    repo = await _repo(db_session, test_workspace, 61001)
    seen = []

    async def enqueue(job_id):
        async with TestSessionLocal() as other:
            seen.append(await other.get(ScanJob, job_id))

    with patch("app.workers.queue.enqueue_scan", new=enqueue):
        resp = await client.post("/api/v1/scans", json={"repo_id": repo.id}, headers=auth_headers)
    assert resp.status_code == 202, resp.text
    assert seen and seen[0] is not None


@pytest.mark.asyncio
async def test_a_scan_that_cannot_be_queued_fails_instead_of_blocking(
    client: AsyncClient, auth_headers, test_workspace, db_session
):
    repo = await _repo(db_session, test_workspace, 61002)
    with patch("app.workers.queue.enqueue_scan", new=AsyncMock(side_effect=ConnectionError("redis"))):
        resp = await client.post("/api/v1/scans", json={"repo_id": repo.id}, headers=auth_headers)
    assert resp.status_code == 202
    assert resp.json()["status"] == "failed"
    assert "could not be queued" in resp.json()["error_message"]

    # And the repository is not blocked by it.
    with patch("app.workers.queue.enqueue_scan", new_callable=AsyncMock):
        again = await client.post("/api/v1/scans", json={"repo_id": repo.id}, headers=auth_headers)
    assert again.json()["status"] == "queued"


@pytest.mark.asyncio
async def test_a_scan_whose_worker_died_stops_blocking_the_repo(
    client: AsyncClient, auth_headers, test_workspace, db_session
):
    repo = await _repo(db_session, test_workspace, 61003)
    dead = await _job(
        db_session, repo, status=ScanStatus.RUNNING,
        started_at=datetime.now(UTC) - timedelta(hours=3),
    )
    with patch("app.workers.queue.enqueue_scan", new_callable=AsyncMock):
        resp = await client.post("/api/v1/scans", json={"repo_id": repo.id}, headers=auth_headers)
    assert resp.status_code == 202, resp.text

    dead = await _fresh(dead.id)
    assert dead.status == ScanStatus.FAILED
    assert "stopped without finishing" in dead.error_message


@pytest.mark.asyncio
async def test_a_recent_running_scan_still_blocks(
    client: AsyncClient, auth_headers, test_workspace, db_session
):
    repo = await _repo(db_session, test_workspace, 61004)
    await _job(
        db_session, repo, status=ScanStatus.RUNNING,
        started_at=datetime.now(UTC) - timedelta(minutes=5),
    )
    with patch("app.workers.queue.enqueue_scan", new_callable=AsyncMock):
        resp = await client.post("/api/v1/scans", json={"repo_id": repo.id}, headers=auth_headers)
    assert resp.status_code == 429


@pytest.mark.asyncio
async def test_the_worker_reaper_fails_lost_queued_scans(db_session, test_workspace):
    from app.workers.runner import reap_stale_scans

    repo = await _repo(db_session, test_workspace, 61005)
    lost = await _job(
        db_session, repo, status=ScanStatus.QUEUED,
        created_at=datetime.now(UTC) - timedelta(hours=7),
    )
    fresh = await _job(db_session, repo, status=ScanStatus.QUEUED)
    with patch("app.workers.runner.AsyncSessionLocal", TestSessionLocal):
        assert await reap_stale_scans({}) >= 1
    assert (await _fresh(lost.id)).status == ScanStatus.FAILED
    assert (await _fresh(fresh.id)).status == ScanStatus.QUEUED


# ── Worker ─────────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_cancelling_a_running_scan_sticks(db_session, test_workspace, tmp_path, monkeypatch):
    repo = await _repo(db_session, test_workspace, 61006)
    job = await _job(db_session, repo, status=ScanStatus.QUEUED)
    monkeypatch.setattr(settings, "clone_base_dir", str(tmp_path))

    async def clone_then_cancel(*args, **kwargs):
        async with TestSessionLocal() as other:
            row = await other.get(ScanJob, job.id)
            row.status = ScanStatus.CANCELLED
            await other.commit()
        return "abc123"

    engine = AsyncMock()
    with (
        patch.object(tasks, "AsyncSessionLocal", TestSessionLocal),
        patch("app.services.github_tokens.workspace_token", new=AsyncMock(return_value=TOKEN)),
        patch.object(tasks, "_clone_repo", new=clone_then_cancel),
        patch.object(tasks, "AIEngine", return_value=engine),
    ):
        await tasks.run_scan({}, job.id)

    engine.run.assert_not_called()
    assert (await _fresh(job.id)).status == ScanStatus.CANCELLED


@pytest.mark.asyncio
async def test_a_timed_out_scan_is_marked_failed(db_session, test_workspace, tmp_path, monkeypatch):
    repo = await _repo(db_session, test_workspace, 61007)
    job = await _job(db_session, repo, status=ScanStatus.QUEUED)
    monkeypatch.setattr(settings, "clone_base_dir", str(tmp_path))

    with (
        patch.object(tasks, "AsyncSessionLocal", TestSessionLocal),
        patch("app.services.github_tokens.workspace_token", new=AsyncMock(return_value=TOKEN)),
        patch.object(tasks, "_clone_repo", new=AsyncMock(side_effect=asyncio.CancelledError)),
    ):
        with pytest.raises(asyncio.CancelledError):
            await tasks.run_scan({}, job.id)

    row = await _fresh(job.id)
    assert row.status == ScanStatus.FAILED
    assert "time limit" in row.error_message


@pytest.mark.asyncio
async def test_a_failed_scan_stores_no_token(db_session, test_workspace, tmp_path, monkeypatch):
    repo = await _repo(db_session, test_workspace, 61008)
    job = await _job(db_session, repo, status=ScanStatus.QUEUED)
    monkeypatch.setattr(settings, "clone_base_dir", str(tmp_path))

    with (
        patch.object(tasks, "AsyncSessionLocal", TestSessionLocal),
        patch("app.services.github_tokens.workspace_token", new=AsyncMock(return_value=TOKEN)),
        patch.object(tasks, "_clone_repo", new=AsyncMock(side_effect=RuntimeError(f"boom {TOKEN}"))),
    ):
        await tasks.run_scan({}, job.id)

    row = await _fresh(job.id)
    assert row.status == ScanStatus.FAILED
    assert TOKEN not in row.error_message


# ── API shape ──────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_scan_returns_ai_summary_and_fix_plan(
    client: AsyncClient, auth_headers, test_workspace, db_session
):
    repo = await _repo(db_session, test_workspace, 61009)
    summary = {
        "overview": "Mostly fine.", "top_risks": ["Leaked key"],
        "immediate_actions": ["Rotate it"], "positive_notes": ["Deps current"],
    }
    plan = {"summary": "Rotate first.", "steps": [{
        "order": 1, "title": "Rotate key", "finding_titles": ["Leaked key"],
        "action": "Rotate", "verification": "Old key rejected", "priority": "immediate",
    }]}
    job = await _job(
        db_session, repo, status=ScanStatus.SUCCEEDED,
        executive_summary=json.dumps(summary), fix_plan=json.dumps(plan),
    )
    resp = await client.get(f"/api/v1/scans/{job.id}", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    assert resp.json()["executive_summary"] == summary
    assert resp.json()["fix_plan"] == plan


@pytest.mark.asyncio
async def test_unreadable_stored_summary_is_null_not_500(
    client: AsyncClient, auth_headers, test_workspace, db_session
):
    repo = await _repo(db_session, test_workspace, 61010)
    job = await _job(
        db_session, repo, status=ScanStatus.SUCCEEDED,
        executive_summary="{not json", fix_plan=json.dumps({"steps": "nope"}),
    )
    resp = await client.get(f"/api/v1/scans/{job.id}", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    assert resp.json()["executive_summary"] is None
    assert resp.json()["fix_plan"] is None
