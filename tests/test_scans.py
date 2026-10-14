"""
Scan endpoint tests.

Covers:
- POST /scans (create scan job)
- GET /scans/{id} (status)
- GET /scans/{id}/findings
- Scan with mocked worker pipeline
"""
from __future__ import annotations

import uuid
from unittest.mock import AsyncMock, patch

import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_create_scan_requires_auth(client: AsyncClient, test_workspace, db_session):
    # Attach a repo first so we have a repo_id
    from app.db.base import new_uuid
    from app.models.repo import Repo

    repo = Repo(
        id=new_uuid(),
        workspace_id=test_workspace.id,
        github_repo_id=99999,
        full_name="test/repo",
        owner="test",
        name="repo",
        is_private=False,
        default_branch="main",
    )
    db_session.add(repo)
    await db_session.commit()

    resp = await client.post("/api/v1/scans", json={"repo_id": repo.id})
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_create_scan_success(client: AsyncClient, auth_headers, test_workspace, db_session):
    from app.db.base import new_uuid
    from app.models.repo import Repo

    repo = Repo(
        id=new_uuid(),
        workspace_id=test_workspace.id,
        github_repo_id=77777,
        full_name="test/myrepo",
        owner="test",
        name="myrepo",
        is_private=False,
        default_branch="main",
    )
    db_session.add(repo)
    await db_session.commit()

    with patch("app.workers.queue.enqueue_scan", new_callable=AsyncMock) as mock_enqueue:
        resp = await client.post(
            "/api/v1/scans",
            json={"repo_id": repo.id, "mode": "standard"},
            headers=auth_headers,
        )
        assert resp.status_code == 202, resp.text
        data = resp.json()
        assert data["status"] == "queued"
        assert data["repo_id"] == repo.id
        mock_enqueue.assert_awaited_once()


@pytest.mark.asyncio
async def test_get_scan_not_found(client: AsyncClient, auth_headers):
    fake_id = str(uuid.uuid4())
    resp = await client.get(f"/api/v1/scans/{fake_id}", headers=auth_headers)
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_get_scan_found(client: AsyncClient, auth_headers, test_workspace, db_session):
    from app.db.base import new_uuid
    from app.models.repo import Repo
    from app.models.scan_job import ScanJob

    repo = Repo(
        id=new_uuid(), workspace_id=test_workspace.id,
        github_repo_id=55555, full_name="test/r2",
        owner="test", name="r2", is_private=False, default_branch="main",
    )
    db_session.add(repo)
    await db_session.flush()

    job = ScanJob(
        id=new_uuid(), repo_id=repo.id, status="queued", mode="standard",
        findings_count=0, critical_count=0, high_count=0, medium_count=0, low_count=0,
    )
    db_session.add(job)
    await db_session.commit()

    resp = await client.get(f"/api/v1/scans/{job.id}", headers=auth_headers)
    assert resp.status_code == 200
    assert resp.json()["id"] == job.id
    assert resp.json()["status"] == "queued"


@pytest.mark.asyncio
async def test_list_findings_empty(client: AsyncClient, auth_headers, test_workspace, db_session):
    from app.db.base import new_uuid
    from app.models.repo import Repo
    from app.models.scan_job import ScanJob

    repo = Repo(
        id=new_uuid(), workspace_id=test_workspace.id,
        github_repo_id=44444, full_name="test/r3",
        owner="test", name="r3", is_private=False, default_branch="main",
    )
    db_session.add(repo)
    await db_session.flush()

    job = ScanJob(
        id=new_uuid(), repo_id=repo.id, status="succeeded", mode="standard",
        findings_count=0, critical_count=0, high_count=0, medium_count=0, low_count=0,
    )
    db_session.add(job)
    await db_session.commit()

    resp = await client.get(f"/api/v1/scans/{job.id}/findings", headers=auth_headers)
    assert resp.status_code == 200
    assert resp.json() == []


# ── Branches ──────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("name", ["main", "feature/login", "release-1.2", "user/fix_bug+2"])
def test_branch_names_git_allows_are_accepted(name):
    from app.services.scan_service import validate_branch_name
    assert validate_branch_name(name) == name


@pytest.mark.parametrize("name", [
    "", "-upload-pack=evil", "--help", "a..b", "a b", "a;rm -rf", "feature/", "x.lock",
    ".hidden", "a//b", "a/.b", "$(id)", "x" * 201,
])
def test_branch_names_that_could_pose_as_options_are_refused(name):
    from app.core.errors import ValidationError
    from app.services.scan_service import validate_branch_name
    with pytest.raises(ValidationError):
        validate_branch_name(name)


async def _repo(db_session, test_workspace, gh_id: int):
    from app.db.base import new_uuid
    from app.models.repo import Repo

    repo = Repo(
        id=new_uuid(), workspace_id=test_workspace.id, github_repo_id=gh_id,
        full_name=f"test/b{gh_id}", owner="test", name=f"b{gh_id}",
        is_private=False, default_branch="main",
    )
    db_session.add(repo)
    await db_session.commit()
    return repo


@pytest.mark.asyncio
async def test_a_scan_can_target_any_branch(client: AsyncClient, auth_headers, test_workspace, db_session):
    repo = await _repo(db_session, test_workspace, 55501)
    with patch("app.workers.queue.enqueue_scan", new_callable=AsyncMock):
        resp = await client.post(
            "/api/v1/scans",
            json={"repo_id": repo.id, "branch": "feature/login"},
            headers=auth_headers,
        )
    assert resp.status_code == 202, resp.text
    assert resp.json()["branch"] == "feature/login"


@pytest.mark.asyncio
async def test_a_scan_without_a_branch_uses_the_default(
    client: AsyncClient, auth_headers, test_workspace, db_session
):
    repo = await _repo(db_session, test_workspace, 55502)
    with patch("app.workers.queue.enqueue_scan", new_callable=AsyncMock):
        resp = await client.post("/api/v1/scans", json={"repo_id": repo.id}, headers=auth_headers)
    assert resp.json()["branch"] == "main"


@pytest.mark.asyncio
async def test_a_bad_branch_name_is_refused(client: AsyncClient, auth_headers, test_workspace, db_session):
    repo = await _repo(db_session, test_workspace, 55503)
    with patch("app.workers.queue.enqueue_scan", new_callable=AsyncMock) as enqueue:
        resp = await client.post(
            "/api/v1/scans", json={"repo_id": repo.id, "branch": "--upload-pack=x"},
            headers=auth_headers,
        )
    assert resp.status_code == 422, resp.text
    enqueue.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_branch_github_does_not_know_is_refused(
    client: AsyncClient, auth_headers, test_workspace, db_session
):
    repo = await _repo(db_session, test_workspace, 55504)
    with (
        patch("app.services.scan_service._resolve_github_token", new=AsyncMock(return_value="t")),
        patch("app.services.github_service.GitHubService.get_repo",
              new=AsyncMock(return_value={"size": 1})),
        patch("app.services.github_service.GitHubService.branch_exists",
              new=AsyncMock(return_value=False)),
        patch("app.workers.queue.enqueue_scan", new_callable=AsyncMock),
    ):
        resp = await client.post(
            "/api/v1/scans", json={"repo_id": repo.id, "branch": "nope"}, headers=auth_headers,
        )
    assert resp.status_code == 404
    assert "no branch named" in resp.text


@pytest.mark.asyncio
async def test_branches_are_listed_default_first(
    client: AsyncClient, auth_headers, test_workspace, db_session
):
    repo = await _repo(db_session, test_workspace, 55505)
    branches = [{"name": "zeta"}, {"name": "main", "protected": True}, {"name": "Alpha"}]
    with (
        patch("app.services.scan_service._resolve_github_token", new=AsyncMock(return_value="t")),
        patch("app.services.github_service.GitHubService.list_branches",
              new=AsyncMock(return_value=branches)),
    ):
        resp = await client.get(
            f"/api/v1/workspaces/{test_workspace.id}/repos/{repo.id}/branches",
            headers=auth_headers,
        )
    assert resp.status_code == 200, resp.text
    assert resp.json() == [
        {"name": "main", "protected": True, "is_default": True},
        {"name": "Alpha", "protected": False, "is_default": False},
        {"name": "zeta", "protected": False, "is_default": False},
    ]


@pytest.mark.asyncio
async def test_the_clone_checks_out_the_requested_branch(tmp_path):
    """And `--` keeps the URL from ever being read as an option."""
    from app.workers import tasks

    calls = []

    class Proc:
        returncode = 0

        async def communicate(self):
            return b"abc123\n", b""

    async def fake_exec(*args, **kwargs):
        calls.append(args)
        return Proc()

    with patch("asyncio.create_subprocess_exec", new=fake_exec):
        commit = await tasks._clone_repo("https://example/x.git", tmp_path / "c", 5, "feature/a")
    assert commit == "abc123"
    clone = calls[0]
    assert "--branch=feature/a" in clone
    assert clone.index("--") < clone.index("https://example/x.git")
