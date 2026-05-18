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
    from app.models.repo import Repo
    from app.db.base import new_uuid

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
    from app.models.repo import Repo
    from app.db.base import new_uuid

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

    with patch("app.services.scan_service.enqueue_scan", new_callable=AsyncMock) as mock_enqueue:
        resp = await client.post(
            "/api/v1/scans",
            json={"repo_id": repo.id, "mode": "safe"},
            headers=auth_headers,
        )
        assert resp.status_code == 202, resp.text
        data = resp.json()
        assert data["status"] == "pending"
        assert data["repo_id"] == repo.id
        mock_enqueue.assert_awaited_once()


@pytest.mark.asyncio
async def test_get_scan_not_found(client: AsyncClient, auth_headers):
    fake_id = str(uuid.uuid4())
    resp = await client.get(f"/api/v1/scans/{fake_id}", headers=auth_headers)
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_get_scan_found(client: AsyncClient, auth_headers, test_workspace, db_session):
    from app.models.repo import Repo
    from app.models.scan_job import ScanJob
    from app.db.base import new_uuid

    repo = Repo(
        id=new_uuid(), workspace_id=test_workspace.id,
        github_repo_id=55555, full_name="test/r2",
        owner="test", name="r2", is_private=False, default_branch="main",
    )
    db_session.add(repo)
    await db_session.flush()

    job = ScanJob(
        id=new_uuid(), repo_id=repo.id, status="pending", mode="safe",
        findings_count=0, critical_count=0, high_count=0, medium_count=0, low_count=0,
    )
    db_session.add(job)
    await db_session.commit()

    resp = await client.get(f"/api/v1/scans/{job.id}", headers=auth_headers)
    assert resp.status_code == 200
    assert resp.json()["id"] == job.id
    assert resp.json()["status"] == "pending"


@pytest.mark.asyncio
async def test_list_findings_empty(client: AsyncClient, auth_headers, test_workspace, db_session):
    from app.models.repo import Repo
    from app.models.scan_job import ScanJob
    from app.db.base import new_uuid

    repo = Repo(
        id=new_uuid(), workspace_id=test_workspace.id,
        github_repo_id=44444, full_name="test/r3",
        owner="test", name="r3", is_private=False, default_branch="main",
    )
    db_session.add(repo)
    await db_session.flush()

    job = ScanJob(
        id=new_uuid(), repo_id=repo.id, status="completed", mode="safe",
        findings_count=0, critical_count=0, high_count=0, medium_count=0, low_count=0,
    )
    db_session.add(job)
    await db_session.commit()

    resp = await client.get(f"/api/v1/scans/{job.id}/findings", headers=auth_headers)
    assert resp.status_code == 200
    assert resp.json() == []
