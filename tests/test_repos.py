"""
Repo attach endpoint tests.

Guards the flat-vs-raw shape bug: the attach endpoint sends
{github_repo_id, owner: "<str>", ...} and repo_service must accept it.
"""
from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient


async def _register(client: AsyncClient, email: str) -> dict:
    resp = await client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": "SecurePass1!", "display_name": "R"},
    )
    assert resp.status_code == 201, resp.text
    data = resp.json()
    return {"headers": {"Authorization": f"Bearer {data['tokens']['access_token']}"}}


@pytest.mark.asyncio
async def test_attach_repo_flat_shape(client: AsyncClient):
    user = await _register(client, f"repo-{uuid.uuid4().hex[:6]}@example.com")
    ws_id = (await client.get("/api/v1/workspaces", headers=user["headers"])).json()[0]["id"]

    body = {
        "github_repo_id": 1169968312,
        "owner": "octo",
        "name": "hello-world",
        "full_name": "octo/hello-world",
        "private": True,
        "default_branch": "main",
        "description": "sample",
        "clone_url": "https://github.com/octo/hello-world.git",
    }
    resp = await client.post(
        f"/api/v1/workspaces/{ws_id}/repos", json=body, headers=user["headers"]
    )
    assert resp.status_code == 201, resp.text
    data = resp.json()
    assert data["owner"] == "octo"
    assert data["github_repo_id"] == 1169968312
    assert "id" in data  # a UUID, distinct from github_repo_id

    # And it shows up in the workspace repo list
    listed = await client.get(f"/api/v1/workspaces/{ws_id}/repos", headers=user["headers"])
    assert listed.status_code == 200
    assert any(r["full_name"] == "octo/hello-world" for r in listed.json())


@pytest.mark.asyncio
async def test_scan_history_carries_counts_and_finish_time(
    client: AsyncClient, auth_headers, test_workspace, db_session
):
    """The repo page's history table shows High/Medium counts and when a scan finished."""
    from datetime import UTC, datetime

    from app.db.base import new_uuid
    from app.models.repo import Repo
    from app.models.scan_job import ScanJob

    repo = Repo(
        id=new_uuid(), workspace_id=test_workspace.id, github_repo_id=55555,
        full_name="test/history", owner="test", name="history",
        is_private=False, default_branch="main",
    )
    db_session.add(repo)
    await db_session.flush()
    done = datetime(2026, 10, 14, 9, 0, tzinfo=UTC)
    db_session.add(ScanJob(
        id=new_uuid(), repo_id=repo.id,
        status="succeeded", mode="standard", risk_score=97, findings_count=41,
        critical_count=0, high_count=18, medium_count=23, low_count=0,
        commit_hash="3d8b07ee00ec22f049b55f983f2bca13881cb67c", branch="main",
        finished_at=done,
    ))
    await db_session.commit()

    resp = await client.get(
        f"/api/v1/workspaces/{test_workspace.id}/repos/{repo.id}/scans",
        headers=auth_headers,
    )
    assert resp.status_code == 200, resp.text
    [row] = resp.json()
    assert row["high_count"] == 18
    assert row["medium_count"] == 23
    assert row["low_count"] == 0
    assert row["finished_at"].startswith("2026-10-14T09:00")
