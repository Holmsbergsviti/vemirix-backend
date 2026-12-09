"""
Repo attach endpoint tests.

Guards the flat-vs-raw shape bug: the attach endpoint sends
{github_repo_id, owner: "<str>", ...} and repo_service must accept it.
"""
from __future__ import annotations

import uuid
from unittest.mock import AsyncMock, patch

import pytest
from httpx import AsyncClient


@pytest.fixture(autouse=True)
def _keys(monkeypatch):
    """GitHub tokens are encrypted at rest, so storing one needs a keyring."""
    from cryptography.fernet import Fernet

    from app.core import crypto

    monkeypatch.setattr(
        crypto.settings, "encryption_keys", [Fernet.generate_key().decode()], raising=False
    )
    crypto._keyring.cache_clear()
    yield
    crypto._keyring.cache_clear()


async def _register(client: AsyncClient, email: str) -> dict:
    resp = await client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": "SecurePass1!", "display_name": "R"},
    )
    assert resp.status_code == 201, resp.text
    data = resp.json()
    return {"headers": {"Authorization": f"Bearer {data['tokens']['access_token']}"}}


_GITHUB_REPO = {
    "id": 1169968312,
    "owner": {"login": "octo"},
    "name": "hello-world",
    "full_name": "octo/hello-world",
    "private": True,
    "default_branch": "trunk",
    "description": "from github",
    "clone_url": "https://github.com/octo/hello-world.git",
}


async def _connect_github(user_id: str) -> None:
    from app.db.base import new_uuid
    from app.models.user import GitHubIdentity
    from tests.conftest import TestSessionLocal

    async with TestSessionLocal() as db:
        db.add(GitHubIdentity(
            id=new_uuid(), user_id=user_id, github_id=uuid.uuid4().hex[:8],
            github_login="me", access_token="ghu_mine",
        ))
        await db.commit()


async def _me(client: AsyncClient, headers: dict) -> str:
    return (await client.get("/api/v1/users/me", headers=headers)).json()["id"]


@pytest.mark.asyncio
async def test_attach_repo_flat_shape(client: AsyncClient):
    user = await _register(client, f"repo-{uuid.uuid4().hex[:6]}@example.com")
    await _connect_github(await _me(client, user["headers"]))
    ws_id = (await client.get("/api/v1/workspaces", headers=user["headers"])).json()[0]["id"]

    # Whatever the client claims, the stored metadata is GitHub's.
    body = {
        "github_repo_id": 1169968312,
        "owner": "someone-else",
        "name": "hello-world",
        "full_name": "someone-else/hello-world",
        "private": False,
        "default_branch": "main",
        "clone_url": "https://evil.example/x.git",
    }
    lookup = AsyncMock(return_value=_GITHUB_REPO)
    with patch("app.services.github_service.GitHubService.get_repo_by_id", new=lookup):
        resp = await client.post(
            f"/api/v1/workspaces/{ws_id}/repos", json=body, headers=user["headers"]
        )
    assert resp.status_code == 201, resp.text
    lookup.assert_awaited_once_with("ghu_mine", 1169968312)
    data = resp.json()
    assert data["owner"] == "octo"
    assert data["full_name"] == "octo/hello-world"
    assert data["is_private"] is True
    assert data["default_branch"] == "trunk"
    assert data["github_repo_id"] == 1169968312
    assert "id" in data  # a UUID, distinct from github_repo_id

    # And it shows up in the workspace repo list
    listed = await client.get(f"/api/v1/workspaces/{ws_id}/repos", headers=user["headers"])
    assert listed.status_code == 200
    assert any(r["full_name"] == "octo/hello-world" for r in listed.json())


@pytest.mark.asyncio
async def test_attach_by_id_only(client: AsyncClient):
    user = await _register(client, f"repo-{uuid.uuid4().hex[:6]}@example.com")
    await _connect_github(await _me(client, user["headers"]))
    ws_id = (await client.get("/api/v1/workspaces", headers=user["headers"])).json()[0]["id"]
    with patch("app.services.github_service.GitHubService.get_repo_by_id",
               new=AsyncMock(return_value=_GITHUB_REPO)):
        resp = await client.post(
            f"/api/v1/workspaces/{ws_id}/repos", json={"github_repo_id": 1169968312},
            headers=user["headers"],
        )
    assert resp.status_code == 201, resp.text


@pytest.mark.asyncio
async def test_a_repo_your_github_cannot_read_is_refused(client: AsyncClient):
    """The scan would clone with another member's token; attaching must use yours."""
    user = await _register(client, f"repo-{uuid.uuid4().hex[:6]}@example.com")
    await _connect_github(await _me(client, user["headers"]))
    ws_id = (await client.get("/api/v1/workspaces", headers=user["headers"])).json()[0]["id"]
    with patch("app.services.github_service.GitHubService.get_repo_by_id",
               new=AsyncMock(return_value=None)):
        resp = await client.post(
            f"/api/v1/workspaces/{ws_id}/repos", json={"github_repo_id": 42},
            headers=user["headers"],
        )
    assert resp.status_code == 404
    listed = await client.get(f"/api/v1/workspaces/{ws_id}/repos", headers=user["headers"])
    assert listed.json() == []


@pytest.mark.asyncio
async def test_attaching_without_github_asks_to_connect_it(client: AsyncClient):
    user = await _register(client, f"repo-{uuid.uuid4().hex[:6]}@example.com")
    ws_id = (await client.get("/api/v1/workspaces", headers=user["headers"])).json()[0]["id"]
    resp = await client.post(
        f"/api/v1/workspaces/{ws_id}/repos", json={"github_repo_id": 42}, headers=user["headers"],
    )
    assert resp.status_code == 403
    assert resp.json()["error"] == "github_reauth_required"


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


# ── Layout: pin, group, drag order, and the list's latest scan ─────────────


async def _seed_repos(db_session, workspace_id: str, names: list[str]) -> list[str]:
    from app.db.base import new_uuid
    from app.models.repo import Repo

    ids = []
    for i, name in enumerate(names):
        repo = Repo(
            id=new_uuid(), workspace_id=workspace_id, github_repo_id=900000 + i + hash(name) % 1000,
            full_name=f"acme/{name}", owner="acme", name=name,
            is_private=False, default_branch="main",
        )
        db_session.add(repo)
        ids.append(repo.id)
    await db_session.commit()
    return ids


def _names(rows: list[dict]) -> list[str]:
    return [r["name"] for r in rows]


@pytest.mark.asyncio
async def test_layout_pin_group_and_order(client: AsyncClient, auth_headers, test_workspace, db_session):
    base = f"/api/v1/workspaces/{test_workspace.id}/repos"
    a, b, c = await _seed_repos(db_session, test_workspace.id, ["lay-a", "lay-b", "lay-c"])

    def ours(rows):
        return [r for r in rows if r["name"].startswith("lay-")]

    # By name until anything is set.
    rows = ours((await client.get(base, headers=auth_headers)).json())
    assert _names(rows) == ["lay-a", "lay-b", "lay-c"]
    assert rows[0]["pinned"] is False and rows[0]["group"] is None

    # Drag order.
    resp = await client.put(f"{base}/order", json={"repo_ids": [c, a, b]}, headers=auth_headers)
    assert resp.status_code == 200, resp.text
    assert _names(ours(resp.json())) == ["lay-c", "lay-a", "lay-b"]

    # Pinned goes first; group is trimmed; an absent field is kept.
    resp = await client.patch(f"{base}/{b}", json={"pinned": True, "group": "  Payments   team "}, headers=auth_headers)
    assert resp.status_code == 200, resp.text
    assert resp.json()["pinned"] is True and resp.json()["group"] == "Payments team"
    resp = await client.patch(f"{base}/{b}", json={"pinned": False}, headers=auth_headers)
    assert resp.json()["group"] == "Payments team"
    await client.patch(f"{base}/{a}", json={"pinned": True}, headers=auth_headers)
    rows = ours((await client.get(base, headers=auth_headers)).json())
    assert _names(rows) == ["lay-a", "lay-c", "lay-b"]

    # Bulk: rename a group; null ungroups.
    resp = await client.patch(base, json={"repo_ids": [b, c], "group": "Core"}, headers=auth_headers)
    assert resp.status_code == 200, resp.text
    assert {r["name"]: r["group"] for r in ours(resp.json())} == {"lay-a": None, "lay-b": "Core", "lay-c": "Core"}
    resp = await client.patch(base, json={"repo_ids": [c], "group": None}, headers=auth_headers)
    assert {r["name"]: r["group"] for r in ours(resp.json())}["lay-c"] is None


@pytest.mark.asyncio
async def test_layout_refuses_other_workspaces_and_bad_input(
    client: AsyncClient, auth_headers, test_workspace, db_session
):
    base = f"/api/v1/workspaces/{test_workspace.id}/repos"
    [mine] = await _seed_repos(db_session, test_workspace.id, ["lay-mine"])

    # Someone else's repository id, smuggled into my workspace's calls.
    stranger = await _register(client, f"lay-{uuid.uuid4().hex[:6]}@example.com")
    other_ws = (await client.get("/api/v1/workspaces", headers=stranger["headers"])).json()[0]["id"]
    [theirs] = await _seed_repos(db_session, other_ws, ["lay-theirs"])

    assert (await client.patch(f"{base}/{theirs}", json={"pinned": True}, headers=auth_headers)).status_code == 404
    assert (await client.put(f"{base}/order", json={"repo_ids": [mine, theirs]}, headers=auth_headers)).status_code == 404
    assert (await client.patch(base, json={"repo_ids": [theirs], "pinned": True}, headers=auth_headers)).status_code == 404
    # And not into theirs from mine.
    assert (await client.patch(
        f"/api/v1/workspaces/{other_ws}/repos/{theirs}", json={"pinned": True}, headers=auth_headers,
    )).status_code == 403

    assert (await client.put(f"{base}/order", json={"repo_ids": [mine, mine]}, headers=auth_headers)).status_code == 422
    assert (await client.patch(f"{base}/{mine}", json={"group": "x" * 81}, headers=auth_headers)).status_code == 422
    # Whitespace-only group means no group.
    resp = await client.patch(f"{base}/{mine}", json={"group": "   "}, headers=auth_headers)
    assert resp.status_code == 200 and resp.json()["group"] is None


@pytest.mark.asyncio
async def test_list_carries_latest_scan_and_running_flag(
    client: AsyncClient, auth_headers, test_workspace, db_session
):
    from datetime import UTC, datetime, timedelta

    from app.db.base import new_uuid
    from app.models.scan_job import ScanJob

    [rid] = await _seed_repos(db_session, test_workspace.id, ["lay-scanned"])
    t0 = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)
    for i, (status, score) in enumerate([("succeeded", 80), ("succeeded", 40), ("failed", None), ("running", None)]):
        db_session.add(ScanJob(
            id=new_uuid(), repo_id=rid, status=status, mode="standard", risk_score=score,
            findings_count=3, critical_count=0, high_count=1, medium_count=2, low_count=0,
            created_at=t0 + timedelta(hours=i),
        ))
    await db_session.commit()

    rows = (await client.get(f"/api/v1/workspaces/{test_workspace.id}/repos", headers=auth_headers)).json()
    [row] = [r for r in rows if r["id"] == rid]
    assert row["latest_scan"]["risk_score"] == 40  # newest *succeeded*, not the failed one
    assert row["latest_scan"]["high_count"] == 1
    assert row["scanning"] is True
    assert row["trend"] == [80, 40]  # oldest first, failed and running scans left out
