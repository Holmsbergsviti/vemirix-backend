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
