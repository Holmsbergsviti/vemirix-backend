"""
Workspace endpoint tests.

Covers:
- a personal workspace is auto-created on registration and listed
- invite flow (owner invites an existing user)
- non-members cannot see a workspace
- role updates by an owner
"""
from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient


async def _register(client: AsyncClient, email: str) -> dict:
    resp = await client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": "SecurePass1!", "display_name": email.split("@")[0]},
    )
    assert resp.status_code == 201, resp.text
    data = resp.json()
    return {
        "user_id": data["user"]["id"],
        "headers": {"Authorization": f"Bearer {data['tokens']['access_token']}"},
    }


@pytest.mark.asyncio
async def test_personal_workspace_auto_created(client: AsyncClient):
    owner = await _register(client, f"owner-{uuid.uuid4().hex[:6]}@example.com")
    resp = await client.get("/api/v1/workspaces", headers=owner["headers"])
    assert resp.status_code == 200
    workspaces = resp.json()
    assert len(workspaces) == 1
    assert workspaces[0]["role"] == "owner"
    assert workspaces[0]["type"] == "personal"


@pytest.mark.asyncio
async def test_invite_and_role_update_flow(client: AsyncClient):
    owner = await _register(client, f"owner-{uuid.uuid4().hex[:6]}@example.com")
    invitee_email = f"invitee-{uuid.uuid4().hex[:6]}@example.com"
    await _register(client, invitee_email)

    ws = (await client.get("/api/v1/workspaces", headers=owner["headers"])).json()[0]
    ws_id = ws["id"]

    # Invite the second user
    invite = await client.post(
        f"/api/v1/workspaces/{ws_id}/members",
        json={"user_email": invitee_email, "role": "member"},
        headers=owner["headers"],
    )
    assert invite.status_code == 201, invite.text
    assert invite.json()["role"] == "member"

    # Members list now has two people
    members = await client.get(f"/api/v1/workspaces/{ws_id}/members", headers=owner["headers"])
    assert members.status_code == 200
    assert len(members.json()) == 2

    # Promote the invitee to admin
    invitee_id = invite.json()["user_id"]
    patched = await client.patch(
        f"/api/v1/workspaces/{ws_id}/members/{invitee_id}",
        json={"role": "admin"},
        headers=owner["headers"],
    )
    assert patched.status_code == 200
    assert patched.json()["role"] == "admin"


@pytest.mark.asyncio
async def test_non_member_cannot_view_workspace(client: AsyncClient):
    owner = await _register(client, f"owner-{uuid.uuid4().hex[:6]}@example.com")
    outsider = await _register(client, f"outsider-{uuid.uuid4().hex[:6]}@example.com")

    ws_id = (await client.get("/api/v1/workspaces", headers=owner["headers"])).json()[0]["id"]

    resp = await client.get(f"/api/v1/workspaces/{ws_id}", headers=outsider["headers"])
    assert resp.status_code == 404
