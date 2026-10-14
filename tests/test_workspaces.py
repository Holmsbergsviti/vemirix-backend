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


# ── Invitations for people without an account ─────────────────────────────────

async def _owner_ws(client: AsyncClient) -> tuple[dict, str]:
    owner = await _register(client, f"owner-{uuid.uuid4().hex[:6]}@example.com")
    ws = (await client.get("/api/v1/workspaces", headers=owner["headers"])).json()[0]
    return owner, ws["id"]


@pytest.mark.asyncio
async def test_inviting_an_existing_account_adds_them_at_once(client: AsyncClient):
    owner, ws_id = await _owner_ws(client)
    email = f"known-{uuid.uuid4().hex[:6]}@example.com"
    await _register(client, email)

    resp = await client.post(
        f"/api/v1/workspaces/{ws_id}/invites", json={"email": email.upper()},
        headers=owner["headers"],
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["member"]["email"] == email
    assert body["invite"] is None

    again = await client.post(
        f"/api/v1/workspaces/{ws_id}/invites", json={"email": email}, headers=owner["headers"])
    assert again.status_code == 409


@pytest.mark.asyncio
async def test_inviting_a_new_address_returns_a_link_that_joins_the_workspace(client: AsyncClient):
    owner, ws_id = await _owner_ws(client)
    email = f"new-{uuid.uuid4().hex[:6]}@example.com"

    resp = await client.post(
        f"/api/v1/workspaces/{ws_id}/invites", json={"email": email, "role": "admin"},
        headers=owner["headers"],
    )
    assert resp.status_code == 201, resp.text
    invite = resp.json()["invite"]
    assert invite["email"] == email
    assert "/invite/" in invite["url"]
    token = invite["url"].rsplit("/", 1)[1]

    pending = await client.get(f"/api/v1/workspaces/{ws_id}/invites", headers=owner["headers"])
    assert [i["email"] for i in pending.json()] == [email]
    assert pending.json()[0]["url"] is None  # the link is shown once, when created

    # The person signs up (with any address) and opens the link.
    newcomer = await _register(client, f"other-{uuid.uuid4().hex[:6]}@example.com")
    preview = await client.get(f"/api/v1/invites/{token}", headers=newcomer["headers"])
    assert preview.status_code == 200, preview.text
    assert preview.json()["role"] == "admin"
    assert preview.json()["already_member"] is False

    accepted = await client.post(f"/api/v1/invites/{token}/accept", headers=newcomer["headers"])
    assert accepted.status_code == 200, accepted.text
    assert accepted.json()["id"] == ws_id
    assert accepted.json()["role"] == "admin"

    members = await client.get(f"/api/v1/workspaces/{ws_id}/members", headers=newcomer["headers"])
    assert len(members.json()) == 2

    # Single use.
    reuse = await client.post(f"/api/v1/invites/{token}/accept", headers=owner["headers"])
    assert reuse.status_code == 404
    left = await client.get(f"/api/v1/workspaces/{ws_id}/invites", headers=owner["headers"])
    assert left.json() == []


@pytest.mark.asyncio
async def test_an_expired_or_revoked_link_does_not_work(client: AsyncClient, db_session):
    from datetime import UTC, datetime, timedelta

    from sqlalchemy import select

    from app.models.workspace import WorkspaceInvite

    owner, ws_id = await _owner_ws(client)
    joiner = await _register(client, f"j-{uuid.uuid4().hex[:6]}@example.com")

    first = (await client.post(
        f"/api/v1/workspaces/{ws_id}/invites", json={"email": "a@example.org"},
        headers=owner["headers"],
    )).json()["invite"]
    record = await db_session.scalar(select(WorkspaceInvite).where(WorkspaceInvite.id == first["id"]))
    record.expires_at = datetime.now(UTC) - timedelta(minutes=1)
    await db_session.commit()
    expired = await client.post(
        f"/api/v1/invites/{first['url'].rsplit('/', 1)[1]}/accept", headers=joiner["headers"])
    assert expired.status_code == 404
    assert "expired" in expired.text

    second = (await client.post(
        f"/api/v1/workspaces/{ws_id}/invites", json={"email": "b@example.org"},
        headers=owner["headers"],
    )).json()["invite"]
    revoked = await client.delete(
        f"/api/v1/workspaces/{ws_id}/invites/{second['id']}", headers=owner["headers"])
    assert revoked.status_code == 204
    gone = await client.post(
        f"/api/v1/invites/{second['url'].rsplit('/', 1)[1]}/accept", headers=joiner["headers"])
    assert gone.status_code == 404


@pytest.mark.asyncio
async def test_reinviting_replaces_the_old_link(client: AsyncClient):
    owner, ws_id = await _owner_ws(client)
    joiner = await _register(client, f"j-{uuid.uuid4().hex[:6]}@example.com")
    url = f"/api/v1/workspaces/{ws_id}/invites"
    old = (await client.post(url, json={"email": "c@example.org"}, headers=owner["headers"])).json()
    new = (await client.post(url, json={"email": "c@example.org"}, headers=owner["headers"])).json()

    old_token = old["invite"]["url"].rsplit("/", 1)[1]
    assert (await client.get(f"/api/v1/invites/{old_token}", headers=joiner["headers"])).status_code == 404
    new_token = new["invite"]["url"].rsplit("/", 1)[1]
    assert (await client.get(f"/api/v1/invites/{new_token}", headers=joiner["headers"])).status_code == 200


@pytest.mark.asyncio
async def test_members_cannot_invite_and_invalid_emails_are_refused(client: AsyncClient):
    owner, ws_id = await _owner_ws(client)
    member_email = f"m-{uuid.uuid4().hex[:6]}@example.com"
    member = await _register(client, member_email)
    await client.post(
        f"/api/v1/workspaces/{ws_id}/invites", json={"email": member_email},
        headers=owner["headers"],
    )

    denied = await client.post(
        f"/api/v1/workspaces/{ws_id}/invites", json={"email": "x@example.org"},
        headers=member["headers"],
    )
    assert denied.status_code == 403
    listing = await client.get(f"/api/v1/workspaces/{ws_id}/invites", headers=member["headers"])
    assert listing.status_code == 403

    bad = await client.post(
        f"/api/v1/workspaces/{ws_id}/invites", json={"email": "not-an-email"},
        headers=owner["headers"],
    )
    assert bad.status_code == 422
    owner_role = await client.post(
        f"/api/v1/workspaces/{ws_id}/invites", json={"email": "y@example.org", "role": "owner"},
        headers=owner["headers"],
    )
    assert owner_role.status_code == 422


@pytest.mark.asyncio
async def test_members_can_be_removed_and_can_leave_but_the_owner_stays(client: AsyncClient):
    owner, ws_id = await _owner_ws(client)
    emails = [f"r{i}-{uuid.uuid4().hex[:6]}@example.com" for i in range(2)]
    people = [await _register(client, e) for e in emails]
    for e in emails:
        await client.post(
            f"/api/v1/workspaces/{ws_id}/invites", json={"email": e}, headers=owner["headers"])

    # A plain member cannot remove someone else.
    resp = await client.delete(
        f"/api/v1/workspaces/{ws_id}/members/{people[1]['user_id']}", headers=people[0]["headers"])
    assert resp.status_code == 403

    # The owner can.
    resp = await client.delete(
        f"/api/v1/workspaces/{ws_id}/members/{people[1]['user_id']}", headers=owner["headers"])
    assert resp.status_code == 204

    # Anyone can leave.
    resp = await client.delete(
        f"/api/v1/workspaces/{ws_id}/members/{people[0]['user_id']}", headers=people[0]["headers"])
    assert resp.status_code == 204

    # The owner cannot be removed, not even by themselves.
    resp = await client.delete(
        f"/api/v1/workspaces/{ws_id}/members/{owner['user_id']}", headers=owner["headers"])
    assert resp.status_code == 403

    members = await client.get(f"/api/v1/workspaces/{ws_id}/members", headers=owner["headers"])
    assert len(members.json()) == 1
