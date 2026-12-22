"""
Workspace activity log.

Covers:
- actions are recorded with who did them (sign-in, webhook, members, repos,
  finding changes), newest first, with a readable summary
- the webhook URL itself is never stored (Slack/Discord URLs are credentials)
- only owners and admins can read or export; outsiders get 404
- paging with a cursor; category filter
- CSV export neutralises spreadsheet formulas; JSON export; the export is logged
- every action has a describer that copes with missing details
"""
from __future__ import annotations

import csv
import io
import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient
from sqlalchemy import select

from app.core.security import create_access_token
from app.db.base import new_uuid
from app.models.activity_event import ActivityEvent
from app.models.finding import Finding
from app.models.repo import Repo
from app.models.scan_job import ScanJob, ScanStatus
from app.models.user import User
from app.models.workspace import WorkspaceMember
from app.services import activity_service


def _url(ws) -> str:
    return f"/api/v1/workspaces/{ws.id}/activity"


async def _user(db_session, workspace=None, role="member", name="Mia") -> tuple[User, dict]:
    u = User(id=new_uuid(), email=f"u-{uuid.uuid4().hex[:6]}@example.com", display_name=name, is_active=True)
    db_session.add(u)
    if workspace is not None:
        db_session.add(WorkspaceMember(workspace_id=workspace.id, user_id=u.id, role=role))
    await db_session.commit()
    return u, {"Authorization": f"Bearer {create_access_token(u.id)}"}


async def _events(client, ws, headers, **params) -> list[dict]:
    resp = await client.get(_url(ws), headers=headers, params=params)
    assert resp.status_code == 200, resp.text
    return resp.json()["events"]


@pytest.fixture
def _keys(monkeypatch):
    from cryptography.fernet import Fernet

    from app.core import crypto

    monkeypatch.setattr(crypto.settings, "encryption_keys", [Fernet.generate_key().decode()], raising=False)
    crypto._keyring.cache_clear()
    yield
    crypto._keyring.cache_clear()


@pytest.mark.asyncio
async def test_records_who_did_what(
    client: AsyncClient, test_workspace, auth_headers, test_user, db_session, _keys,
):
    ws = test_workspace
    # Signing in (auth_headers) is recorded in the user's workspaces.
    events = await _events(client, ws, auth_headers)
    assert any(e["action"] == "auth.signed_in" and e["details"] == {"method": "password"} for e in events)

    secret_url = "https://93.184.216.34/services/T000/B000/very-secret-token"
    resp = await client.put(f"/api/v1/workspaces/{ws.id}/webhook", json={"url": secret_url}, headers=auth_headers)
    assert resp.status_code == 200, resp.text

    mia, _ = await _user(db_session, ws)
    resp = await client.patch(
        f"/api/v1/workspaces/{ws.id}/members/{mia.id}", json={"role": "admin"}, headers=auth_headers,
    )
    assert resp.status_code == 200, resp.text

    events = await _events(client, ws, auth_headers)
    role, hook = events[0], events[1]
    assert role["action"] == "member.role_changed"
    assert role["summary"] == "changed Mia's role from member to admin"
    assert role["actor"] == {"kind": "user", "id": test_user.id, "name": "Test User"}
    assert role["target"] == {"type": "member", "id": mia.id, "name": "Mia"}
    assert role["category"] == "member"
    assert hook["action"] == "webhook.set"
    assert hook["details"] == {"host": "93.184.216.34"}
    rows = (await db_session.execute(select(ActivityEvent).where(ActivityEvent.workspace_id == ws.id))).scalars()
    assert all("very-secret-token" not in json.dumps(e.details or {}) for e in rows)


@pytest.mark.asyncio
async def test_finding_changes_are_recorded(client: AsyncClient, test_workspace, auth_headers, db_session):
    ws = test_workspace
    repo = Repo(
        id=new_uuid(), workspace_id=ws.id, github_repo_id=int(uuid.uuid4().int % 10**9),
        full_name="acme/api", owner="acme", name="api", is_private=False, default_branch="main",
    )
    job = ScanJob(id=new_uuid(), repo_id=repo.id, status=ScanStatus.SUCCEEDED, mode="standard",
                  branch="main", risk_score=70, findings_count=1, high_count=1)
    f = Finding(id=new_uuid(), scan_job_id=job.id, category="sast", severity="high", confidence=0.9,
                title="SQL injection", description="d", file_path="app/db.py", line_start=3,
                fingerprint=f"fp-{uuid.uuid4().hex[:8]}")
    db_session.add_all([repo, job, f])
    await db_session.commit()

    base = f"/api/v1/scans/{job.id}/findings/{f.id}"
    assert (await client.patch(f"{base}/tracking", json={"status": "in_progress"}, headers=auth_headers)).status_code == 200
    assert (await client.post(f"{base}/dismiss", json={"kind": "accepted_risk"}, headers=auth_headers)).status_code == 200

    events = await _events(client, ws, auth_headers, category="finding")
    assert [e["action"] for e in events] == ["finding.dismissed", "finding.status_changed"]
    assert events[0]["summary"] == 'dismissed "SQL injection" as an accepted risk'
    assert events[1]["summary"] == 'marked "SQL injection" in progress'
    assert events[0]["details"]["repo"] == "acme/api"
    assert events[0]["target"]["id"] == f.id


@pytest.mark.asyncio
async def test_only_managers_can_read(client: AsyncClient, test_workspace, auth_headers, db_session):
    ws = test_workspace
    _, member_headers = await _user(db_session, ws, role="member")
    _, admin_headers = await _user(db_session, ws, role="admin")
    _, outsider_headers = await _user(db_session)

    assert (await client.get(_url(ws), headers=member_headers)).status_code == 403
    assert (await client.get(f"{_url(ws)}/export", headers=member_headers)).status_code == 403
    assert (await client.get(_url(ws), headers=outsider_headers)).status_code == 404
    assert (await client.get(f"{_url(ws)}/export", headers=outsider_headers)).status_code == 404
    assert (await client.get(_url(ws), headers=admin_headers)).status_code == 200


@pytest.mark.asyncio
async def test_paging_and_filters(client: AsyncClient, test_workspace, auth_headers, test_user, db_session):
    ws = test_workspace
    for i in range(5):
        activity_service.record(db_session, ws.id, "repo.connected", user=test_user,
                                target_type="repo", target_id=str(i), target_name=f"acme/r{i}")
    await db_session.commit()

    first = (await client.get(_url(ws), headers=auth_headers, params={"limit": 2, "category": "repo"})).json()
    assert [e["target"]["name"] for e in first["events"]] == ["acme/r4", "acme/r3"]
    assert first["next_cursor"] == first["events"][-1]["id"]
    second = (await client.get(_url(ws), headers=auth_headers, params={
        "limit": 2, "category": "repo", "before": first["next_cursor"],
    })).json()
    assert [e["target"]["name"] for e in second["events"]] == ["acme/r2", "acme/r1"]
    last = (await client.get(_url(ws), headers=auth_headers, params={
        "limit": 2, "category": "repo", "before": second["next_cursor"],
    })).json()
    assert [e["target"]["name"] for e in last["events"]] == ["acme/r0"]
    assert last["next_cursor"] is None

    assert (await client.get(_url(ws), headers=auth_headers, params={"category": "nope"})).status_code == 422
    future = (datetime.now(UTC) + timedelta(days=1)).isoformat()
    assert await _events(client, ws, auth_headers, since=future) == []


@pytest.mark.asyncio
async def test_csv_export_is_safe_and_logged(client: AsyncClient, test_workspace, auth_headers, test_user, db_session):
    ws = test_workspace
    activity_service.record(db_session, ws.id, "repo.connected", user=test_user, target_type="repo",
                            target_id="r1", target_name='=HYPERLINK("http://evil.example","x")')
    await db_session.commit()

    resp = await client.get(f"{_url(ws)}/export", headers=auth_headers, params={"category": "repo"})
    assert resp.status_code == 200, resp.text
    assert resp.headers["content-type"].startswith("text/csv")
    assert "attachment" in resp.headers["content-disposition"]
    assert resp.headers["x-vemirix-truncated"] == "false"
    rows = list(csv.DictReader(io.StringIO(resp.text)))
    assert len(rows) == 1
    assert rows[0]["target_name"].startswith("'=HYPERLINK")
    assert rows[0]["summary"].startswith("Test User connected =HYPERLINK")
    assert rows[0]["actor"] == "Test User"

    resp = await client.get(f"{_url(ws)}/export", headers=auth_headers, params={"format": "json", "category": "repo"})
    assert resp.status_code == 200
    data = resp.json()
    assert data[0]["target"]["name"].startswith("=HYPERLINK")  # JSON is data, not a sheet

    events = await _events(client, ws, auth_headers, category="settings")
    exports = [e for e in events if e["action"] == "activity.exported"]
    assert [e["details"]["format"] for e in exports[:2]] == ["json", "csv"]
    assert exports[0]["details"]["rows"] == 1


def test_every_action_describes_itself_without_details():
    for action, (category, _) in activity_service.ACTIONS.items():
        assert category in activity_service.CATEGORIES
        e = ActivityEvent(action=action, target_name=None, details=None)
        assert activity_service.describe(e)
    with pytest.raises(ValueError):
        activity_service.record(None, "ws", "not.an.action")  # type: ignore[arg-type]
