"""
Agent API, API keys and the MCP server.

Covers:
- Key lifecycle: created once in clear, listed by prefix, revoked, expired.
- A key works only on the agent surface, only in its workspace, only while its
  owner is still a member, and only for its scopes.
- /api/v1/agent: start a scan by "owner/name", poll, page and filter findings.
- /mcp: initialize, tools/list (scope-filtered), tools/call, error shapes.
"""
from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, patch

import pytest
from httpx import AsyncClient
from sqlalchemy import select

from app.db.base import new_uuid
from app.models.api_key import ApiKey
from app.models.finding import Finding
from app.models.repo import Repo
from app.models.scan_job import ScanJob
from app.models.user import User
from app.models.workspace import Workspace, WorkspaceMember


async def _repo(db, workspace_id: str, full_name: str | None = None) -> Repo:
    full_name = full_name or f"acme/app-{uuid.uuid4().hex[:6]}"
    owner, name = full_name.split("/")
    repo = Repo(
        id=new_uuid(), workspace_id=workspace_id, github_repo_id=abs(hash(full_name)) % 10**8,
        full_name=full_name, owner=owner, name=name, is_private=True, default_branch="main",
    )
    db.add(repo)
    await db.commit()
    return repo


async def _key(client, auth_headers, workspace_id, scopes=("read", "scan"), **extra) -> dict:
    resp = await client.post(
        f"/api/v1/workspaces/{workspace_id}/api-keys",
        json={"name": "ci agent", "scopes": list(scopes), **extra},
        headers=auth_headers,
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


def _bearer(raw: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {raw}"}


async def _scan_with_findings(db, repo: Repo) -> ScanJob:
    job = ScanJob(id=new_uuid(), repo_id=repo.id, status="succeeded", mode="standard",
                  branch="main", risk_score=72, findings_count=4, high_count=1,
                  critical_count=1, low_count=1, medium_count=1)
    db.add(job)
    for sev, cat, path, suppressed in [
        ("low", "configuration", "Dockerfile", False),
        ("critical", "secrets", "app/settings.py", False),
        ("medium", "sast", "app/views.py", False),
        ("high", "dependencies", "requirements.txt", False),
        ("high", "sast", "app/legacy.py", True),
    ]:
        db.add(Finding(
            id=new_uuid(), scan_job_id=job.id, category=cat, severity=sev, confidence=0.9,
            title=f"{sev} {cat}", description="desc", file_path=path, line_start=3,
            evidence="x = 1", remediation="fix it", fingerprint=uuid.uuid4().hex,
            suppressed=suppressed, suppressed_reason="AI triage: test" if suppressed else None,
        ))
    await db.commit()
    return job


# ── Keys ───────────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_key_is_shown_once_and_listed_by_prefix(client: AsyncClient, auth_headers, test_workspace):
    created = await _key(client, auth_headers, test_workspace.id)
    assert created["key"].startswith("vmx_")
    assert created["prefix"] == created["key"][:12]
    assert created["scopes"] == ["read", "scan"]
    assert created["expires_at"] is not None  # 90 days by default

    listed = (await client.get(f"/api/v1/workspaces/{test_workspace.id}/api-keys", headers=auth_headers)).json()
    mine = next(k for k in listed if k["id"] == created["id"])
    assert "key" not in mine
    assert mine["prefix"] == created["prefix"]


@pytest.mark.asyncio
async def test_key_hash_only_is_stored(client, auth_headers, test_workspace, db_session):
    created = await _key(client, auth_headers, test_workspace.id)
    row = await db_session.get(ApiKey, created["id"])
    assert created["key"] not in (row.key_hash, row.prefix)
    assert len(row.key_hash) == 64


@pytest.mark.asyncio
async def test_unknown_scope_refused(client, auth_headers, test_workspace):
    resp = await client.post(
        f"/api/v1/workspaces/{test_workspace.id}/api-keys",
        json={"name": "x", "scopes": ["admin"]}, headers=auth_headers,
    )
    assert resp.status_code == 422


@pytest.mark.asyncio
async def test_cannot_create_key_in_foreign_workspace(client, auth_headers, db_session):
    other = Workspace(id=new_uuid(), name="Other", slug=f"other-{uuid.uuid4().hex[:6]}")
    db_session.add(other)
    await db_session.commit()
    resp = await client.post(
        f"/api/v1/workspaces/{other.id}/api-keys", json={"name": "x"}, headers=auth_headers
    )
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_whoami(client, auth_headers, test_workspace, test_user):
    created = await _key(client, auth_headers, test_workspace.id, scopes=["read"])
    resp = await client.get("/api/v1/agent/whoami", headers=_bearer(created["key"]))
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["workspace"]["id"] == test_workspace.id
    assert body["user_id"] == test_user.id
    assert body["scopes"] == ["read"]


@pytest.mark.asyncio
async def test_x_api_key_header_works(client, auth_headers, test_workspace):
    created = await _key(client, auth_headers, test_workspace.id)
    resp = await client.get("/api/v1/agent/whoami", headers={"X-API-Key": created["key"]})
    assert resp.status_code == 200


@pytest.mark.asyncio
async def test_no_key_and_bad_key_are_401(client):
    assert (await client.get("/api/v1/agent/whoami")).status_code == 401
    assert (await client.get("/api/v1/agent/whoami", headers=_bearer("vmx_nope"))).status_code == 401
    assert (await client.get("/api/v1/agent/whoami", headers=_bearer("not-a-key"))).status_code == 401


@pytest.mark.asyncio
async def test_key_does_not_work_on_session_endpoints(client, auth_headers, test_workspace):
    """A leaked key must not manage the account: only the agent surface takes keys."""
    created = await _key(client, auth_headers, test_workspace.id)
    for method, path in [
        ("GET", "/api/v1/users/me"),
        ("GET", f"/api/v1/workspaces/{test_workspace.id}/api-keys"),
        ("POST", f"/api/v1/workspaces/{test_workspace.id}/api-keys"),
    ]:
        resp = await client.request(method, path, headers=_bearer(created["key"]), json={"name": "x"})
        assert resp.status_code == 401, (method, path, resp.text)


@pytest.mark.asyncio
async def test_session_token_does_not_work_on_agent_endpoints(client, auth_headers):
    assert (await client.get("/api/v1/agent/whoami", headers=auth_headers)).status_code == 401


@pytest.mark.asyncio
async def test_revoked_key_stops_working(client, auth_headers, test_workspace):
    created = await _key(client, auth_headers, test_workspace.id)
    resp = await client.delete(
        f"/api/v1/workspaces/{test_workspace.id}/api-keys/{created['id']}", headers=auth_headers
    )
    assert resp.status_code == 204
    assert (await client.get("/api/v1/agent/whoami", headers=_bearer(created["key"]))).status_code == 401
    listed = (await client.get(f"/api/v1/workspaces/{test_workspace.id}/api-keys", headers=auth_headers)).json()
    assert created["id"] not in {k["id"] for k in listed}


@pytest.mark.asyncio
async def test_expired_key_stops_working(client, auth_headers, test_workspace, db_session):
    created = await _key(client, auth_headers, test_workspace.id, expires_in_days=1)
    row = await db_session.get(ApiKey, created["id"])
    row.expires_at = datetime.now(UTC) - timedelta(seconds=1)
    await db_session.commit()
    assert (await client.get("/api/v1/agent/whoami", headers=_bearer(created["key"]))).status_code == 401


@pytest.mark.asyncio
async def test_never_expiring_key(client, auth_headers, test_workspace):
    created = await _key(client, auth_headers, test_workspace.id, expires_in_days=None)
    assert created["expires_at"] is None


@pytest.mark.asyncio
async def test_key_dies_when_owner_leaves_workspace(client, auth_headers, test_workspace, test_user, db_session):
    created = await _key(client, auth_headers, test_workspace.id)
    from sqlalchemy import delete
    await db_session.execute(delete(WorkspaceMember).where(
        WorkspaceMember.workspace_id == test_workspace.id, WorkspaceMember.user_id == test_user.id,
    ))
    await db_session.commit()
    assert (await client.get("/api/v1/agent/whoami", headers=_bearer(created["key"]))).status_code == 401


@pytest.mark.asyncio
async def test_members_see_only_their_own_keys_and_cannot_revoke_others(
    client, auth_headers, test_workspace, db_session
):
    from app.core.security import create_access_token

    owners_key = await _key(client, auth_headers, test_workspace.id)
    other = User(id=new_uuid(), email=f"m-{uuid.uuid4().hex[:6]}@example.com", is_active=True)
    db_session.add(other)
    db_session.add(WorkspaceMember(workspace_id=test_workspace.id, user_id=other.id, role="member"))
    await db_session.commit()
    member_headers = {"Authorization": f"Bearer {create_access_token(other.id)}"}

    members_key = await _key(client, member_headers, test_workspace.id)
    listed = (await client.get(f"/api/v1/workspaces/{test_workspace.id}/api-keys", headers=member_headers)).json()
    assert {k["id"] for k in listed} == {members_key["id"]}
    resp = await client.delete(
        f"/api/v1/workspaces/{test_workspace.id}/api-keys/{owners_key['id']}", headers=member_headers
    )
    assert resp.status_code == 404

    # The owner sees and can revoke the member's key.
    listed = (await client.get(f"/api/v1/workspaces/{test_workspace.id}/api-keys", headers=auth_headers)).json()
    assert members_key["id"] in {k["id"] for k in listed}
    resp = await client.delete(
        f"/api/v1/workspaces/{test_workspace.id}/api-keys/{members_key['id']}", headers=auth_headers
    )
    assert resp.status_code == 204


# ── Agent REST ─────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_start_scan_by_full_name_records_the_key(client, auth_headers, test_workspace, db_session):
    repo = await _repo(db_session, test_workspace.id, "Acme/Web-App")
    created = await _key(client, auth_headers, test_workspace.id)
    with patch("app.workers.queue.enqueue_scan", new_callable=AsyncMock):
        resp = await client.post(
            "/api/v1/agent/scans", json={"repo": "acme/web-app", "mode": "quick"},
            headers=_bearer(created["key"]),
        )
    assert resp.status_code == 202, resp.text
    scan = resp.json()
    assert scan["repo_id"] == repo.id
    assert scan["repo_full_name"] == "Acme/Web-App"
    assert scan["status"] == "queued" and scan["done"] is False
    assert scan["api_key_id"] == created["id"]
    assert scan["web_url"].endswith(f"/app/scans/{scan['id']}")

    got = await client.get(f"/api/v1/agent/scans/{scan['id']}", headers=_bearer(created["key"]))
    assert got.status_code == 200 and got.json()["id"] == scan["id"]
    listed = await client.get("/api/v1/agent/scans", params={"repo": repo.id}, headers=_bearer(created["key"]))
    assert [s["id"] for s in listed.json()] == [scan["id"]]


@pytest.mark.asyncio
async def test_read_only_key_cannot_scan(client, auth_headers, test_workspace, db_session):
    repo = await _repo(db_session, test_workspace.id)
    created = await _key(client, auth_headers, test_workspace.id, scopes=["read"])
    resp = await client.post(
        "/api/v1/agent/scans", json={"repo": repo.id}, headers=_bearer(created["key"])
    )
    assert resp.status_code == 403
    assert resp.json()["detail"]["required_scope"] == "scan"


@pytest.mark.asyncio
async def test_scan_only_key_cannot_read(client, auth_headers, test_workspace):
    created = await _key(client, auth_headers, test_workspace.id, scopes=["scan"])
    assert (await client.get("/api/v1/agent/repos", headers=_bearer(created["key"]))).status_code == 403


@pytest.mark.asyncio
async def test_key_cannot_reach_another_workspace(client, auth_headers, test_workspace, test_user, db_session):
    """Even a workspace the key's owner belongs to: a key is bound to one workspace."""
    other = Workspace(id=new_uuid(), name="Second", slug=f"second-{uuid.uuid4().hex[:6]}")
    db_session.add(other)
    db_session.add(WorkspaceMember(workspace_id=other.id, user_id=test_user.id, role="owner"))
    await db_session.commit()
    foreign_repo = await _repo(db_session, other.id)
    foreign_scan = await _scan_with_findings(db_session, foreign_repo)

    created = await _key(client, auth_headers, test_workspace.id)
    h = _bearer(created["key"])
    repos = (await client.get("/api/v1/agent/repos", headers=h)).json()
    assert foreign_repo.id not in {r["id"] for r in repos}
    assert (await client.get(f"/api/v1/agent/scans/{foreign_scan.id}", headers=h)).status_code == 404
    assert (await client.get(f"/api/v1/agent/scans/{foreign_scan.id}/findings", headers=h)).status_code == 404
    with patch("app.workers.queue.enqueue_scan", new_callable=AsyncMock):
        resp = await client.post("/api/v1/agent/scans", json={"repo": foreign_repo.full_name}, headers=h)
    assert resp.status_code == 404
    listed = (await client.get("/api/v1/agent/scans", headers=h)).json()
    assert foreign_scan.id not in {s["id"] for s in listed}


@pytest.mark.asyncio
async def test_findings_sorted_filtered_paginated(client, auth_headers, test_workspace, db_session):
    repo = await _repo(db_session, test_workspace.id)
    job = await _scan_with_findings(db_session, repo)
    h = _bearer((await _key(client, auth_headers, test_workspace.id))["key"])
    url = f"/api/v1/agent/scans/{job.id}/findings"

    page = (await client.get(url, headers=h)).json()
    assert page["total"] == 4  # suppressed one hidden
    assert [f["severity"] for f in page["items"]] == ["critical", "high", "medium", "low"]
    assert "evidence" not in page["items"][0]

    page = (await client.get(url, params={"limit": 3}, headers=h)).json()
    assert len(page["items"]) == 3 and page["next_offset"] == 3
    page = (await client.get(url, params={"limit": 3, "offset": 3}, headers=h)).json()
    assert len(page["items"]) == 1 and page["next_offset"] is None

    page = (await client.get(url, params={"min_severity": "high"}, headers=h)).json()
    assert {f["severity"] for f in page["items"]} == {"critical", "high"}
    page = (await client.get(url, params={"category": "sast", "include_suppressed": True}, headers=h)).json()
    assert page["total"] == 2
    page = (await client.get(url, params={"file_path": "app/", "detail": True}, headers=h)).json()
    assert page["total"] == 2 and page["items"][0]["evidence"] == "x = 1"

    bad = await client.get(url, params={"min_severity": "severe"}, headers=h)
    assert bad.status_code == 422

    finding_id = page["items"][0]["id"]
    full = (await client.get(f"/api/v1/agent/findings/{finding_id}", headers=h)).json()
    assert full["remediation"] == "fix it"


@pytest.mark.asyncio
async def test_summary(client, auth_headers, test_workspace, db_session):
    repo = await _repo(db_session, test_workspace.id)
    job = await _scan_with_findings(db_session, repo)
    h = _bearer((await _key(client, auth_headers, test_workspace.id))["key"])
    body = (await client.get(f"/api/v1/agent/scans/{job.id}/summary", headers=h)).json()
    assert body["scan"]["done"] is True and body["scan"]["risk_score"] == 72
    assert body["suppressed_count"] == 1
    assert body["by_category"] == {"secrets": 1, "dependencies": 1, "sast": 1, "configuration": 1}
    assert body["top_findings"][0]["severity"] == "critical"


@pytest.mark.asyncio
async def test_last_used_at_is_recorded(client, auth_headers, test_workspace, db_session):
    created = await _key(client, auth_headers, test_workspace.id)
    await client.get("/api/v1/agent/whoami", headers=_bearer(created["key"]))
    listed = (await client.get(f"/api/v1/workspaces/{test_workspace.id}/api-keys", headers=auth_headers)).json()
    assert next(k for k in listed if k["id"] == created["id"])["last_used_at"] is not None


# ── MCP ────────────────────────────────────────────────────────────────────


async def _rpc(client, raw, method, params=None, id_=1):
    msg = {"jsonrpc": "2.0", "id": id_, "method": method}
    if params is not None:
        msg["params"] = params
    return await client.post("/mcp", json=msg, headers=_bearer(raw))


def _tool_payload(resp) -> tuple[bool, object]:
    result = resp.json()["result"]
    text = result["content"][0]["text"]
    try:
        return result["isError"], json.loads(text)
    except json.JSONDecodeError:
        return result["isError"], text


@pytest.mark.asyncio
async def test_mcp_requires_key(client):
    resp = await client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
    assert resp.status_code == 401
    assert "Bearer" in resp.headers["www-authenticate"]


@pytest.mark.asyncio
async def test_mcp_initialize_and_notifications(client, auth_headers, test_workspace):
    raw = (await _key(client, auth_headers, test_workspace.id))["key"]
    resp = await _rpc(client, raw, "initialize", {
        "protocolVersion": "2025-06-18", "capabilities": {},
        "clientInfo": {"name": "test", "version": "1"},
    })
    assert resp.status_code == 200
    result = resp.json()["result"]
    assert result["protocolVersion"] == "2025-06-18"
    assert result["serverInfo"]["name"] == "vemirix"
    assert "tools" in result["capabilities"]

    old = await _rpc(client, raw, "initialize", {"protocolVersion": "1999-01-01"})
    assert old.json()["result"]["protocolVersion"] == "2025-11-25"

    note = await client.post(
        "/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"}, headers=_bearer(raw)
    )
    assert note.status_code == 202
    assert (await _rpc(client, raw, "ping")).json()["result"] == {}
    assert (await _rpc(client, raw, "resources/list")).json()["error"]["code"] == -32601


@pytest.mark.asyncio
async def test_mcp_tools_list_respects_scopes(client, auth_headers, test_workspace):
    full = (await _key(client, auth_headers, test_workspace.id))["key"]
    read = (await _key(client, auth_headers, test_workspace.id, scopes=["read"]))["key"]
    names = {t["name"] for t in (await _rpc(client, full, "tools/list")).json()["result"]["tools"]}
    assert {"start_scan", "get_scan", "list_findings", "get_finding", "get_scan_summary"} <= names
    read_names = {t["name"] for t in (await _rpc(client, read, "tools/list")).json()["result"]["tools"]}
    assert "start_scan" not in read_names and "cancel_scan" not in read_names
    assert "list_findings" in read_names

    # A tool hidden from the key cannot be called by name either.
    resp = await _rpc(client, read, "tools/call", {"name": "start_scan", "arguments": {"repo": "x/y"}})
    assert resp.json()["error"]["code"] == -32602


@pytest.mark.asyncio
async def test_mcp_tool_definitions_are_well_formed(client, auth_headers, test_workspace):
    raw = (await _key(client, auth_headers, test_workspace.id))["key"]
    for tool in (await _rpc(client, raw, "tools/list")).json()["result"]["tools"]:
        assert tool["description"] and len(tool["description"]) > 20
        schema = tool["inputSchema"]
        assert schema["type"] == "object"
        for req in schema.get("required", []):
            assert req in schema["properties"]


@pytest.mark.asyncio
async def test_mcp_scan_flow(client, auth_headers, test_workspace, db_session):
    repo = await _repo(db_session, test_workspace.id)
    done = await _scan_with_findings(db_session, repo)
    raw = (await _key(client, auth_headers, test_workspace.id))["key"]

    is_err, repos = _tool_payload(await _rpc(client, raw, "tools/call", {"name": "list_repos"}))
    assert not is_err and repo.full_name in {r["full_name"] for r in repos["repos"]}

    with patch("app.workers.queue.enqueue_scan", new_callable=AsyncMock):
        is_err, scan = _tool_payload(await _rpc(client, raw, "tools/call", {
            "name": "start_scan", "arguments": {"repo": repo.full_name, "mode": "quick"},
        }))
    assert not is_err and scan["status"] == "queued"

    is_err, got = _tool_payload(await _rpc(client, raw, "tools/call", {
        "name": "get_scan", "arguments": {"scan_id": done.id, "wait_seconds": 5},
    }))
    assert not is_err and got["done"] is True

    is_err, page = _tool_payload(await _rpc(client, raw, "tools/call", {
        "name": "list_findings", "arguments": {"scan_id": done.id, "min_severity": "critical"},
    }))
    assert not is_err and page["total"] == 1

    is_err, finding = _tool_payload(await _rpc(client, raw, "tools/call", {
        "name": "get_finding", "arguments": {"finding_id": page["items"][0]["id"]},
    }))
    assert not is_err and finding["evidence"] == "x = 1"


@pytest.mark.asyncio
async def test_mcp_tool_errors_are_tool_results(client, auth_headers, test_workspace):
    raw = (await _key(client, auth_headers, test_workspace.id))["key"]
    is_err, text = _tool_payload(await _rpc(client, raw, "tools/call", {
        "name": "get_scan", "arguments": {"scan_id": str(uuid.uuid4())},
    }))
    assert is_err and text.startswith("not_found")

    is_err, text = _tool_payload(await _rpc(client, raw, "tools/call", {
        "name": "get_scan", "arguments": {"scan_id": 42},
    }))
    assert is_err and text.startswith("invalid_arguments")

    resp = await _rpc(client, raw, "tools/call", {"name": "rm_rf"})
    assert resp.json()["error"]["code"] == -32602


@pytest.mark.asyncio
async def test_mcp_bad_json_and_get(client, auth_headers, test_workspace):
    raw = (await _key(client, auth_headers, test_workspace.id))["key"]
    resp = await client.post("/mcp", content=b"{not json", headers={**_bearer(raw), "Content-Type": "application/json"})
    assert resp.status_code == 400 and resp.json()["error"]["code"] == -32700
    assert (await client.get("/mcp")).status_code == 405


@pytest.mark.asyncio
async def test_mcp_batch(client, auth_headers, test_workspace):
    raw = (await _key(client, auth_headers, test_workspace.id))["key"]
    resp = await client.post("/mcp", json=[
        {"jsonrpc": "2.0", "id": 1, "method": "ping"},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "get_scan", "arguments": {"scan_id": "nope"}}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "whoami"}},
    ], headers=_bearer(raw))
    replies = resp.json()
    assert [r["id"] for r in replies] == [1, 2, 3]
    assert replies[2]["result"]["isError"] is False


# ── Dismiss / restore ──────────────────────────────────────────────────────


async def _first_live_finding(db, job: ScanJob) -> Finding:
    from sqlalchemy import select
    return (await db.execute(
        select(Finding).where(Finding.scan_job_id == job.id, Finding.severity == "critical")
    )).scalar_one()


@pytest.mark.asyncio
async def test_dismiss_needs_triage_scope(client, auth_headers, test_workspace, db_session):
    repo = await _repo(db_session, test_workspace.id)
    job = await _scan_with_findings(db_session, repo)
    f = await _first_live_finding(db_session, job)
    raw = (await _key(client, auth_headers, test_workspace.id))["key"]  # read + scan
    resp = await client.post(f"/api/v1/agent/findings/{f.id}/dismiss", headers=_bearer(raw),
                             json={"kind": "false_positive", "reason": "test fixture, not real"})
    assert resp.status_code == 403
    names = {t["name"] for t in (await _rpc(client, raw, "tools/list")).json()["result"]["tools"]}
    assert "dismiss_finding" not in names and "restore_finding" not in names


@pytest.mark.asyncio
async def test_dismiss_and_restore_over_rest(client, auth_headers, test_workspace, db_session):
    repo = await _repo(db_session, test_workspace.id)
    job = await _scan_with_findings(db_session, repo)
    f = await _first_live_finding(db_session, job)
    raw = (await _key(client, auth_headers, test_workspace.id, scopes=["read", "triage"]))["key"]

    # A key must say why.
    resp = await client.post(f"/api/v1/agent/findings/{f.id}/dismiss", headers=_bearer(raw),
                             json={"kind": "false_positive"})
    assert resp.status_code == 422

    resp = await client.post(f"/api/v1/agent/findings/{f.id}/dismiss", headers=_bearer(raw),
                             json={"kind": "false_positive", "reason": "the key is a test fixture"})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["finding"]["suppressed"] is True
    assert "via API key 'ci agent'" in body["finding"]["suppressed_reason"]
    assert body["scan"]["critical_count"] == 0

    # People see it in the repository's dismissals, and later scans apply it.
    dismissals = await client.get(
        f"/api/v1/workspaces/{test_workspace.id}/repos/{repo.id}/dismissals", headers=auth_headers,
    )
    assert len(dismissals.json()) == 1

    resp = await client.delete(f"/api/v1/agent/findings/{f.id}/dismiss", headers=_bearer(raw))
    assert resp.status_code == 200
    assert resp.json()["finding"]["suppressed"] is False
    assert resp.json()["scan"]["critical_count"] == 1


@pytest.mark.asyncio
async def test_dismiss_over_mcp_and_outside_workspace(client, auth_headers, test_workspace, test_user, db_session):
    repo = await _repo(db_session, test_workspace.id)
    job = await _scan_with_findings(db_session, repo)
    f = await _first_live_finding(db_session, job)
    raw = (await _key(client, auth_headers, test_workspace.id, scopes=["read", "triage"]))["key"]

    is_err, text = _tool_payload(await _rpc(client, raw, "tools/call", {
        "name": "dismiss_finding", "arguments": {"finding_id": f.id, "kind": "false_positive", "reason": "short"},
    }))
    assert is_err and text.startswith("validation_error")

    is_err, out = _tool_payload(await _rpc(client, raw, "tools/call", {
        "name": "dismiss_finding",
        "arguments": {"finding_id": f.id, "kind": "accepted_risk", "reason": "internal-only admin tool"},
    }))
    assert not is_err and out["finding"]["suppressed"] is True

    is_err, out = _tool_payload(await _rpc(client, raw, "tools/call", {
        "name": "restore_finding", "arguments": {"finding_id": f.id},
    }))
    assert not is_err and out["finding"]["suppressed"] is False

    # A finding in another workspace is "not found", not "forbidden".
    other = Workspace(id=new_uuid(), name="Other", slug=f"other-{uuid.uuid4().hex[:6]}")
    db_session.add(other)
    db_session.add(WorkspaceMember(id=new_uuid(), workspace_id=other.id, user_id=test_user.id, role="owner"))
    await db_session.commit()
    foreign = await _first_live_finding(db_session, await _scan_with_findings(db_session, await _repo(db_session, other.id)))
    is_err, text = _tool_payload(await _rpc(client, raw, "tools/call", {
        "name": "restore_finding", "arguments": {"finding_id": foreign.id},
    }))
    assert is_err and text.startswith("not_found")


# ── Rate limit ─────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_rate_limit_per_key(client, auth_headers, test_workspace, monkeypatch):
    from app.core.config import settings
    monkeypatch.setattr(settings, "agent_rate_limit_per_minute", 3)
    raw = (await _key(client, auth_headers, test_workspace.id))["key"]
    other = (await _key(client, auth_headers, test_workspace.id))["key"]

    for _ in range(3):
        assert (await client.get("/api/v1/agent/whoami", headers=_bearer(raw))).status_code == 200
    resp = await client.get("/api/v1/agent/whoami", headers=_bearer(raw))
    assert resp.status_code == 429
    assert resp.json()["error"] == "rate_limit_exceeded"
    assert int(resp.headers["Retry-After"]) >= 1
    # MCP shares the same budget.
    assert (await _rpc(client, raw, "ping")).status_code == 429
    # Another key is unaffected.
    assert (await client.get("/api/v1/agent/whoami", headers=_bearer(other))).status_code == 200


@pytest.mark.asyncio
async def test_rate_limit_counts_each_call_in_a_batch(client, auth_headers, test_workspace, monkeypatch):
    from app.core.config import settings
    monkeypatch.setattr(settings, "agent_rate_limit_per_minute", 3)
    raw = (await _key(client, auth_headers, test_workspace.id))["key"]
    batch = [{"jsonrpc": "2.0", "id": i, "method": "ping"} for i in range(2)]
    assert (await client.post("/mcp", json=batch, headers=_bearer(raw))).status_code == 200
    # One token left; a two-call batch is refused whole.
    assert (await client.post("/mcp", json=batch, headers=_bearer(raw))).status_code == 429
    assert (await _rpc(client, raw, "ping")).status_code == 200


def test_token_bucket_refills():
    from app.core.errors import RateLimitError
    from app.core.rate_limit import TokenBucket
    clock = [1000.0]
    bucket = TokenBucket(lambda: 60, "test")
    with patch("app.core.rate_limit.time.monotonic", lambda: clock[0]):
        bucket.take("k", 60)
        with pytest.raises(RateLimitError):
            bucket.take("k")
        clock[0] += 2  # one a second
        bucket.take("k", 2)
        with pytest.raises(RateLimitError):
            bucket.take("k")
        # Oversized costs are capped at the bucket, so they can succeed eventually.
        clock[0] += 120
        bucket.take("k", 500)


# ── Architecture map ───────────────────────────────────────────────────────

_ARCH_MODEL = {
    "meta": {"mode": "single", "version": "1.0.0"},
    "services": [{"id": "shop", "root": "", "stack": ["Python", "Flask"]}],
    "nodes": [
        {"id": "shop:views", "service": "shop", "category": "component", "label": "views",
         "tag": "CONTROLLER", "file": "app/views.py", "line": 1, "endLine": 50},
        {"id": "shop:legacy", "service": "shop", "category": "component", "label": "legacy",
         "tag": "SERVICE", "file": "app/legacy.py", "line": 1, "unused": True},
        {"id": "shop:db:pg", "service": "shop", "category": "external", "kind": "database", "label": "PostgreSQL"},
    ],
    "flows": [
        {"kind": "http", "name": "GET /orders", "http": {"verb": "GET", "path": "/orders"},
         "entry": "shop:views", "steps": [{"from": "shop:views", "to": "shop:db:pg"}]},
    ],
}


async def _with_map(db, job: ScanJob) -> None:
    from app.models.scan_architecture import ScanArchitecture

    db.add(ScanArchitecture(scan_job_id=job.id, archlens_version="1.0.0", model=json.dumps(_ARCH_MODEL)))
    for f in (await db.scalars(select(Finding).where(Finding.scan_job_id == job.id))).all():
        f.arch_node_id = {"app/views.py": "shop:views", "app/legacy.py": "shop:legacy"}.get(f.file_path, "shop")
    await db.commit()


@pytest.mark.asyncio
async def test_architecture_digest_over_rest_and_mcp(client, auth_headers, test_workspace, db_session):
    repo = await _repo(db_session, test_workspace.id)
    job = await _scan_with_findings(db_session, repo)
    h = _bearer(raw := (await _key(client, auth_headers, test_workspace.id))["key"])

    assert (await client.get(f"/api/v1/agent/scans/{job.id}/architecture", headers=h)).status_code == 404
    await _with_map(db_session, job)

    body = (await client.get(
        f"/api/v1/agent/scans/{job.id}/architecture", params={"file_path": "app/views.py", "line": 3}, headers=h,
    )).json()
    assert body["entry_points"] == {"HTTP route": ["GET /orders"]}
    assert body["components"] == 2 and body["unused_components"] == 1
    assert body["external"] == [{"name": "PostgreSQL", "kind": "database"}]
    # Only open findings count: the suppressed one in legacy.py does not.
    assert body["components_with_findings"] == [
        {"id": "shop:views", "name": "views", "kind": "CONTROLLER", "file": "app/views.py", "findings": 1},
    ]
    assert body["reach"] == "In views (CONTROLLER). Reached from HTTP routes: GET /orders."

    findings = (await client.get(f"/api/v1/agent/scans/{job.id}/findings", headers=h)).json()
    assert {f["arch_node_id"] for f in findings["items"]} >= {"shop:views", "shop"}

    ok, payload = _tool_payload(await _rpc(client, raw, "tools/call", {
        "name": "get_architecture", "arguments": {"scan_id": job.id, "file_path": "app/legacy.py"},
    }))
    assert ok is False
    assert "No entry point on the map reaches it. It is marked unused." in payload["reach"]


@pytest.mark.asyncio
async def test_architecture_of_another_workspace_is_404(client, auth_headers, test_workspace, db_session):
    other = Workspace(id=new_uuid(), name="Other", slug=f"o-{new_uuid()[:8]}")
    db_session.add(other)
    await db_session.commit()
    repo = await _repo(db_session, other.id)
    job = await _scan_with_findings(db_session, repo)
    await _with_map(db_session, job)
    h = _bearer((await _key(client, auth_headers, test_workspace.id))["key"])
    assert (await client.get(f"/api/v1/agent/scans/{job.id}/architecture", headers=h)).status_code == 404
