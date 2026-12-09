"""Workspace webhook: who can set it, what it refuses, and when it speaks."""
from __future__ import annotations

import hashlib
import hmac
import json
import uuid
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, patch

import pytest
from httpx import AsyncClient

from app.db.base import new_uuid
from app.models.finding import Finding
from app.models.repo import Repo
from app.models.scan_job import ScanJob, ScanStatus
from app.models.workspace import Workspace
from app.services import webhook_service
from app.services.web.safe_http import Response

PUBLIC_URL = "https://93.184.216.34/hooks/abc"


@pytest.fixture(autouse=True)
def _keys(monkeypatch):
    from cryptography.fernet import Fernet

    from app.core import crypto

    monkeypatch.setattr(crypto.settings, "encryption_keys", [Fernet.generate_key().decode()], raising=False)
    crypto._keyring.cache_clear()
    yield
    crypto._keyring.cache_clear()


def _resp(status=200) -> Response:
    return Response(url=PUBLIC_URL, status_code=status, headers={}, body="", resolved_ip="93.184.216.34")


@pytest.mark.asyncio
async def test_set_get_test_and_clear(client: AsyncClient, auth_headers, test_workspace):
    url = f"/api/v1/workspaces/{test_workspace.id}/webhook"

    assert (await client.get(url, headers=auth_headers)).json() == {"url": None, "secret": None}

    resp = await client.put(url, json={"url": PUBLIC_URL}, headers=auth_headers)
    assert resp.status_code == 200, resp.text
    secret = resp.json()["secret"]
    assert secret.startswith("whsec_") and resp.json()["url"] == PUBLIC_URL
    # The secret is shown once.
    assert (await client.get(url, headers=auth_headers)).json() == {"url": PUBLIC_URL, "secret": None}

    sent = AsyncMock(return_value=_resp(204))
    with patch("app.services.web.safe_http.fetch", new=sent):
        resp = await client.post(f"{url}/test", headers=auth_headers)
    assert resp.json() == {"status": 204, "ok": True}
    kwargs = sent.await_args.kwargs
    assert kwargs["follow_redirects"] is False and kwargs["method"] == "POST"
    body = kwargs["content"]
    expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    assert kwargs["extra_headers"]["X-Vemirix-Signature"] == expected
    assert json.loads(body)["event"] == "webhook.test"

    assert (await client.delete(url, headers=auth_headers)).status_code == 204
    assert (await client.get(url, headers=auth_headers)).json()["url"] is None
    assert (await client.post(f"{url}/test", headers=auth_headers)).status_code == 422


@pytest.mark.asyncio
@pytest.mark.parametrize("bad", [
    "http://93.184.216.34/hook",            # not https
    "https://127.0.0.1/hook",               # loopback
    "https://169.254.169.254/latest",       # cloud metadata
    "https://10.0.0.5/hook",                # private
    "https://user:pw@93.184.216.34/hook",   # credentials
    "https://93.184.216.34:8443/hook",      # odd port
])
async def test_unsafe_urls_are_refused(client: AsyncClient, auth_headers, test_workspace, bad):
    resp = await client.put(
        f"/api/v1/workspaces/{test_workspace.id}/webhook", json={"url": bad}, headers=auth_headers,
    )
    assert resp.status_code == 422, resp.text


@pytest.mark.asyncio
async def test_only_owners_and_admins(client: AsyncClient, auth_headers, test_workspace, db_session):
    from app.models.workspace import WorkspaceMember

    reg = await client.post(
        "/api/v1/auth/register",
        json={"email": f"m-{uuid.uuid4().hex[:6]}@example.com", "password": "SecurePass1!", "display_name": "M"},
    )
    data = reg.json()
    uid = (await client.get("/api/v1/users/me", headers={"Authorization": f"Bearer {data['tokens']['access_token']}"})).json()["id"]
    db_session.add(WorkspaceMember(workspace_id=test_workspace.id, user_id=uid, role="member"))
    await db_session.commit()
    member = {"Authorization": f"Bearer {data['tokens']['access_token']}"}
    url = f"/api/v1/workspaces/{test_workspace.id}/webhook"
    assert (await client.get(url, headers=member)).status_code == 403
    assert (await client.put(url, json={"url": PUBLIC_URL}, headers=member)).status_code == 403
    # A stranger sees no such workspace.
    stranger = await client.post(
        "/api/v1/auth/register",
        json={"email": f"s-{uuid.uuid4().hex[:6]}@example.com", "password": "SecurePass1!", "display_name": "S"},
    )
    h = {"Authorization": f"Bearer {stranger.json()['tokens']['access_token']}"}
    assert (await client.get(url, headers=h)).status_code == 404


async def _setup(db_session, workspace, with_webhook=True):
    ws = await db_session.get(Workspace, workspace.id)
    if with_webhook:
        from app.core import crypto

        ws.webhook_url, ws.webhook_secret = PUBLIC_URL, crypto.encrypt("whsec_x")
    repo = Repo(
        id=new_uuid(), workspace_id=ws.id, github_repo_id=int(uuid.uuid4().int % 10**9),
        full_name="acme/api", owner="acme", name="api", is_private=False, default_branch="main",
    )
    db_session.add(repo)
    await db_session.flush()
    return ws, repo


def _job(repo_id, at, status=ScanStatus.SUCCEEDED):
    return ScanJob(id=new_uuid(), repo_id=repo_id, status=status, mode="standard", branch="main",
                   risk_score=70, critical_count=1, high_count=1, created_at=at)


def _f(job_id, fp, sev, title, evidence="SECRETVALUE", suppressed=False):
    return Finding(
        id=new_uuid(), scan_job_id=job_id, category="sast", severity=sev, confidence=0.9,
        title=title, description="d", file_path="app/x.py", line_start=3, fingerprint=fp,
        evidence=evidence, suppressed=suppressed,
    )


@pytest.mark.asyncio
async def test_notifies_only_about_new_critical_and_high(db_session, test_workspace):
    ws, repo = await _setup(db_session, test_workspace)
    t0 = datetime(2026, 12, 1, tzinfo=UTC)
    old, new = _job(repo.id, t0), _job(repo.id, t0 + timedelta(days=1))
    db_session.add_all([old, new])
    await db_session.flush()
    db_session.add_all([
        _f(old.id, "same", "high", "Old problem"),
        _f(new.id, "same", "high", "Old problem"),
        _f(new.id, "fresh", "critical", "Fresh problem"),
        _f(new.id, "low", "low", "Minor thing"),
        _f(new.id, "dismissed", "critical", "Dismissed", suppressed=True),
    ])
    await db_session.commit()

    sent = AsyncMock(return_value=_resp(200))
    with patch("app.services.web.safe_http.fetch", new=sent):
        assert await webhook_service.notify_scan_finished(db_session, new) is True
    payload = json.loads(sent.await_args.kwargs["content"])
    assert [f["title"] for f in payload["new_findings"]] == ["Fresh problem"]
    assert "1 critical finding new in acme/api" in payload["text"]
    assert "SECRETVALUE" not in json.dumps(payload)  # never any evidence
    assert payload["scan"]["url"].endswith(f"/app/scans/{new.id}?tab=findings")

    # Nothing new: silence.
    quiet = _job(repo.id, t0 + timedelta(days=2))
    db_session.add(quiet)
    await db_session.flush()
    db_session.add(_f(quiet.id, "fresh", "critical", "Fresh problem"))
    await db_session.commit()
    sent = AsyncMock(return_value=_resp(200))
    with patch("app.services.web.safe_http.fetch", new=sent):
        assert await webhook_service.notify_scan_finished(db_session, quiet) is False
    sent.assert_not_awaited()


@pytest.mark.asyncio
async def test_first_scan_lists_everything_and_failures_never_raise(db_session, test_workspace):
    ws, repo = await _setup(db_session, test_workspace)
    job = _job(repo.id, datetime(2026, 12, 1, tzinfo=UTC))
    db_session.add(job)
    await db_session.flush()
    db_session.add(_f(job.id, "a", "high", "Something"))
    await db_session.commit()

    boom = AsyncMock(side_effect=RuntimeError("network down"))
    with patch("app.services.web.safe_http.fetch", new=boom):
        assert await webhook_service.notify_scan_finished(db_session, job) is False  # swallowed
    err = AsyncMock(return_value=_resp(500))
    with patch("app.services.web.safe_http.fetch", new=err):
        assert await webhook_service.notify_scan_finished(db_session, job) is False
    ok = AsyncMock(return_value=_resp(200))
    with patch("app.services.web.safe_http.fetch", new=ok):
        assert await webhook_service.notify_scan_finished(db_session, job) is True
    assert "finding in acme/api" in json.loads(ok.await_args.kwargs["content"])["text"]


@pytest.mark.asyncio
async def test_no_webhook_no_call(db_session, test_workspace):
    ws, repo = await _setup(db_session, test_workspace, with_webhook=False)
    job = _job(repo.id, datetime(2026, 12, 1, tzinfo=UTC))
    db_session.add(job)
    await db_session.commit()
    sent = AsyncMock()
    with patch("app.services.web.safe_http.fetch", new=sent):
        assert await webhook_service.notify_scan_finished(db_session, job) is False
    sent.assert_not_awaited()
