"""
Domain ownership verification.

This is the gate in front of every network scan. It exists because probing a
host you do not own is a criminal offence in most jurisdictions regardless of
intent, and "the customer asked us to" is not a defence if the customer was
lying. So the tests that matter here are the ones that prove it **fails
closed**.
"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient

from app.core.errors import ValidationError
from app.models.verified_domain import VERIFICATION_TTL
from app.services.web import ownership
from app.services.web.ownership import (
    DomainNotVerifiedError,
    _normalise,
    get_or_create_challenge,
    require_verified,
    verify,
)

# ── Hostname handling ─────────────────────────────────────────────────────────

@pytest.mark.parametrize(("raw", "expected"), [
    ("Example.COM", "example.com"),
    ("https://example.com/path?q=1", "example.com"),
    ("http://example.com:8443/", "example.com"),
    ("example.com.", "example.com"),
    ("  api.example.com  ", "api.example.com"),
])
def test_hostnames_are_normalised(raw, expected):
    assert _normalise(raw) == expected


@pytest.mark.parametrize("raw", [
    "localhost", "app.localhost", "printer.local", "db.internal",
    "127.0.0.1", "10.0.0.1", "not a host", "", "nodot",
])
def test_unverifiable_hosts_are_refused(raw):
    """An IP has no DNS to publish under and no ownership record to point at."""
    with pytest.raises(ValidationError):
        _normalise(raw)


# ── The gate ──────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_an_unknown_host_cannot_be_scanned(db_session, test_workspace):
    with pytest.raises(DomainNotVerifiedError, match="has not been verified"):
        await require_verified(db_session, test_workspace.id, "example.com")


@pytest.mark.asyncio
async def test_an_unverified_challenge_cannot_be_scanned(
    db_session, test_workspace, test_user, monkeypatch
):
    """Asking for a challenge is not the same as passing it."""
    await get_or_create_challenge(db_session, test_workspace.id, "example.com", test_user.id)
    monkeypatch.setattr(ownership, "_check_dns", _false)
    monkeypatch.setattr(ownership, "_check_http", _false)

    with pytest.raises(DomainNotVerifiedError):
        await require_verified(db_session, test_workspace.id, "example.com")


@pytest.mark.asyncio
async def test_a_verified_host_passes(db_session, test_workspace, test_user, monkeypatch):
    record = await get_or_create_challenge(
        db_session, test_workspace.id, "example.com", test_user.id)
    monkeypatch.setattr(ownership, "_check_dns", _true)
    await verify(db_session, record)

    passed = await require_verified(db_session, test_workspace.id, "example.com")
    assert passed.is_current
    assert passed.method == "dns_txt"


@pytest.mark.asyncio
async def test_a_stale_verification_is_rechecked_and_can_fail(
    db_session, test_workspace, test_user, monkeypatch
):
    """
    Domains change hands. A pass from two months ago says nothing about today,
    so it is re-checked rather than trusted.
    """
    record = await get_or_create_challenge(
        db_session, test_workspace.id, "example.com", test_user.id)
    record.verified_at = datetime.now(UTC) - VERIFICATION_TTL - timedelta(days=1)
    record.method = "dns_txt"
    await db_session.commit()
    assert record.is_current is False

    monkeypatch.setattr(ownership, "_check_dns", _false)
    monkeypatch.setattr(ownership, "_check_http", _false)
    with pytest.raises(DomainNotVerifiedError, match="could not be confirmed"):
        await require_verified(db_session, test_workspace.id, "example.com")


@pytest.mark.asyncio
async def test_one_workspace_cannot_use_anothers_verification(
    db_session, test_workspace, test_user, monkeypatch
):
    """Verification authorises a workspace, not the internet."""
    record = await get_or_create_challenge(
        db_session, test_workspace.id, "example.com", test_user.id)
    monkeypatch.setattr(ownership, "_check_dns", _true)
    await verify(db_session, record)

    with pytest.raises(DomainNotVerifiedError):
        await require_verified(db_session, "some-other-workspace", "example.com")


# ── Challenges ────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_challenge_is_stable_across_requests(db_session, test_workspace, test_user):
    """
    Asking twice must not rotate the token: the customer may already have
    published the first one.
    """
    first = await get_or_create_challenge(
        db_session, test_workspace.id, "example.com", test_user.id)
    second = await get_or_create_challenge(
        db_session, test_workspace.id, "EXAMPLE.com", test_user.id)
    assert first.id == second.id
    assert first.token == second.token


@pytest.mark.asyncio
async def test_tokens_are_unguessable_and_distinct(db_session, test_workspace, test_user):
    a = await get_or_create_challenge(db_session, test_workspace.id, "a.example.com", test_user.id)
    b = await get_or_create_challenge(db_session, test_workspace.id, "b.example.com", test_user.id)
    assert a.token != b.token
    assert len(a.token) > 30


@pytest.mark.asyncio
async def test_the_http_check_requires_an_exact_body(monkeypatch):
    """
    A single-page app answers 200 with its index for every path. Accepting a
    body that merely *contains* the token would verify any SPA on earth.
    """
    class FakeResponse:
        status_code = 200
        body = "<!doctype html><html>token vemirix-verification=abc is here</html>"

    async def fake_fetch(url, **kw):
        return FakeResponse()

    monkeypatch.setattr(ownership.safe_http, "fetch", fake_fetch)
    assert await ownership._check_http("example.com", "vemirix-verification=abc") is False

    FakeResponse.body = "vemirix-verification=abc\n"
    assert await ownership._check_http("example.com", "vemirix-verification=abc") is True


# ── Endpoints ─────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_domain_endpoints_require_auth(client: AsyncClient, test_workspace):
    resp = await client.post(
        f"/api/v1/workspaces/{test_workspace.id}/domains", json={"hostname": "example.com"})
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_adding_a_domain_returns_copyable_instructions(
    client: AsyncClient, auth_headers, test_workspace
):
    resp = await client.post(
        f"/api/v1/workspaces/{test_workspace.id}/domains",
        json={"hostname": "example.com"}, headers=auth_headers,
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["verified"] is False
    assert body["hostname"] == "example.com"
    instructions = body["instructions"]
    assert instructions["dns_record_name"] == "_vemirix-challenge.example.com"
    assert instructions["dns_record_type"] == "TXT"
    assert instructions["http_url"].endswith("/.well-known/vemirix-challenge.txt")
    assert instructions["dns_record_value"] == instructions["http_file_contents"]


async def _true(*args, **kwargs) -> bool:
    return True


async def _false(*args, **kwargs) -> bool:
    return False


# ── The gate, where it is actually load-bearing ───────────────────────────────

@pytest.mark.asyncio
async def test_a_deployment_cannot_be_set_for_an_unverified_host(
    db_session, test_workspace, test_user
):
    """
    The requirement surfaces while someone configures it, not as a scan that
    quietly skips half its work.
    """
    from app.db.base import new_uuid
    from app.models.repo import Repo
    from app.services.web.ownership import set_deployed_url

    repo = Repo(
        id=new_uuid(), workspace_id=test_workspace.id, github_repo_id=1,
        full_name="acme/api", owner="acme", name="api",
        is_private=False, default_branch="main",
    )
    db_session.add(repo)
    await db_session.commit()

    with pytest.raises(DomainNotVerifiedError):
        await set_deployed_url(db_session, repo, "https://acme.example.com", test_user.id)
    assert repo.deployed_url is None


@pytest.mark.asyncio
async def test_a_deployment_can_be_set_once_the_host_is_verified(
    db_session, test_workspace, test_user, monkeypatch
):
    from app.db.base import new_uuid
    from app.models.repo import Repo
    from app.services.web.ownership import set_deployed_url

    repo = Repo(
        id=new_uuid(), workspace_id=test_workspace.id, github_repo_id=2,
        full_name="acme/web", owner="acme", name="web",
        is_private=False, default_branch="main",
    )
    db_session.add(repo)
    record = await get_or_create_challenge(
        db_session, test_workspace.id, "acme.example.com", test_user.id)
    monkeypatch.setattr(ownership, "_check_dns", _true)
    await verify(db_session, record)

    await set_deployed_url(db_session, repo, "https://acme.example.com/app", test_user.id)
    assert repo.deployed_url == "https://acme.example.com"


@pytest.mark.asyncio
async def test_the_worker_reports_rather_than_silently_skipping_an_unverified_deployment(
    db_session, test_workspace, test_user, monkeypatch
):
    """
    A user who configured a deployment URL and sees no web findings must be
    able to tell "nothing wrong" from "never looked".
    """
    from app.db.base import new_uuid
    from app.models.repo import Repo
    from app.workers.tasks import _scan_deployment

    repo = Repo(
        id=new_uuid(), workspace_id=test_workspace.id, github_repo_id=3,
        full_name="acme/stale", owner="acme", name="stale",
        is_private=False, default_branch="main",
        deployed_url="https://gone.example.com",
    )
    db_session.add(repo)
    await db_session.commit()

    findings = await _scan_deployment(db_session, repo)

    assert len(findings) == 1
    assert findings[0].severity == "info"
    assert "was not checked" in findings[0].title
    assert "gone.example.com" in findings[0].description


@pytest.mark.asyncio
async def test_a_repository_with_no_deployment_adds_nothing(db_session, test_workspace):
    from app.db.base import new_uuid
    from app.models.repo import Repo
    from app.workers.tasks import _scan_deployment

    repo = Repo(
        id=new_uuid(), workspace_id=test_workspace.id, github_repo_id=4,
        full_name="acme/lib", owner="acme", name="lib",
        is_private=False, default_branch="main",
    )
    db_session.add(repo)
    await db_session.commit()
    assert await _scan_deployment(db_session, repo) == []
