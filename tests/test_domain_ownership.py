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
        url = "https://example.com/"
        body = "<!doctype html><html>token vemirix-verification=abc is here</html>"

    async def fake_fetch(url, **kw):
        return FakeResponse()

    monkeypatch.setattr(ownership.safe_http, "fetch", fake_fetch)
    assert (await ownership._check_http("example.com", "vemirix-verification=abc")).ok is False

    FakeResponse.body = "vemirix-verification=abc\n"
    result = await ownership._check_http("example.com", "vemirix-verification=abc")
    assert result.ok is True
    assert result.method == "http_file"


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
    secret = instructions["dns_record_value"].split("=", 1)[1]
    assert instructions["meta_tag"] == (
        f'<meta name="vemirix-site-verification" content="{secret}">'
    )
    assert body["status"] == "pending"


async def _true(*args, **kwargs) -> ownership.CheckResult:
    return ownership.CheckResult(ok=True, method="dns_txt")


async def _false(*args, **kwargs) -> ownership.CheckResult:
    return ownership.CheckResult(ok=False, definitive=True, detail="not there")


async def _unreachable(*args, **kwargs) -> ownership.CheckResult:
    return ownership.CheckResult(ok=False, definitive=False, detail="timed out")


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


# ── Matching what people actually publish ─────────────────────────────────────

@pytest.mark.parametrize("published", [
    "vemirix-verification=abc123",
    '"vemirix-verification=abc123"',
    "  vemirix-verification=abc123 \n",
    "abc123",
])
def test_published_values_match_with_or_without_prefix_and_quotes(published):
    assert ownership._matches(published, "vemirix-verification=abc123")


@pytest.mark.parametrize("published", [
    "vemirix-verification=abc12", "vemirix-verification=", "", "ABC123",
    "vemirix-verification=abc123 extra",
])
def test_other_values_do_not_match(published):
    assert not ownership._matches(published, "vemirix-verification=abc123")


def test_meta_tag_is_read_from_the_head_only():
    """
    Text a site's users can put on the page lives in the body. Only the head,
    which the owner writes, counts.
    """
    html = (
        '<html><head><title>x</title>'
        "<meta content='s3cret' name=\"Vemirix-Site-Verification\">"
        '</head><body><meta name="vemirix-site-verification" content="other"></body></html>'
    )
    assert ownership._meta_content(html) == ["s3cret"]


@pytest.mark.asyncio
async def test_the_meta_tag_on_the_home_page_verifies(monkeypatch):
    class FakeResponse:
        def __init__(self, url, status_code, body):
            self.url, self.status_code, self.body = url, status_code, body

    async def fake_fetch(url, **kw):
        if url.endswith(ownership.HTTP_PATH):
            return FakeResponse(url, 404, "not found")
        return FakeResponse(
            "https://www.example.com/", 200,
            '<head><meta name="vemirix-site-verification" content="abc"></head>',
        )

    monkeypatch.setattr(ownership.safe_http, "fetch", fake_fetch)
    result = await ownership._check_http("example.com", "vemirix-verification=abc")
    assert result.ok and result.method == "html_meta"


@pytest.mark.asyncio
async def test_a_redirect_to_another_host_does_not_verify(monkeypatch):
    """Someone else's site vouching for this host proves nothing."""
    class FakeResponse:
        status_code = 200
        url = "https://attacker.example.net/"
        body = "vemirix-verification=abc"

    async def fake_fetch(url, **kw):
        return FakeResponse()

    monkeypatch.setattr(ownership.safe_http, "fetch", fake_fetch)
    result = await ownership._check_http("example.com", "vemirix-verification=abc")
    assert result.ok is False
    assert result.definitive is False
    assert "different host" in result.detail


# ── Status that cannot contradict itself ──────────────────────────────────────

@pytest.mark.asyncio
async def test_a_clear_no_takes_verification_away(db_session, test_workspace, test_user, monkeypatch):
    """The token was removed: the record says so, instead of 'verified' beside an error."""
    record = await get_or_create_challenge(
        db_session, test_workspace.id, "gone.example.com", test_user.id)
    assert ownership.domain_status(record) == "pending"
    monkeypatch.setattr(ownership, "_check_dns", _true)
    await verify(db_session, record)
    assert ownership.domain_status(record) == "verified"

    monkeypatch.setattr(ownership, "_check_dns", _false)
    monkeypatch.setattr(ownership, "_check_http", _false)
    await verify(db_session, record)
    assert ownership.domain_status(record) == "failed"
    assert record.verified_at is None
    assert "not there" in record.last_error


@pytest.mark.asyncio
async def test_a_check_that_could_not_run_keeps_an_existing_pass(
    db_session, test_workspace, test_user, monkeypatch
):
    """A DNS timeout or a site that is down is not evidence the token is gone."""
    record = await get_or_create_challenge(
        db_session, test_workspace.id, "flaky.example.com", test_user.id)
    monkeypatch.setattr(ownership, "_check_dns", _true)
    await verify(db_session, record)

    monkeypatch.setattr(ownership, "_check_dns", _false)
    monkeypatch.setattr(ownership, "_check_http", _unreachable)
    await verify(db_session, record)
    assert ownership.domain_status(record) == "verified"
    assert "could not be completed" in record.last_error


@pytest.mark.asyncio
async def test_an_expired_pass_is_reported_as_expired(db_session, test_workspace, test_user):
    record = await get_or_create_challenge(
        db_session, test_workspace.id, "old.example.com", test_user.id)
    record.verified_at = datetime.now(UTC) - VERIFICATION_TTL - timedelta(days=1)
    await db_session.commit()
    assert ownership.domain_status(record) == "expired"


# ── A DNS proof covers subdomains; a website proof does not ───────────────────

@pytest.mark.asyncio
async def test_dns_verification_of_a_parent_covers_subdomains(
    db_session, test_workspace, test_user, monkeypatch
):
    record = await get_or_create_challenge(
        db_session, test_workspace.id, "parent.example", test_user.id)
    monkeypatch.setattr(ownership, "_check_dns", _true)
    await verify(db_session, record)

    passed = await require_verified(db_session, test_workspace.id, "www.app.parent.example")
    assert passed.hostname == "parent.example"


@pytest.mark.asyncio
async def test_website_verification_of_a_parent_does_not_cover_subdomains(
    db_session, test_workspace, test_user, monkeypatch
):
    """Serving a file on example.com says nothing about who runs app.example.com."""
    record = await get_or_create_challenge(
        db_session, test_workspace.id, "site.example", test_user.id)

    async def via_http(*a, **k):
        return ownership.CheckResult(ok=True, method="http_file")

    monkeypatch.setattr(ownership, "_check_dns", _false)
    monkeypatch.setattr(ownership, "_check_http", via_http)
    await verify(db_session, record)
    assert record.method == "http_file"

    with pytest.raises(DomainNotVerifiedError):
        await require_verified(db_session, test_workspace.id, "app.site.example")


def test_parents_stop_before_the_top_level():
    assert ownership._parents("a.b.example.com") == ["b.example.com", "example.com"]
    assert ownership._parents("example.com") == []


@pytest.mark.asyncio
async def test_a_domain_can_be_removed(client: AsyncClient, auth_headers, test_workspace):
    created = await client.post(
        f"/api/v1/workspaces/{test_workspace.id}/domains",
        json={"hostname": "remove-me.example.com"}, headers=auth_headers,
    )
    domain_id = created.json()["id"]
    resp = await client.delete(
        f"/api/v1/workspaces/{test_workspace.id}/domains/{domain_id}", headers=auth_headers)
    assert resp.status_code == 204
    listed = await client.get(
        f"/api/v1/workspaces/{test_workspace.id}/domains", headers=auth_headers)
    assert all(d["id"] != domain_id for d in listed.json())


# ── DNS answers from the source ───────────────────────────────────────────────

def _answer(*values):
    async def fake(name):
        return ownership.CheckResult(ok=False, definitive=True, seen=list(values))
    return fake


async def _no_answer(name):
    return None


@pytest.mark.asyncio
async def test_dns_found_at_the_authority(monkeypatch):
    monkeypatch.setattr(ownership, "_txt_from_authority", _answer("vemirix-verification=abc"))
    monkeypatch.setattr(ownership, "_txt_from_resolvers", _no_answer)
    assert (await ownership._check_dns("example.com", "vemirix-verification=abc")).ok


@pytest.mark.asyncio
async def test_dns_falls_back_to_resolvers_when_the_authority_cannot_be_asked(monkeypatch):
    monkeypatch.setattr(ownership, "_txt_from_authority", _no_answer)
    monkeypatch.setattr(ownership, "_txt_from_resolvers", _answer("abc"))
    assert (await ownership._check_dns("example.com", "vemirix-verification=abc")).ok


@pytest.mark.asyncio
async def test_dns_that_nobody_answers_is_not_a_definitive_no(monkeypatch):
    monkeypatch.setattr(ownership, "_txt_from_authority", _no_answer)
    monkeypatch.setattr(ownership, "_txt_from_resolvers", _no_answer)
    result = await ownership._check_dns("example.com", "vemirix-verification=abc")
    assert result.ok is False and result.definitive is False


@pytest.mark.asyncio
async def test_dns_failure_shows_what_was_found_instead(monkeypatch):
    """The commonest mistake is a typo or an old token; show it."""
    monkeypatch.setattr(ownership, "_txt_from_authority", _answer("vemirix-verification=old"))
    monkeypatch.setattr(ownership, "_txt_from_resolvers", _answer("vemirix-verification=old"))
    result = await ownership._check_dns("example.com", "vemirix-verification=abc")
    assert result.ok is False and result.definitive is True
    assert "vemirix-verification=old" in result.detail
