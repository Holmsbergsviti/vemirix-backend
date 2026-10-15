"""
GitHub grant lifetime.

The bug: a GitHub App issues user tokens that expire after eight hours. Only
the access token was stored, so after that every GitHub call failed with an
unhandled 500 while the Vemirix session was still valid, and "Connect
repository" told a signed-in user to sign in.
"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from cryptography.fernet import Fernet
from httpx import AsyncClient
from sqlalchemy import select

from app.core import crypto
from app.models.user import GitHubIdentity
from app.services.github_service import GitHubGrant

REPO = {
    "id": 1,
    "name": "hello",
    "full_name": "octo/hello",
    "private": False,
    "default_branch": "main",
    "description": None,
    "clone_url": "https://github.com/octo/hello.git",
    "updated_at": None,
}


@pytest.fixture(autouse=True)
def _keys(monkeypatch):
    """Tokens are encrypted at rest, so storing one needs a keyring."""
    monkeypatch.setattr(
        crypto.settings, "encryption_keys", [Fernet.generate_key().decode()], raising=False
    )
    crypto._keyring.cache_clear()
    yield
    crypto._keyring.cache_clear()


async def _identity(db, user, *, expires_in: timedelta | None, refresh: str | None):
    identity = GitHubIdentity(
        user_id=user.id,
        github_id=f"gh-{user.id[:8]}",
        github_login="octo",
        access_token="old-token",
        refresh_token=refresh,
        token_expires_at=datetime.now(UTC) + expires_in if expires_in is not None else None,
    )
    db.add(identity)
    await db.commit()
    return identity


@pytest.mark.asyncio
async def test_expired_token_is_refreshed_before_listing_repos(
    client: AsyncClient, auth_headers, test_user, db_session
):
    await _identity(db_session, test_user, expires_in=timedelta(minutes=-1), refresh="r1")
    grant = GitHubGrant(
        access_token="new-token",
        scope="repo",
        refresh_token="r2",
        expires_at=datetime.now(UTC) + timedelta(hours=8),
    )
    list_repos = AsyncMock(return_value=[REPO])
    with (
        patch("app.services.github_service.GitHubService.refresh_grant",
              new=AsyncMock(return_value=grant)) as refresh,
        patch("app.services.github_service.GitHubService.list_repos", new=list_repos),
    ):
        resp = await client.get("/api/v1/github/repos", headers=auth_headers)

    assert resp.status_code == 200, resp.text
    refresh.assert_awaited_once_with("r1")
    assert list_repos.await_args.args[0] == "new-token"

    stored = await db_session.scalar(
        select(GitHubIdentity).where(GitHubIdentity.user_id == test_user.id)
    )
    await db_session.refresh(stored)
    assert stored.access_token == "new-token"
    assert stored.refresh_token == "r2"


@pytest.mark.asyncio
async def test_token_that_does_not_expire_is_used_as_is(
    client: AsyncClient, auth_headers, test_user, db_session
):
    await _identity(db_session, test_user, expires_in=None, refresh=None)
    list_repos = AsyncMock(return_value=[REPO])
    with (
        patch("app.services.github_service.GitHubService.refresh_grant",
              new=AsyncMock()) as refresh,
        patch("app.services.github_service.GitHubService.list_repos", new=list_repos),
    ):
        resp = await client.get("/api/v1/github/repos", headers=auth_headers)

    assert resp.status_code == 200, resp.text
    refresh.assert_not_awaited()
    assert list_repos.await_args.args[0] == "old-token"


@pytest.mark.asyncio
async def test_expired_token_without_refresh_asks_for_github_not_vemirix_sign_in(
    client: AsyncClient, auth_headers, test_user, db_session
):
    await _identity(db_session, test_user, expires_in=timedelta(minutes=-1), refresh=None)
    resp = await client.get("/api/v1/github/repos", headers=auth_headers)
    # Not 401: that would sign the person out of Vemirix, which is still fine.
    assert resp.status_code == 403
    assert resp.json()["error"] == "github_reauth_required"


@pytest.mark.asyncio
async def test_revoked_token_is_a_typed_error_not_a_500(
    client: AsyncClient, auth_headers, test_user, db_session
):
    await _identity(db_session, test_user, expires_in=None, refresh=None)
    github = httpx.MockTransport(lambda request: httpx.Response(401, json={"message": "Bad credentials"}))

    def offline_init(self):
        self._client = httpx.AsyncClient(base_url="https://api.github.com", transport=github)

    with patch("app.services.github_service.GitHubService.__init__", new=offline_init):
        resp = await client.get("/api/v1/github/repos", headers=auth_headers)
    assert resp.status_code == 403
    assert resp.json()["error"] == "github_reauth_required"


@pytest.mark.asyncio
async def test_no_github_identity_is_the_same_typed_error(
    client: AsyncClient, auth_headers, test_user
):
    resp = await client.get("/api/v1/github/repos", headers=auth_headers)
    assert resp.status_code == 403
    assert resp.json()["error"] == "github_reauth_required"


def test_grant_reads_expiry_from_github_response():
    grant = GitHubGrant.from_response(
        {"access_token": "a", "refresh_token": "r", "expires_in": 28800, "scope": ""}
    )
    assert grant.refresh_token == "r"
    assert grant.expires_at is not None
    assert timedelta(hours=7, minutes=59) < grant.expires_at - datetime.now(UTC) <= timedelta(hours=8)

    classic = GitHubGrant.from_response({"access_token": "a", "scope": "repo"})
    assert classic.refresh_token is None and classic.expires_at is None
