"""
Signing out.

Covers:
- logout revokes this session's access and refresh tokens, and only this one
- a refreshed session is revoked by its later logout
- logout-all signs out every session
- an OAuth state is good for one sign-in
- expired revocations are purged
"""
from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, patch

import pytest
from httpx import AsyncClient

from app.core.rate_limit import login_limiter
from app.models.revoked_token import RevokedToken
from app.services.github_service import GitHubGrant
from tests.conftest import TestSessionLocal

PASSWORD = "SecurePass1!"


@pytest.fixture(autouse=True)
def _clear_limiter():
    login_limiter._failures.clear()
    yield


def _h(tokens: dict) -> dict:
    return {"Authorization": f"Bearer {tokens['access_token']}"}


async def _account(client: AsyncClient) -> str:
    email = f"s-{uuid.uuid4().hex[:8]}@example.com"
    resp = await client.post("/api/v1/auth/register", json={"email": email, "password": PASSWORD})
    assert resp.status_code == 201, resp.text
    return email


async def _login(client: AsyncClient, email: str) -> dict:
    resp = await client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
    assert resp.status_code == 200, resp.text
    return resp.json()["tokens"]


async def _refresh(client: AsyncClient, tokens: dict):
    return await client.post("/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]})


@pytest.mark.asyncio
async def test_logout_revokes_this_session_only(client: AsyncClient):
    email = await _account(client)
    laptop, phone = await _login(client, email), await _login(client, email)

    assert (await client.post("/api/v1/auth/logout", headers=_h(laptop))).status_code == 204

    assert (await client.get("/api/v1/users/me", headers=_h(laptop))).status_code == 401
    assert (await _refresh(client, laptop)).status_code == 401
    # The other device is still signed in.
    assert (await client.get("/api/v1/users/me", headers=_h(phone))).status_code == 200
    assert (await _refresh(client, phone)).status_code == 200


@pytest.mark.asyncio
async def test_logout_after_refresh_revokes_the_refreshed_tokens(client: AsyncClient):
    email = await _account(client)
    first = await _login(client, email)
    second = (await _refresh(client, first)).json()

    assert (await client.post("/api/v1/auth/logout", headers=_h(second))).status_code == 204
    for tokens in (first, second):
        assert (await client.get("/api/v1/users/me", headers=_h(tokens))).status_code == 401
        assert (await _refresh(client, tokens)).status_code == 401


@pytest.mark.asyncio
async def test_logout_twice_is_harmless(client: AsyncClient):
    email = await _account(client)
    tokens = await _login(client, email)
    assert (await client.post("/api/v1/auth/logout", headers=_h(tokens))).status_code == 204
    assert (await client.post("/api/v1/auth/logout", headers=_h(tokens))).status_code == 401


@pytest.mark.asyncio
async def test_logout_all_signs_out_every_session(client: AsyncClient, monkeypatch):
    email = await _account(client)
    a, b = await _login(client, email), await _login(client, email)

    # Tokens carry whole-second `iat`; make "before the cutoff" unambiguous.
    real_now = datetime.now(UTC)

    class _Later(datetime):
        @classmethod
        def now(cls, tz=None):
            return real_now + timedelta(seconds=5)

    with patch("app.services.session_service.datetime", _Later):
        assert (await client.post("/api/v1/auth/logout-all", headers=_h(a))).status_code == 204

    for tokens in (a, b):
        assert (await client.get("/api/v1/users/me", headers=_h(tokens))).status_code == 401
        assert (await _refresh(client, tokens)).status_code == 401


@pytest.mark.asyncio
async def test_an_oauth_state_works_once(client: AsyncClient, monkeypatch):
    from cryptography.fernet import Fernet

    from app.core import crypto
    from app.core.security import create_oauth_state

    monkeypatch.setattr(crypto.settings, "encryption_keys", [Fernet.generate_key().decode()], raising=False)
    crypto._keyring.cache_clear()

    grant = GitHubGrant(access_token="ghu_x", scope="repo")
    gh_user = {"id": int(uuid.uuid4().int % 10**9), "login": "o", "email": None, "name": "O"}
    state = create_oauth_state()
    with (
        patch("app.services.github_service.GitHubService.exchange_code", new=AsyncMock(return_value=grant)),
        patch("app.services.github_service.GitHubService.get_authenticated_user",
              new=AsyncMock(return_value=gh_user)),
    ):
        first = await client.get("/api/v1/auth/github/callback", params={"code": "c", "state": state})
        replay = await client.get("/api/v1/auth/github/callback", params={"code": "c2", "state": state})
    crypto._keyring.cache_clear()
    assert first.status_code == 200, first.text
    assert replay.status_code == 401
    assert "already used" in replay.json()["message"]


@pytest.mark.asyncio
async def test_expired_revocations_are_purged():
    from app.services.session_service import purge_expired

    old, fresh = uuid.uuid4().hex, uuid.uuid4().hex
    async with TestSessionLocal() as db:
        db.add_all([
            RevokedToken(jti=old, expires_at=datetime.now(UTC) - timedelta(days=1)),
            RevokedToken(jti=fresh, expires_at=datetime.now(UTC) + timedelta(days=1)),
        ])
        await db.commit()
        assert await purge_expired(db) >= 1
        await db.commit()
        assert await db.get(RevokedToken, old) is None
        assert await db.get(RevokedToken, fresh) is not None
