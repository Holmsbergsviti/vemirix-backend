"""
Auth hardening.

Covers:
- production refuses the default / a short APP_SECRET_KEY
- deactivated and deleted users lose access and cannot refresh
- a first GitHub sign-in never joins an existing account by email
- email sign-up is case-insensitive about duplicates
- repeated failed password sign-ins are throttled
- profile updates are validated; responses carry security headers
"""
from __future__ import annotations

import uuid
from unittest.mock import AsyncMock, patch

import pytest
from httpx import AsyncClient
from pydantic import ValidationError

from app.core.config import Settings
from app.core.rate_limit import login_limiter
from app.models.user import User
from app.services.github_service import GitHubGrant
from tests.conftest import TestSessionLocal


@pytest.fixture(autouse=True)
def _clear_limiter():
    login_limiter._failures.clear()
    yield
    login_limiter._failures.clear()


@pytest.fixture
def _keys(monkeypatch):
    from cryptography.fernet import Fernet

    from app.core import crypto

    monkeypatch.setattr(
        crypto.settings, "encryption_keys", [Fernet.generate_key().decode()], raising=False
    )
    crypto._keyring.cache_clear()
    yield
    crypto._keyring.cache_clear()


async def _register(client: AsyncClient, email: str, password: str = "SecurePass1!") -> dict:
    resp = await client.post(
        "/api/v1/auth/register", json={"email": email, "password": password},
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


def _email() -> str:
    return f"a-{uuid.uuid4().hex[:8]}@example.com"


# ── Secret key ─────────────────────────────────────────────────────────────


def test_production_refuses_the_default_secret():
    with pytest.raises(ValidationError, match="APP_SECRET_KEY"):
        Settings(app_env="production", app_secret_key="change-me-to-a-long-random-string-at-least-32-chars")


def test_production_refuses_a_short_secret():
    with pytest.raises(ValidationError, match="APP_SECRET_KEY"):
        Settings(app_env="production", app_secret_key="short")


def test_production_accepts_a_real_secret_and_development_anything():
    Settings(app_env="production", app_secret_key="x" * 64)
    Settings(app_env="development", app_secret_key="short")


# ── Deactivated / deleted users ────────────────────────────────────────────


async def _set_active(user_id: str, active: bool) -> None:
    async with TestSessionLocal() as db:
        user = await db.get(User, user_id)
        user.is_active = active
        await db.commit()


@pytest.mark.asyncio
async def test_a_deactivated_user_loses_access_and_cannot_refresh(client: AsyncClient):
    data = await _register(client, _email())
    headers = {"Authorization": f"Bearer {data['tokens']['access_token']}"}
    assert (await client.get("/api/v1/users/me", headers=headers)).status_code == 200

    await _set_active(data["user"]["id"], False)
    assert (await client.get("/api/v1/users/me", headers=headers)).status_code == 401
    refresh = await client.post(
        "/api/v1/auth/refresh", json={"refresh_token": data["tokens"]["refresh_token"]},
    )
    assert refresh.status_code == 401


@pytest.mark.asyncio
async def test_a_deleted_user_gets_401_not_404(client: AsyncClient):
    from app.core.security import issue_token_pair

    tokens = issue_token_pair(str(uuid.uuid4()))
    me = await client.get(
        "/api/v1/users/me", headers={"Authorization": f"Bearer {tokens.access_token}"},
    )
    assert me.status_code == 401
    refresh = await client.post("/api/v1/auth/refresh", json={"refresh_token": tokens.refresh_token})
    assert refresh.status_code == 401


# ── GitHub sign-in ─────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_github_sign_in_does_not_join_an_account_by_email(client: AsyncClient, _keys):
    """
    Email sign-up is unverified, so an attacker could pre-register the victim's
    address and inherit the victim's GitHub sign-in.
    """
    from app.core.security import create_oauth_state

    victim_email = _email()
    attacker = await _register(client, victim_email, "AttackerPass1!")

    grant = GitHubGrant(access_token="ghu_victim", scope="repo", refresh_token=None, expires_at=None)
    gh_user = {"id": 987654321, "login": "victim", "email": victim_email.upper(), "name": "V"}
    with (
        patch("app.services.github_service.GitHubService.exchange_code", new=AsyncMock(return_value=grant)),
        patch("app.services.github_service.GitHubService.get_authenticated_user",
              new=AsyncMock(return_value=gh_user)),
    ):
        resp = await client.get(
            "/api/v1/auth/github/callback",
            params={"code": "c", "state": create_oauth_state()},
        )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["is_new"] is True
    assert body["user"]["id"] != attacker["user"]["id"]
    assert body["user"]["email"] is None


# ── Email sign-up / sign-in ────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_duplicate_email_in_other_case_is_a_conflict(client: AsyncClient):
    email = _email()
    await _register(client, email)
    resp = await client.post(
        "/api/v1/auth/register", json={"email": email.upper(), "password": "SecurePass1!"},
    )
    assert resp.status_code == 409


@pytest.mark.asyncio
async def test_failed_sign_ins_are_throttled_per_email(client: AsyncClient):
    email = _email()
    await _register(client, email)
    for _ in range(login_limiter.max_failures):
        bad = await client.post("/api/v1/auth/login", json={"email": email, "password": "wrong-pass"})
        assert bad.status_code == 401
    blocked = await client.post("/api/v1/auth/login", json={"email": email, "password": "SecurePass1!"})
    assert blocked.status_code == 429
    assert blocked.json()["detail"]["retry_after_seconds"] > 0

    # Another account is unaffected.
    other = _email()
    await _register(client, other)
    ok = await client.post("/api/v1/auth/login", json={"email": other, "password": "SecurePass1!"})
    assert ok.status_code == 200


@pytest.mark.asyncio
async def test_a_successful_sign_in_clears_the_count(client: AsyncClient):
    email = _email()
    await _register(client, email)
    for _ in range(login_limiter.max_failures - 1):
        await client.post("/api/v1/auth/login", json={"email": email, "password": "wrong-pass"})
    ok = await client.post("/api/v1/auth/login", json={"email": email, "password": "SecurePass1!"})
    assert ok.status_code == 200
    again = await client.post("/api/v1/auth/login", json={"email": email, "password": "wrong-pass"})
    assert again.status_code == 401


# ── Profile + headers ──────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_avatar_must_be_https(client: AsyncClient):
    data = await _register(client, _email())
    headers = {"Authorization": f"Bearer {data['tokens']['access_token']}"}
    for bad in ("javascript:alert(1)", "http://t.example/p.gif", "data:image/png;base64,AA"):
        resp = await client.patch("/api/v1/users/me", json={"avatar_url": bad}, headers=headers)
        assert resp.status_code == 422, bad
    ok = await client.patch(
        "/api/v1/users/me", json={"avatar_url": "https://avatars.example/me.png"}, headers=headers,
    )
    assert ok.status_code == 200
    long_name = await client.patch("/api/v1/users/me", json={"display_name": "x" * 201}, headers=headers)
    assert long_name.status_code == 422


@pytest.mark.asyncio
async def test_responses_carry_security_headers(client: AsyncClient):
    resp = await client.get("/health")
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert resp.headers["x-frame-options"] == "DENY"
    assert resp.headers["referrer-policy"] == "no-referrer"
