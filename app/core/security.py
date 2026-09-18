"""
Security utilities.

Purpose:
- JWT/session helpers, password hashing helpers, token validation.
- Shared security primitives used by auth endpoints and services.
"""
from datetime import UTC, datetime, timedelta
from typing import Any

from jose import JWTError, jwt
from passlib.context import CryptContext

from app.core.config import settings

_pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


# ── Password ───────────────────────────────────────────────────────────────────


def hash_password(plain: str) -> str:
    return _pwd_context.hash(plain)


def verify_password(plain: str, hashed: str) -> bool:
    return _pwd_context.verify(plain, hashed)


# ── JWT ────────────────────────────────────────────────────────────────────────


def _create_token(data: dict[str, Any], expires_delta: timedelta) -> str:
    payload = data.copy()
    payload["exp"] = datetime.now(UTC) + expires_delta
    payload["iat"] = datetime.now(UTC)
    return jwt.encode(payload, settings.app_secret_key, algorithm=settings.jwt_algorithm)


def create_access_token(user_id: str) -> str:
    return _create_token(
        {"sub": user_id, "type": "access"},
        timedelta(minutes=settings.access_token_expire_minutes),
    )


def create_refresh_token(user_id: str) -> str:
    return _create_token(
        {"sub": user_id, "type": "refresh"},
        timedelta(days=settings.refresh_token_expire_days),
    )


# ── OAuth state ────────────────────────────────────────────────────────────────


def create_oauth_state(ttl_seconds: int = 600) -> str:
    """
    Issue a signed, short-lived `state` for the GitHub OAuth handshake.

    The state parameter is what stops an attacker completing someone else's
    sign-in. Without verification, an attacker can obtain a valid GitHub code
    for their OWN account and trick a victim's browser into visiting the
    callback with it — silently binding the victim's Vemirix session to the
    attacker's GitHub identity. Any repository the victim then connects is
    reachable by the attacker.

    Signing it lets the server confirm it issued the value without storing
    anything. Note the limit: this proves authenticity and freshness, not
    single use. A state could be replayed inside its TTL. Making it truly
    one-shot needs a store — Redis is already a dependency, so that is a
    reasonable hardening step later.
    """
    return _create_token({"type": "oauth_state"}, timedelta(seconds=ttl_seconds))


def verify_oauth_state(state: str) -> None:
    """Raise JWTError unless this state was issued by us and has not expired."""
    payload = jwt.decode(state, settings.app_secret_key, algorithms=[settings.jwt_algorithm])
    if payload.get("type") != "oauth_state":
        raise JWTError("Not an OAuth state token")


def decode_access_token(token: str) -> str:
    """Returns the user_id (sub) or raises JWTError."""
    payload = jwt.decode(token, settings.app_secret_key, algorithms=[settings.jwt_algorithm])
    if payload.get("type") != "access":
        raise JWTError("Not an access token")
    sub: str | None = payload.get("sub")
    if not sub:
        raise JWTError("Missing subject")
    return sub


def decode_refresh_token(token: str) -> str:
    """Returns the user_id (sub) or raises JWTError."""
    payload = jwt.decode(token, settings.app_secret_key, algorithms=[settings.jwt_algorithm])
    if payload.get("type") != "refresh":
        raise JWTError("Not a refresh token")
    sub: str | None = payload.get("sub")
    if not sub:
        raise JWTError("Missing subject")
    return sub


# ── Token response model ───────────────────────────────────────────────────────


from pydantic import BaseModel  # noqa: E402 — after function defs for clarity


class TokenPair(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"


def issue_token_pair(user_id: str) -> TokenPair:
    return TokenPair(
        access_token=create_access_token(user_id),
        refresh_token=create_refresh_token(user_id),
    )
