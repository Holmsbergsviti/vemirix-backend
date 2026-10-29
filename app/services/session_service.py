"""
Session revocation.

Purpose:
- Sign out one session, or every session of a user, before the tokens expire.
- Make the OAuth `state` single use.
- Purge revocations that no longer matter.

Session tokens are stateless JWTs. Before this, sign-out only discarded the
client's copy, so a leaked token kept working until it expired (30 days for a
refresh token) and nothing could stop it short of rotating APP_SECRET_KEY for
everyone.
"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.errors import UnauthorizedError
from app.models.revoked_token import RevokedToken
from app.models.user import User


def _utc(value: datetime) -> datetime:
    # SQLite hands back naive datetimes even for timezone=True columns.
    return value if value.tzinfo else value.replace(tzinfo=UTC)


async def ensure_session_valid(db: AsyncSession, user: User, claims: dict[str, Any]) -> None:
    """Raise 401 if the token's session was signed out, alone or with all the others."""
    if user.tokens_valid_after is not None:
        cutoff = int(_utc(user.tokens_valid_after).timestamp())
        if int(claims.get("iat", 0)) < cutoff:
            raise UnauthorizedError("This session was signed out. Sign in again.")
    sid = claims.get("sid")
    if sid and await db.get(RevokedToken, sid):
        raise UnauthorizedError("This session was signed out. Sign in again.")


async def revoke_session(db: AsyncSession, user_id: str, sid: str | None) -> None:
    """Sign out one session: its access and refresh tokens, and any refreshed since."""
    if not sid or await db.get(RevokedToken, sid):
        return
    # A refresh token is the longest-lived token a session has.
    expires = datetime.now(UTC) + timedelta(days=settings.refresh_token_expire_days)
    db.add(RevokedToken(jti=sid, user_id=user_id, expires_at=expires))


async def revoke_all_sessions(db: AsyncSession, user: User) -> None:
    """Sign out everywhere: every token issued before now is refused."""
    user.tokens_valid_after = datetime.now(UTC)


async def consume_oauth_state(db: AsyncSession, claims: dict[str, Any]) -> None:
    """Accept an OAuth state once. A replay, or a state without an id, is refused."""
    jti = claims.get("jti")
    if not jti:
        raise UnauthorizedError("Invalid or expired sign-in request. Please start again.")
    if await db.get(RevokedToken, jti):
        raise UnauthorizedError("This sign-in link was already used. Please start again.")
    expires = datetime.fromtimestamp(int(claims.get("exp", 0)), UTC)
    try:
        async with db.begin_nested():
            db.add(RevokedToken(jti=jti, user_id=None, expires_at=expires))
    except IntegrityError:
        raise UnauthorizedError(
            "This sign-in link was already used. Please start again."
        ) from None


async def purge_expired(db: AsyncSession) -> int:
    """Drop revocations for tokens that have expired anyway."""
    result = await db.execute(
        delete(RevokedToken).where(RevokedToken.expires_at < datetime.now(UTC))
    )
    return result.rowcount or 0
