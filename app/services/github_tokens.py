"""
A usable GitHub token for an identity, renewed first when it has expired.

GitHub Apps with token expiration on (GitHub's default) issue user tokens that
last eight hours. Before this existed only the access token was kept, so eight
hours after signing in every GitHub call failed while the Vemirix session was
still perfectly valid: the dashboard showed you signed in and "Connect
repository" told you to sign in.

Every place that reads `GitHubIdentity.access_token` to call GitHub should go
through `usable_token` instead.
"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import GitHubAuthError
from app.core.logging import get_logger
from app.models.user import GitHubIdentity
from app.models.workspace import WorkspaceMember
from app.services.github_service import GitHubService

logger = get_logger(__name__)

# Renew a little early so a token does not expire between this check and the
# GitHub call, or halfway through a clone.
_EARLY = timedelta(minutes=5)


def _as_utc(value: datetime) -> datetime:
    # SQLite hands back naive datetimes even for timezone=True columns.
    return value if value.tzinfo else value.replace(tzinfo=UTC)


async def usable_token(db: AsyncSession, identity: GitHubIdentity) -> str:
    """The identity's access token, refreshed first if it is about to expire.

    Raises `GitHubAuthError` when it has expired and cannot be renewed.
    """
    expires_at = identity.token_expires_at
    if expires_at is None or _as_utc(expires_at) - _EARLY > datetime.now(UTC):
        return identity.access_token

    if not identity.refresh_token:
        raise GitHubAuthError(
            "Your GitHub authorization has expired. Sign in with GitHub again to reconnect it."
        )

    async with GitHubService() as gh:
        grant = await gh.refresh_grant(identity.refresh_token)

    identity.access_token = grant.access_token
    identity.token_scope = grant.scope or identity.token_scope
    identity.refresh_token = grant.refresh_token
    identity.token_expires_at = grant.expires_at
    # Commit now, not with the request. GitHub refresh tokens are single use:
    # if this request later fails and rolls back, the old one is already spent
    # and the new one would be lost with it.
    await db.commit()
    logger.info("GitHub token refreshed", user_id=identity.user_id)
    return grant.access_token


async def workspace_token(db: AsyncSession, workspace_id: str) -> str | None:
    """
    A usable GitHub token from any member of the workspace, or None.

    A repository attached to a workspace is scannable by the workspace, so any
    member's grant will do. A member whose grant has lapsed is skipped rather
    than failing the whole lookup.
    """
    members = await db.execute(
        select(WorkspaceMember.user_id).where(WorkspaceMember.workspace_id == workspace_id)
    )
    for user_id in members.scalars().all():
        identity = await db.scalar(
            select(GitHubIdentity).where(GitHubIdentity.user_id == user_id)
        )
        if not identity or not identity.access_token:
            continue
        try:
            return await usable_token(db, identity)
        except (GitHubAuthError, httpx.HTTPError) as e:
            # Lapsed grant, or GitHub unreachable while renewing it: try the
            # next member rather than failing a scan on one person's token.
            logger.info("Skipping member's GitHub grant", user_id=user_id, error=str(e))
    return None
