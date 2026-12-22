"""
API key service.

Purpose:
- Create, list and revoke workspace API keys.
- Turn a presented key into the person and workspace it acts for.

A key is shown once, when it is created, and never again: only its hash is
stored. Every use re-checks that the key is live AND that its owner is still an
active member of the key's workspace, so removing someone from a workspace
disables their keys without anyone having to remember to revoke them.
"""
from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import ForbiddenError, NotFoundError, UnauthorizedError, ValidationError
from app.core.logging import get_logger
from app.core.rate_limit import agent_limiter
from app.db.base import new_uuid
from app.models.api_key import ApiKey, ApiKeyScope
from app.models.user import User
from app.models.workspace import Workspace, WorkspaceMember
from app.services import activity_service

logger = get_logger(__name__)

KEY_PREFIX = "vmx_"
# Characters of the key kept in clear for display: "vmx_" plus eight.
DISPLAY_PREFIX_LEN = 12
MAX_KEYS_PER_MEMBER = 20
MAX_EXPIRY_DAYS = 365
# last_used_at is a hint for people deciding what to revoke, not an audit log,
# so it is written at most this often rather than on every request.
_LAST_USED_GRANULARITY = timedelta(minutes=1)


def looks_like_api_key(token: str) -> bool:
    return token.startswith(KEY_PREFIX)


def _hash(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def _utc(value: datetime) -> datetime:
    # SQLite hands back naive datetimes; Postgres aware ones.
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def normalize_scopes(scopes: list[str]) -> str:
    cleaned = sorted({s.strip().lower() for s in scopes if s.strip()})
    if not cleaned:
        raise ValidationError("Pick at least one scope.", detail={"allowed": list(ApiKeyScope.ALL)})
    unknown = [s for s in cleaned if s not in ApiKeyScope.ALL]
    if unknown:
        raise ValidationError(
            f"Unknown scope: {', '.join(unknown)}.", detail={"allowed": list(ApiKeyScope.ALL)}
        )
    return " ".join(cleaned)


async def _membership(db: AsyncSession, workspace_id: str, user_id: str) -> WorkspaceMember | None:
    return await db.scalar(
        select(WorkspaceMember).where(
            WorkspaceMember.workspace_id == workspace_id,
            WorkspaceMember.user_id == user_id,
        )
    )


async def _require_member(db: AsyncSession, workspace_id: str, user_id: str) -> WorkspaceMember:
    member = await _membership(db, workspace_id, user_id)
    if not member:
        raise NotFoundError("Workspace not found.")
    return member


# ── Management (called with a person's session) ────────────────────────────


async def create_key(
    db: AsyncSession,
    workspace_id: str,
    user_id: str,
    name: str,
    scopes: list[str],
    expires_in_days: int | None,
) -> tuple[ApiKey, str]:
    """Returns the stored key and the raw key. The raw key is not kept anywhere."""
    await _require_member(db, workspace_id, user_id)
    name = name.strip()
    if not name:
        raise ValidationError("Give the key a name, so you can tell it apart later.")
    scope_str = normalize_scopes(scopes)
    if expires_in_days is not None and not 1 <= expires_in_days <= MAX_EXPIRY_DAYS:
        raise ValidationError(f"Expiry must be between 1 and {MAX_EXPIRY_DAYS} days, or none.")

    live = await db.scalar(
        select(func.count()).select_from(ApiKey).where(
            ApiKey.workspace_id == workspace_id,
            ApiKey.user_id == user_id,
            ApiKey.revoked_at.is_(None),
        )
    )
    if (live or 0) >= MAX_KEYS_PER_MEMBER:
        raise ValidationError(
            f"You already have {MAX_KEYS_PER_MEMBER} keys in this workspace. Revoke one first."
        )

    raw = KEY_PREFIX + secrets.token_urlsafe(32)
    now = datetime.now(UTC)
    key = ApiKey(
        id=new_uuid(),
        user_id=user_id,
        workspace_id=workspace_id,
        name=name[:100],
        prefix=raw[:DISPLAY_PREFIX_LEN],
        key_hash=_hash(raw),
        scopes=scope_str,
        expires_at=now + timedelta(days=expires_in_days) if expires_in_days else None,
    )
    db.add(key)
    await db.flush()
    await db.refresh(key)
    logger.info("API key created", key_id=key.id, workspace_id=workspace_id, scopes=scope_str)
    await activity_service.record_by_id(
        db, workspace_id, "api_key.created", user_id, target_type="api_key", target_id=key.id,
        target_name=key.name, details={"scopes": scope_str, "prefix": key.prefix},
    )
    return key, raw


async def list_keys(db: AsyncSession, workspace_id: str, user_id: str) -> list[ApiKey]:
    """Your own keys; owners and admins see every member's. Revoked keys are left out."""
    member = await _require_member(db, workspace_id, user_id)
    q = select(ApiKey).where(ApiKey.workspace_id == workspace_id, ApiKey.revoked_at.is_(None))
    if member.role not in ("owner", "admin"):
        q = q.where(ApiKey.user_id == user_id)
    result = await db.execute(q.order_by(ApiKey.created_at.desc()))
    return list(result.scalars().all())


async def revoke_key(db: AsyncSession, workspace_id: str, key_id: str, user_id: str) -> None:
    """Revoke your own key, or (owner/admin) anyone's in the workspace."""
    member = await _require_member(db, workspace_id, user_id)
    key = await db.scalar(
        select(ApiKey).where(ApiKey.id == key_id, ApiKey.workspace_id == workspace_id)
    )
    if not key or key.revoked_at is not None:
        raise NotFoundError("API key not found.")
    if key.user_id != user_id and member.role not in ("owner", "admin"):
        # Same answer as a missing key: members cannot see each other's keys.
        raise NotFoundError("API key not found.")
    key.revoked_at = datetime.now(UTC)
    await activity_service.record_by_id(
        db, workspace_id, "api_key.revoked", user_id, target_type="api_key", target_id=key.id,
        target_name=key.name,
    )
    logger.info("API key revoked", key_id=key.id, workspace_id=workspace_id, by=user_id)


# ── Authentication (called with a presented key) ───────────────────────────


@dataclass
class AgentPrincipal:
    """Who an API-key request acts as, and what it may do."""

    key: ApiKey
    user: User
    workspace: Workspace
    role: str

    @property
    def workspace_id(self) -> str:
        return self.workspace.id

    def has(self, scope: str) -> bool:
        return scope in self.key.scope_set

    def require(self, scope: str) -> None:
        if not self.has(scope):
            raise ForbiddenError(
                f"This API key does not have the '{scope}' scope. "
                "Create a key with it in Vemirix, under Agents.",
                detail={"required_scope": scope, "key_scopes": sorted(self.key.scope_set)},
            )


async def authenticate(db: AsyncSession, raw: str) -> AgentPrincipal:
    """
    Resolve a raw key, or raise UnauthorizedError.

    One message for every failure: telling a caller *why* a key is refused
    (unknown vs revoked vs expired) helps someone holding a leaked key more
    than it helps the owner, who can see the key's state in the app.
    """
    refused = UnauthorizedError("Invalid, expired or revoked API key.")
    if raw.startswith("vmo_"):
        # An MCP client's OAuth access token: it stands for the connection's
        # key, and from here on is checked exactly like one.
        from app.services.mcp_oauth_service import key_for_access_token

        key = await key_for_access_token(db, raw)
    elif looks_like_api_key(raw):
        key = await db.scalar(select(ApiKey).where(ApiKey.key_hash == _hash(raw)))
    else:
        raise refused
    if key is None or key.revoked_at is not None:
        raise refused
    now = datetime.now(UTC)
    if key.expires_at is not None and _utc(key.expires_at) <= now:
        raise refused

    user = await db.get(User, key.user_id)
    workspace = await db.get(Workspace, key.workspace_id)
    member = await _membership(db, key.workspace_id, key.user_id)
    if not user or not user.is_active or not workspace or not workspace.is_active or not member:
        raise refused

    if key.last_used_at is None or now - _utc(key.last_used_at) > _LAST_USED_GRANULARITY:
        key.last_used_at = now
    return AgentPrincipal(key=key, user=user, workspace=workspace, role=member.role)


def charge(p: AgentPrincipal, cost: int = 1) -> None:
    """Count `cost` requests against the key's rate limit, or raise RateLimitError."""
    agent_limiter.take(p.key.id, cost)
