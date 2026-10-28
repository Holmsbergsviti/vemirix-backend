"""
Authentication service.

Purpose:
- register_with_password, login_with_password, exchange_github_code.
- Creates users, identities, workspaces, and token pairs.
"""
from __future__ import annotations

import re
import unicodedata

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import ConflictError, NotFoundError, UnauthorizedError
from app.core.logging import get_logger
from app.core.rate_limit import login_limiter
from app.core.security import TokenPair, hash_password, issue_token_pair, verify_password
from app.db.base import new_uuid
from app.models.user import GitHubIdentity, PasswordIdentity, User
from app.models.workspace import Workspace, WorkspaceMember
from app.services.github_service import GitHubService

logger = get_logger(__name__)


def _slugify(name: str) -> str:
    name = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode()
    name = re.sub(r"[^\w\s\-]", "", name).strip().lower()
    return re.sub(r"[\s\-]+", "-", name)


async def _ensure_unique_slug(db: AsyncSession, base: str) -> str:
    slug = base[:40]
    suffix = 0
    while True:
        existing = await db.scalar(select(Workspace).where(Workspace.slug == slug))
        if not existing:
            return slug
        suffix += 1
        slug = f"{base[:38]}-{suffix}"


async def _create_personal_workspace(db: AsyncSession, user: User) -> Workspace:
    base_slug = _slugify(user.display_name or user.email or user.id)
    slug = await _ensure_unique_slug(db, base_slug)
    workspace = Workspace(
        id=new_uuid(),
        name=user.display_name or user.email or "My Workspace",
        slug=slug,
        type="personal",
    )
    db.add(workspace)
    await db.flush()

    member = WorkspaceMember(
        id=new_uuid(),
        workspace_id=workspace.id,
        user_id=user.id,
        role="owner",
    )
    db.add(member)
    return workspace


# ── Email / Password ───────────────────────────────────────────────────────────

async def register_with_password(
    db: AsyncSession, email: str, password: str, display_name: str | None = None
) -> tuple[User, TokenPair]:
    email = email.lower().strip()
    # Compared lowercased, as stored: "Ann@x.com" used to slip past this check
    # and fail on the unique index as a 500.
    existing = await db.scalar(select(User).where(User.email == email))
    if existing:
        raise ConflictError("An account with this email already exists.")

    user = User(id=new_uuid(), email=email, display_name=display_name)
    db.add(user)
    await db.flush()

    identity = PasswordIdentity(
        id=new_uuid(), user_id=user.id, hashed_password=hash_password(password)
    )
    db.add(identity)

    await _create_personal_workspace(db, user)
    tokens = issue_token_pair(user.id)
    logger.info("User registered with password", user_id=user.id)
    return user, tokens


async def login_with_password(db: AsyncSession, email: str, password: str) -> tuple[User, TokenPair]:
    email = email.lower().strip()
    login_limiter.check(email)
    user = await db.scalar(select(User).where(User.email == email))
    if not user:
        login_limiter.fail(email)
        raise UnauthorizedError("Invalid email or password.")

    identity = await db.scalar(
        select(PasswordIdentity).where(PasswordIdentity.user_id == user.id)
    )
    if not identity or not verify_password(password, identity.hashed_password):
        login_limiter.fail(email)
        raise UnauthorizedError("Invalid email or password.")

    if not user.is_active:
        raise UnauthorizedError("This account has been deactivated.")
    login_limiter.reset(email)

    tokens = issue_token_pair(user.id)
    logger.info("User logged in with password", user_id=user.id)
    return user, tokens


# ── GitHub OAuth ───────────────────────────────────────────────────────────────

async def exchange_github_code(
    db: AsyncSession, code: str
) -> tuple[User, TokenPair, bool]:
    """Exchange a GitHub OAuth code for tokens.

    Returns:
        (user, tokens, is_new_user)
    """
    async with GitHubService() as gh_service:
        grant = await gh_service.exchange_code(code)
        gh_user = await gh_service.get_authenticated_user(grant.access_token)

    github_id = str(gh_user["id"])
    github_login = gh_user.get("login", "")
    email = gh_user.get("email") or None
    display_name = gh_user.get("name") or github_login
    avatar_url = gh_user.get("avatar_url")

    is_new = False
    identity = await db.scalar(
        select(GitHubIdentity).where(GitHubIdentity.github_id == github_id)
    )

    if identity:
        # A fresh sign-in replaces the whole grant, renewal pair included.
        identity.access_token = grant.access_token
        identity.token_scope = grant.scope
        identity.refresh_token = grant.refresh_token
        identity.token_expires_at = grant.expires_at
        user = await db.get(User, identity.user_id)
        if not user:
            raise NotFoundError("User not found for GitHub identity.")
    else:
        # A first GitHub sign-in always makes a new account. It used to join
        # any existing account with the same email -- but email sign-up never
        # verifies the address, so anyone could register the victim's email
        # with a password of their own, wait for the victim to sign in with
        # GitHub, and then log in to the victim's account (and GitHub token)
        # with that password. The email goes on the new account only if no
        # other account has it already.
        taken = bool(email) and await db.scalar(
            select(User.id).where(User.email == email.lower())
        )
        if taken:
            logger.info("GitHub email already used by another account; not linking", github_id=github_id)
        user = User(
            id=new_uuid(),
            email=email.lower() if email and not taken else None,
            display_name=display_name,
            avatar_url=avatar_url,
        )
        db.add(user)
        await db.flush()
        await _create_personal_workspace(db, user)
        is_new = True

        identity = GitHubIdentity(
            id=new_uuid(),
            user_id=user.id,
            github_id=github_id,
            github_login=github_login,
            access_token=grant.access_token,
            token_scope=grant.scope,
            refresh_token=grant.refresh_token,
            token_expires_at=grant.expires_at,
        )
        db.add(identity)

    if not user.is_active:
        raise UnauthorizedError("This account has been deactivated.")
    tokens = issue_token_pair(user.id)
    logger.info("GitHub OAuth completed", user_id=user.id, is_new=is_new)
    return user, tokens, is_new


async def get_user_by_id(db: AsyncSession, user_id: str) -> User:
    user = await db.get(User, user_id)
    if not user:
        raise NotFoundError("User not found.")
    return user


async def get_active_user(db: AsyncSession, user_id: str) -> User:
    """
    The user a session token names, or 401.

    Checked on every request, not just at sign-in: a deactivated account kept
    full access until its tokens ran out (30 days for a refresh token), and a
    deleted one answered 404 where the client needs 401 to sign out.
    """
    user = await db.get(User, user_id)
    if not user or not user.is_active:
        raise UnauthorizedError("This session is no longer valid. Sign in again.")
    return user
