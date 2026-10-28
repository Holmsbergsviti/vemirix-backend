"""
Repository service.

Purpose:
- Attach/detach repos to workspaces.
- List, get, and validate repo access.
"""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import (
    ConflictError,
    ForbiddenError,
    GitHubAuthError,
    NotFoundError,
    ValidationError,
)
from app.core.logging import get_logger
from app.db.base import new_uuid
from app.models.repo import Repo
from app.models.user import GitHubIdentity
from app.models.workspace import WorkspaceMember
from app.services.github_service import GitHubService
from app.services.github_tokens import usable_token

logger = get_logger(__name__)


async def _assert_workspace_access(db: AsyncSession, workspace_id: str, user_id: str) -> None:
    member = await db.scalar(
        select(WorkspaceMember).where(
            WorkspaceMember.workspace_id == workspace_id,
            WorkspaceMember.user_id == user_id,
        )
    )
    if not member:
        raise ForbiddenError("You do not have access to this workspace.")


async def list_repos(
    db: AsyncSession, workspace_id: str, user_id: str
) -> list[Repo]:
    await _assert_workspace_access(db, workspace_id, user_id)
    result = await db.execute(
        select(Repo).where(Repo.workspace_id == workspace_id, Repo.is_active.is_(True))
    )
    return list(result.scalars().all())


async def _verified_github_repo(db: AsyncSession, user_id: str, github_repo_id: int) -> dict:
    """
    The repository's metadata from GitHub, read with the caller's own token.

    The attach request used to be stored as sent. Scans clone with any
    member's token (see `github_tokens.workspace_token`), so a member could
    attach a private repository only another member can read -- the owner's
    personal repositories, say -- and read its findings, secrets included.
    Asking GitHub with the caller's own grant means you can only attach what
    you can already see, and the stored name, owner, visibility and default
    branch are GitHub's, not the client's.
    """
    identity = await db.scalar(select(GitHubIdentity).where(GitHubIdentity.user_id == user_id))
    if not identity or not identity.access_token:
        raise GitHubAuthError(
            "Connect your GitHub account to add repositories. Sign in with GitHub to connect it."
        )
    token = await usable_token(db, identity)
    async with GitHubService() as gh:
        meta = await gh.get_repo_by_id(token, github_repo_id)
    if not meta:
        raise NotFoundError(
            "GitHub did not find that repository for your account. "
            "Check that your GitHub account can read it."
        )
    return meta


async def attach_repo(
    db: AsyncSession,
    workspace_id: str,
    user_id: str,
    github_repo_data: dict,
) -> Repo:
    await _assert_workspace_access(db, workspace_id, user_id)

    # Accept both the flat API request shape ({"github_repo_id": ...}) and
    # GitHub's raw repo shape ({"id": ...}). Only the id is taken from the
    # request; everything else comes from GitHub.
    raw_id = github_repo_data.get("github_repo_id") or github_repo_data.get("id")
    try:
        github_repo_id = int(raw_id)
    except (TypeError, ValueError):
        raise ValidationError("github_repo_id must be GitHub's numeric repository id.") from None

    meta = await _verified_github_repo(db, user_id, github_repo_id)
    fields = {
        "owner": (meta.get("owner") or {}).get("login", ""),
        "name": meta.get("name", ""),
        "full_name": meta.get("full_name", ""),
        "is_private": bool(meta.get("private", False)),
        "default_branch": meta.get("default_branch") or "main",
        "description": meta.get("description"),
        "clone_url": meta.get("clone_url"),
    }

    existing = await db.scalar(
        select(Repo).where(
            Repo.workspace_id == workspace_id,
            Repo.github_repo_id == github_repo_id,
        )
    )
    if existing:
        if existing.is_active:
            raise ConflictError("This repository is already attached to the workspace.")
        # Re-attached: refresh what may have changed since (renamed, moved,
        # made private, default branch switched).
        for key, value in fields.items():
            setattr(existing, key, value)
        existing.is_active = True
        return existing

    repo = Repo(id=new_uuid(), workspace_id=workspace_id, github_repo_id=github_repo_id, **fields)
    db.add(repo)
    logger.info("Repo attached", workspace_id=workspace_id, full_name=repo.full_name)
    return repo


async def detach_repo(
    db: AsyncSession, workspace_id: str, repo_id: str, user_id: str
) -> None:
    await _assert_workspace_access(db, workspace_id, user_id)
    repo = await db.scalar(
        select(Repo).where(Repo.id == repo_id, Repo.workspace_id == workspace_id)
    )
    if not repo:
        raise NotFoundError("Repository not found.")
    repo.is_active = False
    logger.info("Repo detached", repo_id=repo_id)


async def get_repo(
    db: AsyncSession, workspace_id: str, repo_id: str, user_id: str
) -> Repo:
    await _assert_workspace_access(db, workspace_id, user_id)
    repo = await db.scalar(
        select(Repo).where(Repo.id == repo_id, Repo.workspace_id == workspace_id, Repo.is_active.is_(True))
    )
    if not repo:
        raise NotFoundError("Repository not found.")
    return repo
