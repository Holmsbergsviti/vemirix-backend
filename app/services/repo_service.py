"""
Repository service.

Purpose:
- Attach/detach repos to workspaces.
- List, get, and validate repo access.
"""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import ConflictError, ForbiddenError, NotFoundError
from app.core.logging import get_logger
from app.db.base import new_uuid
from app.models.repo import Repo
from app.models.workspace import WorkspaceMember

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


async def attach_repo(
    db: AsyncSession,
    workspace_id: str,
    user_id: str,
    github_repo_data: dict,
) -> Repo:
    await _assert_workspace_access(db, workspace_id, user_id)

    # Accept both the flat API request shape ({"github_repo_id": ..., "owner": "octo"})
    # and GitHub's raw repo shape ({"id": ..., "owner": {"login": "octo"}}).
    github_repo_id = github_repo_data.get("github_repo_id") or github_repo_data.get("id")
    owner = github_repo_data.get("owner", "")
    if isinstance(owner, dict):
        owner = owner.get("login", "")

    existing = await db.scalar(
        select(Repo).where(
            Repo.workspace_id == workspace_id,
            Repo.github_repo_id == github_repo_id,
        )
    )
    if existing:
        if existing.is_active:
            raise ConflictError("This repository is already attached to the workspace.")
        existing.is_active = True
        return existing

    repo = Repo(
        id=new_uuid(),
        workspace_id=workspace_id,
        github_repo_id=github_repo_id,
        owner=owner,
        name=github_repo_data.get("name", ""),
        full_name=github_repo_data.get("full_name", ""),
        is_private=github_repo_data.get("private", False),
        default_branch=github_repo_data.get("default_branch", "main"),
        description=github_repo_data.get("description"),
        clone_url=github_repo_data.get("clone_url"),
    )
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
