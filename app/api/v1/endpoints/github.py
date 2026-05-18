"""
GitHub integration endpoints.

Purpose:
- List accessible repos from GitHub.
- Connect/disconnect GitHub for a workspace.
"""
from __future__ import annotations

from fastapi import APIRouter
from pydantic import BaseModel
from sqlalchemy import select

from app.api.deps import CurrentUser, DBDep
from app.core.errors import NotFoundError
from app.models.user import GitHubIdentity
from app.services.github_service import GitHubService

router = APIRouter(prefix="/github", tags=["github"])


class GithubRepoOut(BaseModel):
    id: int
    name: str
    full_name: str
    private: bool
    default_branch: str
    description: str | None
    clone_url: str
    updated_at: str | None


@router.get("/repos", response_model=list[GithubRepoOut])
async def list_github_repos(
    current_user: CurrentUser,
    db: DBDep,
    page: int = 1,
    per_page: int = 50,
):
    """List GitHub repos accessible to the authenticated user."""
    identity = await db.scalar(
        select(GitHubIdentity).where(GitHubIdentity.user_id == current_user.id)
    )
    if not identity:
        raise NotFoundError("No GitHub account connected. Please authenticate via GitHub OAuth.")

    gh = GitHubService()
    repos = await gh.list_repos(identity.access_token, page=page, per_page=per_page)
    return [
        GithubRepoOut(
            id=r["id"],
            name=r["name"],
            full_name=r["full_name"],
            private=r["private"],
            default_branch=r.get("default_branch", "main"),
            description=r.get("description"),
            clone_url=r["clone_url"],
            updated_at=r.get("updated_at"),
        )
        for r in repos
    ]
