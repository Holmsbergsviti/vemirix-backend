"""
Repository endpoints.

Purpose:
- CRUD for repos connected to a workspace.
- Scan history per repo.
"""
from __future__ import annotations

from fastapi import APIRouter
from pydantic import BaseModel

from app.api.deps import CurrentUser, DBDep
from app.services.repo_service import attach_repo, detach_repo, get_repo, list_repos
from app.services.scan_service import list_scan_jobs

router = APIRouter(prefix="/workspaces/{workspace_id}/repos", tags=["repos"])


class RepoOut(BaseModel):
    id: str
    workspace_id: str
    github_repo_id: int
    full_name: str
    owner: str
    name: str
    is_private: bool
    default_branch: str
    description: str | None


class AttachRepoRequest(BaseModel):
    github_repo_id: int
    owner: str
    name: str
    full_name: str
    private: bool = False
    default_branch: str = "main"
    description: str | None = None
    clone_url: str | None = None


class ScanJobOut(BaseModel):
    id: str
    status: str
    risk_score: int | None
    # Carried in the history shape too: this endpoint is what a trend chart is
    # drawn from, so it is exactly where two formulas would get compared.
    score_version: int | None
    findings_count: int
    critical_count: int
    high_count: int
    commit_hash: str | None
    branch: str | None
    created_at: str


@router.get("", response_model=list[RepoOut])
async def list_workspace_repos(workspace_id: str, current_user: CurrentUser, db: DBDep):
    repos = await list_repos(db, workspace_id, current_user.id)
    return [
        RepoOut(
            id=r.id, workspace_id=r.workspace_id, github_repo_id=r.github_repo_id,
            full_name=r.full_name, owner=r.owner, name=r.name,
            is_private=r.is_private, default_branch=r.default_branch, description=r.description,
        )
        for r in repos
    ]


@router.post("", response_model=RepoOut, status_code=201)
async def attach_workspace_repo(
    workspace_id: str, body: AttachRepoRequest, current_user: CurrentUser, db: DBDep
):
    repo = await attach_repo(db, workspace_id, current_user.id, body.model_dump())
    return RepoOut(
        id=repo.id, workspace_id=repo.workspace_id, github_repo_id=repo.github_repo_id,
        full_name=repo.full_name, owner=repo.owner, name=repo.name,
        is_private=repo.is_private, default_branch=repo.default_branch, description=repo.description,
    )


@router.get("/{repo_id}", response_model=RepoOut)
async def get_workspace_repo(workspace_id: str, repo_id: str, current_user: CurrentUser, db: DBDep):
    repo = await get_repo(db, workspace_id, repo_id, current_user.id)
    return RepoOut(
        id=repo.id, workspace_id=repo.workspace_id, github_repo_id=repo.github_repo_id,
        full_name=repo.full_name, owner=repo.owner, name=repo.name,
        is_private=repo.is_private, default_branch=repo.default_branch, description=repo.description,
    )


@router.delete("/{repo_id}", status_code=204)
async def detach_workspace_repo(
    workspace_id: str, repo_id: str, current_user: CurrentUser, db: DBDep
):
    await detach_repo(db, workspace_id, repo_id, current_user.id)


@router.get("/{repo_id}/scans", response_model=list[ScanJobOut])
async def get_repo_scan_history(
    workspace_id: str, repo_id: str, current_user: CurrentUser, db: DBDep
):
    jobs = await list_scan_jobs(db, repo_id, current_user.id)
    return [
        ScanJobOut(
            id=j.id, status=j.status, risk_score=j.risk_score,
            score_version=j.score_version,
            findings_count=j.findings_count, critical_count=j.critical_count,
            high_count=j.high_count, commit_hash=j.commit_hash, branch=j.branch,
            created_at=j.created_at.isoformat(),
        )
        for j in jobs
    ]
