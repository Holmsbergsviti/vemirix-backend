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
from app.services import suppression_service
from app.services.repo_service import attach_repo, detach_repo, get_repo, list_repos
from app.services.scan_service import list_branches, list_scan_jobs
from app.services.web.ownership import set_deployed_url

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
    # The site this repository runs on, if one is configured. Only settable
    # once the hostname is verified for the workspace.
    deployed_url: str | None = None


class AttachRepoRequest(BaseModel):
    """
    Only `github_repo_id` is used. The rest is read from GitHub with the
    caller's own token (see repo_service.attach_repo); the other fields are
    accepted so existing clients keep working, and ignored.
    """

    github_repo_id: int
    owner: str | None = None
    name: str | None = None
    full_name: str | None = None
    private: bool | None = None
    default_branch: str | None = None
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
    medium_count: int
    low_count: int
    commit_hash: str | None
    branch: str | None
    created_at: str
    finished_at: str | None


def _repo_out(r) -> RepoOut:
    """
    One builder. This construction was written out three times, which is how a
    new field ends up present on one endpoint and missing from the others.
    """
    return RepoOut(
        id=r.id, workspace_id=r.workspace_id, github_repo_id=r.github_repo_id,
        full_name=r.full_name, owner=r.owner, name=r.name,
        is_private=r.is_private, default_branch=r.default_branch,
        description=r.description, deployed_url=r.deployed_url,
    )


class BranchOut(BaseModel):
    name: str
    protected: bool
    is_default: bool


class SetDeploymentRequest(BaseModel):
    """`null` clears the deployment; a hostname or URL sets it."""

    deployed_url: str | None


@router.put("/{repo_id}/deployment", response_model=RepoOut)
async def set_repo_deployment(
    workspace_id: str, repo_id: str, body: SetDeploymentRequest,
    current_user: CurrentUser, db: DBDep,
):
    """
    Point this repository at the site it runs on, so a scan covers both.

    Refused unless the hostname is already verified for this workspace. The
    check happens here as well as at scan time so the requirement surfaces
    while someone is configuring it, rather than as a scan that quietly skips
    half its work.
    """
    repo = await get_repo(db, workspace_id, repo_id, current_user.id)
    repo = await set_deployed_url(db, repo, body.deployed_url, current_user.id)
    return _repo_out(repo)


@router.get("", response_model=list[RepoOut])
async def list_workspace_repos(workspace_id: str, current_user: CurrentUser, db: DBDep):
    repos = await list_repos(db, workspace_id, current_user.id)
    return [
        _repo_out(r)
        for r in repos
    ]


@router.post("", response_model=RepoOut, status_code=201)
async def attach_workspace_repo(
    workspace_id: str, body: AttachRepoRequest, current_user: CurrentUser, db: DBDep
):
    repo = await attach_repo(db, workspace_id, current_user.id, body.model_dump())
    return _repo_out(repo)


@router.get("/{repo_id}", response_model=RepoOut)
async def get_workspace_repo(workspace_id: str, repo_id: str, current_user: CurrentUser, db: DBDep):
    repo = await get_repo(db, workspace_id, repo_id, current_user.id)
    return _repo_out(repo)


@router.delete("/{repo_id}", status_code=204)
async def detach_workspace_repo(
    workspace_id: str, repo_id: str, current_user: CurrentUser, db: DBDep
):
    await detach_repo(db, workspace_id, repo_id, current_user.id)


@router.get("/{repo_id}/branches", response_model=list[BranchOut])
async def get_repo_branches(
    workspace_id: str, repo_id: str, current_user: CurrentUser, db: DBDep
):
    """Branches that can be scanned, default branch first. Read live from GitHub."""
    await get_repo(db, workspace_id, repo_id, current_user.id)
    repo, branches = await list_branches(db, repo_id, current_user.id)
    return [
        BranchOut(name=b["name"], protected=b["protected"], is_default=b["name"] == repo.default_branch)
        for b in branches
    ]


class DismissalOut(BaseModel):
    id: str
    category: str
    title: str
    file_path: str | None
    kind: str
    reason: str | None
    created_by: str | None
    created_at: str


@router.get("/{repo_id}/dismissals", response_model=list[DismissalOut])
async def list_dismissals(workspace_id: str, repo_id: str, current_user: CurrentUser, db: DBDep):
    """Findings dismissed for this repository, newest first. Applied to every new scan."""
    records = await suppression_service.list_for_repo(db, workspace_id, repo_id, current_user.id)
    return [
        DismissalOut(
            id=r.id, category=r.category, title=r.title, file_path=r.file_path,
            kind=r.kind, reason=r.reason, created_by=r.created_by,
            created_at=r.created_at.isoformat() if r.created_at else "",
        )
        for r in records
    ]


@router.delete("/{repo_id}/dismissals/{dismissal_id}", status_code=204)
async def remove_dismissal(
    workspace_id: str, repo_id: str, dismissal_id: str, current_user: CurrentUser, db: DBDep
):
    """Stop dismissing this finding in future scans. Past scans are unchanged."""
    await suppression_service.remove(db, workspace_id, repo_id, dismissal_id, current_user.id)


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
            high_count=j.high_count, medium_count=j.medium_count,
            low_count=j.low_count, commit_hash=j.commit_hash, branch=j.branch,
            created_at=j.created_at.isoformat(),
            finished_at=j.finished_at.isoformat() if j.finished_at else None,
        )
        for j in jobs
    ]
