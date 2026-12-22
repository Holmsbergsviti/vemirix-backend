"""
Repository endpoints.

Purpose:
- CRUD for repos connected to a workspace.
- Scan history per repo.
"""
from __future__ import annotations

from fastapi import APIRouter
from pydantic import BaseModel, Field

from app.api.deps import CurrentUser, DBDep
from app.services import activity_service, suppression_service
from app.services.pr_check_service import set_pr_checks
from app.services.repo_service import (
    MAX_GROUP_LEN,
    MAX_LAYOUT_BATCH,
    RepoStatus,
    attach_repo,
    detach_repo,
    get_repo,
    list_repos,
    reorder_repos,
    repo_statuses,
    set_scan_schedule,
    update_layout,
)
from app.services.scan_service import list_branches, list_scan_jobs
from app.services.web.ownership import set_deployed_url

router = APIRouter(prefix="/workspaces/{workspace_id}/repos", tags=["repos"])


class LatestScanOut(BaseModel):
    """The newest finished scan of a repository, as its list row shows it."""

    id: str
    risk_score: int | None
    score_version: int | None
    findings_count: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    branch: str | None
    created_at: str
    finished_at: str | None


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
    # The workspace's layout of its repository list (shared by all members).
    pinned: bool = False
    position: int | None = None
    group: str | None = None
    # Filled on the list endpoint only (null elsewhere), so a list page needs
    # one request rather than one per repository.
    latest_scan: LatestScanOut | None = None
    scanning: bool = False
    # Risk of the last few finished scans, oldest first (same score version).
    trend: list[int] = []
    # Automatic rescans of the default branch: "off", "daily" or "weekly".
    scan_schedule: str = "off"
    # Automatic pull request checks: "off", "report", "critical", "high" or
    # "medium" (the lowest new severity that fails the check).
    pr_checks: str = "off"


class UpdateRepoRequest(BaseModel):
    """Leave a field out to keep it; `"group": null` ungroups."""

    pinned: bool | None = None
    group: str | None = Field(default=None, max_length=MAX_GROUP_LEN)


class BulkUpdateReposRequest(UpdateRepoRequest):
    repo_ids: list[str] = Field(min_length=1, max_length=MAX_LAYOUT_BATCH)


class ReorderReposRequest(BaseModel):
    """Every repository in the order to show them; any left out go last, by name."""

    repo_ids: list[str] = Field(max_length=MAX_LAYOUT_BATCH)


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
    # Set when a pull request started the scan (PR checks).
    pr_number: int | None = None


def _latest_out(j) -> LatestScanOut:
    return LatestScanOut(
        id=j.id, risk_score=j.risk_score, score_version=j.score_version,
        findings_count=j.findings_count, critical_count=j.critical_count,
        high_count=j.high_count, medium_count=j.medium_count, low_count=j.low_count,
        branch=j.branch, created_at=j.created_at.isoformat(),
        finished_at=j.finished_at.isoformat() if j.finished_at else None,
    )


def _repo_out(r, status: RepoStatus | None = None) -> RepoOut:
    """
    One builder. This construction was written out three times, which is how a
    new field ends up present on one endpoint and missing from the others.
    """
    return RepoOut(
        id=r.id, workspace_id=r.workspace_id, github_repo_id=r.github_repo_id,
        full_name=r.full_name, owner=r.owner, name=r.name,
        is_private=r.is_private, default_branch=r.default_branch,
        description=r.description, deployed_url=r.deployed_url,
        pinned=bool(r.pinned), position=r.position, group=r.group_name,
        latest_scan=_latest_out(status.latest) if status and status.latest else None,
        scanning=bool(status and status.scanning),
        trend=status.trend if status else [],
        scan_schedule=r.scan_schedule or "off",
        pr_checks=r.pr_checks or "off",
    )


async def _list_out(db, repos) -> list[RepoOut]:
    statuses = await repo_statuses(db, [r.id for r in repos])
    return [_repo_out(r, statuses.get(r.id)) for r in repos]


def _layout_changes(body: UpdateRepoRequest) -> dict:
    """Only the fields the client sent: an absent group keeps it, null clears it."""
    sent = body.model_fields_set
    changes: dict = {}
    if "pinned" in sent and body.pinned is not None:
        changes["pinned"] = body.pinned
    if "group" in sent:
        changes["group"] = body.group
    return changes


class BranchOut(BaseModel):
    name: str
    protected: bool
    is_default: bool


class SetDeploymentRequest(BaseModel):
    """`null` clears the deployment; a hostname or URL sets it."""

    deployed_url: str | None


def _log(db, repo, action: str, user, details: dict | None = None) -> None:
    activity_service.record(
        db, repo.workspace_id, action, user=user, target_type="repo",
        target_id=repo.id, target_name=repo.full_name, details=details,
    )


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
    _log(db, repo, "repo.deployment_changed", current_user, {"url": repo.deployed_url})
    return _repo_out(repo)


@router.get("", response_model=list[RepoOut])
async def list_workspace_repos(workspace_id: str, current_user: CurrentUser, db: DBDep):
    """Active repositories in the workspace's order: pinned, dragged order, then by name."""
    repos = await list_repos(db, workspace_id, current_user.id)
    return await _list_out(db, repos)


@router.patch("", response_model=list[RepoOut])
async def bulk_update_repos(
    workspace_id: str, body: BulkUpdateReposRequest, current_user: CurrentUser, db: DBDep
):
    """Pin, group or ungroup several repositories at once (also renames a group)."""
    await update_layout(
        db, workspace_id, body.repo_ids, current_user.id, **_layout_changes(body)
    )
    await db.flush()
    repos = await list_repos(db, workspace_id, current_user.id)
    return await _list_out(db, repos)


@router.put("/order", response_model=list[RepoOut])
async def reorder_workspace_repos(
    workspace_id: str, body: ReorderReposRequest, current_user: CurrentUser, db: DBDep
):
    """Save a drag-and-drop order. Returns the list in its new order."""
    repos = await reorder_repos(db, workspace_id, body.repo_ids, current_user.id)
    return await _list_out(db, repos)


class ScheduleRequest(BaseModel):
    schedule: str = Field(pattern="^(off|daily|weekly)$")


@router.put("/{repo_id}/schedule", response_model=RepoOut)
async def set_workspace_repo_schedule(
    workspace_id: str, repo_id: str, body: ScheduleRequest, current_user: CurrentUser, db: DBDep,
):
    """
    Rescan this repository's default branch automatically (standard mode).
    The scans run as you, with your GitHub access; if you leave the workspace
    the schedule is switched off.
    """
    repo = await set_scan_schedule(db, workspace_id, repo_id, body.schedule, current_user.id)
    _log(db, repo, "repo.schedule_changed", current_user, {"schedule": body.schedule})
    return _repo_out(repo)


class PrChecksRequest(BaseModel):
    mode: str = Field(pattern="^(off|report|critical|high|medium)$")


@router.put("/{repo_id}/pr-checks", response_model=RepoOut)
async def set_workspace_repo_pr_checks(
    workspace_id: str, repo_id: str, body: PrChecksRequest, current_user: CurrentUser, db: DBDep,
):
    """
    Scan every pull request automatically and post a "Vemirix" check on it.
    Needs the Vemirix GitHub App installed on the repository and write access
    to it on GitHub. `mode` is the lowest severity of a NEW finding that fails
    the check; "report" never fails.
    """
    repo = await set_pr_checks(db, workspace_id, repo_id, body.mode, current_user.id)
    _log(db, repo, "repo.pr_checks_changed", current_user, {"mode": body.mode})
    return _repo_out(repo)


@router.patch("/{repo_id}", response_model=RepoOut)
async def update_workspace_repo(
    workspace_id: str, repo_id: str, body: UpdateRepoRequest,
    current_user: CurrentUser, db: DBDep,
):
    """Pin or unpin a repository, or file it under a group."""
    [repo] = await update_layout(
        db, workspace_id, [repo_id], current_user.id, **_layout_changes(body)
    )
    return _repo_out(repo)


@router.post("", response_model=RepoOut, status_code=201)
async def attach_workspace_repo(
    workspace_id: str, body: AttachRepoRequest, current_user: CurrentUser, db: DBDep
):
    repo = await attach_repo(db, workspace_id, current_user.id, body.model_dump())
    _log(db, repo, "repo.connected", current_user)
    return _repo_out(repo)


@router.get("/{repo_id}", response_model=RepoOut)
async def get_workspace_repo(workspace_id: str, repo_id: str, current_user: CurrentUser, db: DBDep):
    repo = await get_repo(db, workspace_id, repo_id, current_user.id)
    return _repo_out(repo)


@router.delete("/{repo_id}", status_code=204)
async def detach_workspace_repo(
    workspace_id: str, repo_id: str, current_user: CurrentUser, db: DBDep
):
    repo = await get_repo(db, workspace_id, repo_id, current_user.id)
    await detach_repo(db, workspace_id, repo_id, current_user.id)
    _log(db, repo, "repo.removed", current_user)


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
            created_at=j.created_at.isoformat(), pr_number=j.pr_number,
            finished_at=j.finished_at.isoformat() if j.finished_at else None,
        )
        for j in jobs
    ]
