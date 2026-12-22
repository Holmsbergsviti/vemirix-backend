"""
Repository service.

Purpose:
- Attach/detach repos to workspaces.
- List, get, and validate repo access.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select, update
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
from app.models.scan_job import ScanJob, ScanStatus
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
    return sorted(result.scalars().all(), key=layout_key)


def layout_key(repo: Repo) -> tuple:
    """
    The workspace's own order: pinned first, then the dragged order, then the
    rest by name. Sorted in Python so a null position sorts last the same way
    on SQLite and PostgreSQL.
    """
    return (
        not repo.pinned,
        repo.position is None,
        repo.position or 0,
        repo.full_name.lower(),
    )


@dataclass
class RepoStatus:
    """What a repository list shows next to each name, read in two queries."""

    latest: ScanJob | None
    scanning: bool
    # Risk of the last few finished scans, oldest first, all scored by the
    # same formula as `latest` (scores from different formulas are not comparable).
    trend: list[int]


async def repo_statuses(db: AsyncSession, repo_ids: list[str]) -> dict[str, RepoStatus]:
    """
    Latest finished scan and whether one is running, for many repositories.

    The list used to carry no score, so every row asked the scan-history
    endpoint for its own: one request per repository, on every page that
    shows the list. Callers have already checked workspace access.
    """
    if not repo_ids:
        return {}
    newest = (
        select(ScanJob.repo_id, func.max(ScanJob.created_at).label("at"))
        .where(
            ScanJob.repo_id.in_(repo_ids), ScanJob.status == ScanStatus.SUCCEEDED,
            # A PR check scores only what one pull request adds; it says
            # nothing about the repository, so it is not its latest scan.
            ScanJob.pr_number.is_(None),
        )
        .group_by(ScanJob.repo_id)
        .subquery()
    )
    latest = (await db.execute(
        select(ScanJob).join(
            newest,
            (ScanJob.repo_id == newest.c.repo_id) & (ScanJob.created_at == newest.c.at),
        ).where(ScanJob.status == ScanStatus.SUCCEEDED, ScanJob.pr_number.is_(None))
    )).scalars().all()
    running = set((await db.execute(
        select(ScanJob.repo_id).where(
            ScanJob.repo_id.in_(repo_ids),
            ScanJob.pr_number.is_(None),
            ScanJob.status.in_((ScanStatus.QUEUED, ScanStatus.RUNNING)),
        ).distinct()
    )).scalars().all())
    by_repo = {j.repo_id: j for j in latest}

    history: dict[str, list[tuple[int, int | None]]] = {}
    rows = (await db.execute(
        select(ScanJob.repo_id, ScanJob.risk_score, ScanJob.score_version)
        .where(
            ScanJob.repo_id.in_(repo_ids),
            ScanJob.status == ScanStatus.SUCCEEDED,
            ScanJob.risk_score.is_not(None),
            ScanJob.pr_number.is_(None),
        )
        .order_by(ScanJob.created_at.desc())
        .limit(TREND_ROW_CAP)
    )).all()
    for rid, score, version in rows:
        history.setdefault(rid, []).append((score, version))

    def trend_for(rid: str) -> list[int]:
        newest_first = history.get(rid, [])
        if not newest_first:
            return []
        version = newest_first[0][1]
        same = [score for score, v in newest_first if v == version][:TREND_POINTS]
        return list(reversed(same))

    return {
        rid: RepoStatus(latest=by_repo.get(rid), scanning=rid in running, trend=trend_for(rid))
        for rid in repo_ids
    }


# Sparkline length, and a ceiling on rows read for it across a whole list.
TREND_POINTS = 8
TREND_ROW_CAP = 5000

# Group names are headings people type; keep them short and tidy.
MAX_GROUP_LEN = 80
# Upper bound on one reorder or bulk edit, well above any real workspace.
MAX_LAYOUT_BATCH = 2000
_UNSET = object()


def _clean_group(name: str | None) -> str | None:
    if name is None:
        return None
    cleaned = " ".join(name.split())
    if not cleaned:
        return None
    if len(cleaned) > MAX_GROUP_LEN:
        raise ValidationError(f"Group names can be at most {MAX_GROUP_LEN} characters.")
    return cleaned


async def _workspace_repos(
    db: AsyncSession, workspace_id: str, repo_ids: list[str]
) -> list[Repo]:
    """Active repositories of this workspace, in the order asked; 404 for any other id."""
    if len(repo_ids) > MAX_LAYOUT_BATCH:
        raise ValidationError(f"At most {MAX_LAYOUT_BATCH} repositories at a time.")
    if len(set(repo_ids)) != len(repo_ids):
        raise ValidationError("A repository is listed twice.")
    found = {
        r.id: r
        for r in (await db.execute(
            select(Repo).where(
                Repo.workspace_id == workspace_id,
                Repo.is_active.is_(True),
                Repo.id.in_(repo_ids),
            )
        )).scalars().all()
    }
    missing = [rid for rid in repo_ids if rid not in found]
    if missing:
        raise NotFoundError("Repository not found.")
    return [found[rid] for rid in repo_ids]


async def update_layout(
    db: AsyncSession,
    workspace_id: str,
    repo_ids: list[str],
    user_id: str,
    *,
    pinned: bool | object = _UNSET,
    group: str | None | object = _UNSET,
) -> list[Repo]:
    """
    Pin, unpin, group or ungroup one or more repositories.

    Leave an argument out to keep that setting; `group=None` ungroups.
    Renaming a group is this call over the group's repositories.
    """
    await _assert_workspace_access(db, workspace_id, user_id)
    if not repo_ids:
        raise ValidationError("Pick at least one repository.")
    repos = await _workspace_repos(db, workspace_id, repo_ids)
    new_group = _clean_group(group) if group is not _UNSET else _UNSET  # type: ignore[arg-type]
    for repo in repos:
        if pinned is not _UNSET:
            repo.pinned = bool(pinned)
        if new_group is not _UNSET:
            repo.group_name = new_group  # type: ignore[assignment]
    logger.info(
        "Repo layout changed", workspace_id=workspace_id, repos=len(repos),
        pinned=None if pinned is _UNSET else pinned, grouped=new_group is not _UNSET,
    )
    return repos


async def reorder_repos(
    db: AsyncSession, workspace_id: str, repo_ids: list[str], user_id: str
) -> list[Repo]:
    """
    Save a dragged order: each listed repository takes its index as position.

    Repositories left out keep no position and sort after the listed ones by
    name, so a client that only knows part of the list cannot scramble the rest.
    """
    await _assert_workspace_access(db, workspace_id, user_id)
    repos = await _workspace_repos(db, workspace_id, repo_ids)
    listed = {r.id for r in repos}
    for index, repo in enumerate(repos):
        repo.position = index
    others = (await db.execute(
        select(Repo).where(Repo.workspace_id == workspace_id, Repo.position.is_not(None))
    )).scalars().all()
    for repo in others:
        if repo.id not in listed:
            repo.position = None
    return await list_repos(db, workspace_id, user_id)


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


# ── Scheduled scans ────────────────────────────────────────────────────────

SCHEDULES = {"off": None, "daily": timedelta(days=1), "weekly": timedelta(days=7)}
# The cron runs every 15 minutes; a scan counts as due a little early so a
# daily schedule does not drift a whole cycle later each day.
SCHEDULE_SLACK = timedelta(minutes=10)


async def set_scan_schedule(
    db: AsyncSession, workspace_id: str, repo_id: str, schedule: str, user_id: str
) -> Repo:
    """Turn automatic rescans of the default branch on or off for a repository."""
    if schedule not in SCHEDULES:
        raise ValidationError(f"Schedule must be one of: {', '.join(SCHEDULES)}.")
    repo = await get_repo(db, workspace_id, repo_id, user_id)
    repo.scan_schedule = schedule
    repo.scheduled_by = user_id if schedule != "off" else None
    logger.info("Scan schedule set", repo_id=repo_id, schedule=schedule)
    return repo


async def due_scheduled_repos(db: AsyncSession, now: datetime | None = None) -> list[Repo]:
    """Repositories on a schedule whose last scan is older than their interval."""
    now = now or datetime.now(UTC)
    repos = (await db.execute(
        select(Repo).where(Repo.is_active.is_(True), Repo.scan_schedule != "off")
    )).scalars().all()
    if not repos:
        return []
    last = dict((await db.execute(
        select(ScanJob.repo_id, func.max(ScanJob.created_at))
        .where(ScanJob.repo_id.in_([r.id for r in repos]))
        .group_by(ScanJob.repo_id)
    )).all())
    due = []
    for repo in repos:
        interval = SCHEDULES.get(repo.scan_schedule)
        if interval is None:
            continue
        at = last.get(repo.id)
        if at is not None and at.tzinfo is None:
            at = at.replace(tzinfo=UTC)
        if at is None or now - at >= interval - SCHEDULE_SLACK:
            due.append(repo)
    return due


async def run_due_scans(db: AsyncSession, now: datetime | None = None) -> int:
    """
    Start a standard scan for every due repository. Returns how many started.

    A repository whose scheduling member has left the workspace is switched
    off; any other refusal (a scan already running, plan limits, GitHub) just
    skips this round and is tried again on the next tick.
    """
    from app.services.scan_service import create_scan_job

    started = 0
    # Plain ids: a rollback after one failure expires every loaded object.
    due = [(r.id, r.scheduled_by) for r in await due_scheduled_repos(db, now)]
    for repo_id, user_id in due:
        try:
            if not user_id:
                raise ForbiddenError("No member to run the scan as.")
            await create_scan_job(db, repo_id, user_id, mode="standard", scheduled=True)
            started += 1
        except ForbiddenError:
            await db.rollback()
            await db.execute(
                update(Repo).where(Repo.id == repo_id).values(scan_schedule="off", scheduled_by=None)
            )
            await db.commit()
            logger.warning("Scan schedule switched off: its member has no access", repo_id=repo_id)
        except Exception as e:  # noqa: BLE001 - one repository must not stop the rest
            await db.rollback()
            logger.info("Scheduled scan skipped", repo_id=repo_id, reason=str(e))
    return started
