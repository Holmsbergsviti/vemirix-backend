"""
Automatic pull request checks.

When a pull request is opened or pushed to on a repository that has PR checks
on, GitHub sends the App a `pull_request` webhook. Vemirix then:

1. creates a "Vemirix" check run on the PR's head commit (queued);
2. queues a `pr`-mode scan of the PR head against its base branch, cloned with
   the installation's token (so forks work and no member's grant is needed);
3. when the scan ends, completes the check run: pass or fail by the repository's
   threshold, a summary, and the new findings as annotations on their lines.

Who may switch it on: a workspace member who has write access to the
repository on GitHub, with the App installed there. The installation id is
stored on the repository, and webhooks are only honoured from that
installation, so another workspace that attached the same public repository
cannot post checks on it.

Everything that talks to GitHub after the webhook returns is best-effort: a
check run that cannot be updated is logged and the scan result still stands.
"""
from __future__ import annotations

from datetime import UTC, datetime

import httpx
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.config import settings
from app.core.errors import ForbiddenError, GitHubAuthError, ValidationError
from app.core.logging import get_logger
from app.db.base import new_uuid
from app.models.finding import Finding
from app.models.repo import Repo
from app.models.scan_job import ScanJob, ScanStatus
from app.models.user import GitHubIdentity
from app.models.workspace import WorkspaceMember
from app.services import activity_service
from app.services.github_app import ANNOTATIONS_PER_REQUEST, GitHubApp
from app.services.github_service import GitHubService
from app.services.github_tokens import usable_token

logger = get_logger(__name__)

CHECK_NAME = "Vemirix"
# "report" posts results and never fails; the others fail on a new finding at
# that severity or worse.
PR_CHECK_MODES = ("off", "report", "critical", "high", "medium")
_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_PR_ACTIONS = {"opened", "synchronize", "reopened", "ready_for_review"}
# Annotations posted per check run. The summary links to the rest.
MAX_ANNOTATIONS = ANNOTATIONS_PER_REQUEST


# ── Turning it on ──────────────────────────────────────────────────────────


async def authorize_installation(db: AsyncSession, repo: Repo, user_id: str, action: str) -> int:
    """
    The App installation covering `repo`, if this user may act through it.

    Attaching a repository only takes read access, and a public one can be
    read by anyone. So whatever the App does on a repository needs a person
    who can write to it on GitHub, checked with their own token.
    """
    if not settings.github_app_enabled:
        raise ValidationError(f"The GitHub App is not set up on this server, so you cannot {action}.")

    identity = await db.scalar(select(GitHubIdentity).where(GitHubIdentity.user_id == user_id))
    if not identity:
        raise GitHubAuthError(f"Sign in with GitHub to {action}.")
    token = await usable_token(db, identity)
    try:
        async with GitHubService() as gh:
            meta = await gh.get_repo(token, repo.owner, repo.name)
    except httpx.HTTPStatusError as e:
        if e.response.status_code not in (403, 404):
            raise
        meta = {}   # cannot even read it: refused below
    # Owner and name can be taken over by another repository after a rename.
    if meta.get("id") is not None and int(meta["id"]) != repo.github_repo_id:
        raise ValidationError(f"{repo.full_name} is now a different repository on GitHub. Attach it again.")
    perms = meta.get("permissions") or {}
    if not (perms.get("admin") or perms.get("maintain") or perms.get("push")):
        raise ForbiddenError(f"You need write access to {repo.full_name} on GitHub to {action}.")

    async with GitHubApp() as app:
        installation_id = await app.repo_installation(repo.owner, repo.name)
    if installation_id is None:
        raise ValidationError(
            f"Install the Vemirix GitHub App on {repo.full_name} first, then try again.",
            detail={"install_url": settings.github_app_install_url},
        )
    return installation_id


async def set_pr_checks(
    db: AsyncSession, workspace_id: str, repo_id: str, mode: str, user_id: str
) -> Repo:
    from app.services.repo_service import get_repo

    if mode not in PR_CHECK_MODES:
        raise ValidationError(f"PR checks must be one of: {', '.join(PR_CHECK_MODES)}.")
    repo = await get_repo(db, workspace_id, repo_id, user_id)
    if mode == "off":
        repo.pr_checks = "off"
        repo.pr_checks_by = None
        logger.info("PR checks off", repo_id=repo.id)
        return repo

    installation_id = await authorize_installation(db, repo, user_id, "turn on pull request checks")

    repo.pr_checks = mode
    repo.pr_checks_by = user_id
    repo.github_installation_id = installation_id
    logger.info("PR checks on", repo_id=repo.id, mode=mode, installation_id=installation_id)
    return repo


# ── Webhooks ───────────────────────────────────────────────────────────────


async def handle_event(db: AsyncSession, event: str, payload: dict) -> str:
    """Act on one verified webhook delivery. Returns what was done, for the log."""
    installation_id = (payload.get("installation") or {}).get("id")
    if event == "installation" and payload.get("action") == "deleted" and installation_id:
        return await _installation_gone(db, int(installation_id), None)
    if event == "installation_repositories" and payload.get("action") == "removed" and installation_id:
        ids = [r.get("id") for r in payload.get("repositories_removed") or [] if r.get("id")]
        return await _installation_gone(db, int(installation_id), ids)
    if not installation_id:
        return "ignored: no installation"

    repository = payload.get("repository") or {}
    if event == "pull_request" and payload.get("action") in _PR_ACTIONS:
        pr = payload.get("pull_request") or {}
        if pr.get("state") != "open":
            return "ignored: pull request not open"
        return await start_pr_check(
            db, int(installation_id), int(repository.get("id") or 0), _pr_ref(pr),
        )
    if event in ("check_run", "check_suite") and payload.get("action") == "rerequested":
        holder = payload.get(event) or {}
        if event == "check_run" and holder.get("name") != CHECK_NAME:
            return "ignored: another check"
        prs = holder.get("pull_requests") or (holder.get("check_suite") or {}).get("pull_requests") or []
        if not prs:
            return "ignored: no pull request"
        ref = _pr_ref(prs[0], head_sha=holder.get("head_sha"))
        return await start_pr_check(db, int(installation_id), int(repository.get("id") or 0), ref)
    return "ignored"


def _pr_ref(pr: dict, head_sha: str | None = None) -> dict:
    head, base = pr.get("head") or {}, pr.get("base") or {}
    return {
        "number": int(pr.get("number") or 0),
        "head_sha": head_sha or head.get("sha"),
        "head_ref": head.get("ref"),
        "base_ref": base.get("ref"),
    }


async def _installation_gone(db: AsyncSession, installation_id: int, repo_ids: list | None) -> str:
    stmt = select(Repo).where(Repo.github_installation_id == installation_id)
    if repo_ids is not None:
        stmt = stmt.where(Repo.github_repo_id.in_(repo_ids))
    repos = (await db.execute(stmt)).scalars().all()
    for repo in repos:
        repo.pr_checks = "off"
        repo.pr_checks_by = None
        repo.github_installation_id = None
    await db.commit()
    return f"PR checks off for {len(repos)} repositories (App removed)"


def _safe_branch(name: str | None) -> str | None:
    from app.services.scan_service import validate_branch_name
    try:
        return validate_branch_name(name) if name else None
    except ValidationError:
        return None


async def start_pr_check(db: AsyncSession, installation_id: int, github_repo_id: int, ref: dict) -> str:
    """Queue a PR scan and its check run for every matching repository (normally one)."""
    if not (ref["number"] and ref["head_sha"] and len(ref["head_sha"]) == 40):
        return "ignored: no head commit"
    repo = await db.scalar(
        select(Repo)
        .where(
            Repo.github_repo_id == github_repo_id,
            Repo.github_installation_id == installation_id,
            Repo.is_active.is_(True),
            Repo.pr_checks != "off",
        )
        # Two workspaces can only both match if both were switched on by people
        # with write access; the first one to switch it on owns the check.
        .order_by(Repo.created_at)
        .limit(1)
    )
    if repo is None:
        return "ignored: PR checks not on for this repository"

    user_id = repo.pr_checks_by
    member = user_id and await db.scalar(
        select(WorkspaceMember.user_id).where(
            WorkspaceMember.workspace_id == repo.workspace_id, WorkspaceMember.user_id == user_id,
        )
    )
    if not member:
        repo.pr_checks = "off"
        repo.pr_checks_by = None
        await db.commit()
        logger.warning("PR checks switched off: their member left", repo_id=repo.id)
        return "PR checks off: member left"

    base_ref = _safe_branch(ref["base_ref"]) or repo.default_branch
    head_ref = _safe_branch(ref["head_ref"])

    # A new push makes the previous check of the same PR pointless.
    from app.services.scan_service import fail_stale_jobs
    await fail_stale_jobs(db, repo.workspace_id)
    older = (await db.execute(
        select(ScanJob).where(
            ScanJob.repo_id == repo.id,
            ScanJob.pr_number == ref["number"],
            ScanJob.status.in_((ScanStatus.QUEUED, ScanStatus.RUNNING)),
        )
    )).scalars().all()
    now = datetime.now(UTC)
    for job in older:
        job.status = ScanStatus.CANCELLED
        job.finished_at = now
        job.error_message = "A newer commit was pushed to the pull request."

    active = await db.scalar(
        select(func.count(ScanJob.id))
        .join(Repo, Repo.id == ScanJob.repo_id)
        .where(
            Repo.workspace_id == repo.workspace_id,
            ScanJob.pr_number.is_not(None),
            ScanJob.status.in_((ScanStatus.QUEUED, ScanStatus.RUNNING)),
        )
    )
    busy = (active or 0) >= settings.max_pr_checks_per_workspace

    job = ScanJob(
        id=new_uuid(), repo_id=repo.id, triggered_by=user_id,
        status=ScanStatus.FAILED if busy else ScanStatus.QUEUED, mode="pr",
        branch=head_ref, base_ref=base_ref,
        pr_number=ref["number"], head_sha=ref["head_sha"], installation_id=installation_id,
        check_state="open",
    )
    if busy:
        job.finished_at = now
        job.error_message = (
            f"{settings.max_pr_checks_per_workspace} pull request checks were already running "
            "in this workspace. Re-run the check on GitHub once they finish."
        )
    db.add(job)
    activity_service.record(
        db, repo.workspace_id, "scan.started", system="GitHub pull request",
        target_type="repo", target_id=repo.id, target_name=repo.full_name,
        details={"mode": "pr", "branch": head_ref, "base": base_ref,
                 "pr_number": ref["number"], "scan_id": job.id},
    )
    await db.commit()

    # The check run shows on the PR right away, before a worker picks the scan up.
    try:
        async with GitHubApp() as app:
            job.check_run_id = await app.create_check_run(
                installation_id, repo.owner, repo.name, {
                    "name": CHECK_NAME, "head_sha": job.head_sha, "status": "queued",
                    "external_id": job.id, "details_url": scan_url(job),
                },
            )
        await db.commit()
    except Exception as e:  # noqa: BLE001 - the scan is still worth running
        logger.warning("Could not create check run", job_id=job.id, error=str(e))
        job.check_state = None
        await db.commit()

    for old in older:
        await sync_check_run(db, old, repo)
    if busy:
        await sync_check_run(db, job, repo)
        return "PR check skipped: workspace busy"

    try:
        from app.workers.queue import enqueue_scan
        await enqueue_scan(job.id)
    except Exception as e:  # noqa: BLE001
        logger.error("Failed to enqueue PR check", job_id=job.id, error=str(e))
        job.status = ScanStatus.FAILED
        job.finished_at = datetime.now(UTC)
        job.error_message = "The scan could not be queued. Re-run the check on GitHub."
        await db.commit()
        await sync_check_run(db, job, repo)
        return "PR check failed to queue"
    logger.info("PR check queued", job_id=job.id, repo_id=repo.id, pr=ref["number"])
    return f"PR check queued for #{ref['number']}"


# ── Reporting back ─────────────────────────────────────────────────────────


def scan_url(job: ScanJob) -> str:
    return f"{settings.frontend_url.rstrip('/')}/app/scans/{job.id}?tab=findings"


def _fails(severity: str, threshold: str) -> bool:
    return threshold in _RANK and _RANK.get(severity, 0) >= _RANK[threshold]


def _annotation(f: Finding) -> dict:
    level = "failure" if f.severity in ("critical", "high") else (
        "warning" if f.severity == "medium" else "notice"
    )
    start = max(int(f.line_start or 1), 1)
    end = max(int(f.line_end or start), start)
    # Never the evidence: for a secret that is the (masked) value itself, and
    # check runs are readable by everyone who can read the pull request.
    message = (f.description or f.title or "")[:1500]
    if f.remediation:
        message += f"\n\nFix: {f.remediation[:800]}"
    return {
        "path": f.file_path, "start_line": start, "end_line": end,
        "annotation_level": level,
        "title": f"[{f.severity}] {f.title}"[:255],
        "message": message or f.title,
    }


def build_check_result(job: ScanJob, findings: list[Finding], threshold: str) -> dict:
    """The completed check run body for a finished scan."""
    url = scan_url(job)
    if job.status == ScanStatus.CANCELLED:
        return {
            "conclusion": "cancelled",
            "output": {"title": "Scan cancelled", "summary": job.error_message or "The scan was cancelled."},
        }
    if job.status != ScanStatus.SUCCEEDED:
        return {
            # Neutral, not failure: Vemirix being unable to scan says nothing
            # about the code, and must not block a merge on its own.
            "conclusion": "neutral",
            "output": {
                "title": "Vemirix could not finish the scan",
                "summary": f"{job.error_message or 'The scan failed.'}\n\n[Open in Vemirix]({url})",
            },
        }

    active = [f for f in findings if not f.suppressed]
    active.sort(key=lambda f: -_RANK.get(f.severity, 0))
    failing = [f for f in active if _fails(f.severity, threshold)]
    counts = {s: sum(1 for f in active if f.severity == s) for s in _RANK}
    if failing:
        conclusion, title = "failure", (
            f"{len(failing)} new {'issue' if len(failing) == 1 else 'issues'} at {threshold} or worse"
        )
    elif active:
        conclusion = "neutral" if threshold == "report" else "success"
        title = f"{len(active)} new {'finding' if len(active) == 1 else 'findings'}, none blocking"
    else:
        conclusion, title = "success", "No new security issues"

    rows = " | ".join(f"{s.capitalize()}: {counts[s]}" for s in ("critical", "high", "medium", "low", "info"))
    rule = (
        "This check never fails (report only)." if threshold == "report"
        else f"Fails on new findings at **{threshold}** or worse."
    )
    lines = [
        f"Vemirix scanned this pull request against `{job.base_ref}` and reports only what it adds.",
        "", rows, "", rule, "",
    ]
    for f in active[:20]:
        where = f" `{f.file_path}:{f.line_start}`" if f.file_path and f.line_start else (
            f" `{f.file_path}`" if f.file_path else ""
        )
        lines.append(f"- **{f.severity}** {f.title}{where}")
    if len(active) > 20:
        lines.append(f"- and {len(active) - 20} more")
    lines += ["", f"[Open the full results in Vemirix]({url})"]

    annotated = [f for f in active if f.file_path and f.line_start and not f.commit_sha]
    output = {
        "title": title,
        "summary": "\n".join(lines)[:60000],
        "annotations": [_annotation(f) for f in annotated[:MAX_ANNOTATIONS]],
    }
    if len(annotated) > MAX_ANNOTATIONS:
        output["text"] = f"Showing {MAX_ANNOTATIONS} of {len(annotated)} annotations."
    return {"conclusion": conclusion, "output": output}


async def sync_check_run(db: AsyncSession, job: ScanJob, repo: Repo | None = None) -> None:
    """Bring the job's check run in line with the job. Never raises."""
    if not (job.check_run_id and job.installation_id and job.check_state == "open"):
        return
    try:
        repo = repo or await db.get(Repo, job.repo_id)
        async with GitHubApp() as app:
            if job.status == ScanStatus.QUEUED:
                return
            if job.status == ScanStatus.RUNNING:
                await app.update_check_run(
                    job.installation_id, repo.owner, repo.name, job.check_run_id,
                    {"status": "in_progress", "started_at": _iso(job.started_at)},
                )
                return
            findings = []
            if job.status == ScanStatus.SUCCEEDED:
                findings = (await db.execute(
                    select(Finding).where(Finding.scan_job_id == job.id)
                )).scalars().all()
            body = build_check_result(job, list(findings), repo.pr_checks)
            body.update({"status": "completed", "completed_at": _iso(job.finished_at or datetime.now(UTC))})
            await app.update_check_run(job.installation_id, repo.owner, repo.name, job.check_run_id, body)
        job.check_state = "closed"
        await db.commit()
        logger.info("Check run completed", job_id=job.id, conclusion=body["conclusion"])
    except Exception as e:  # noqa: BLE001 - reporting back must never break a scan
        logger.warning("Check run update failed", job_id=job.id, error=str(e))


def _iso(at: datetime | None) -> str:
    at = at or datetime.now(UTC)
    if at.tzinfo is None:
        at = at.replace(tzinfo=UTC)
    return at.isoformat().replace("+00:00", "Z")


async def close_finished_checks(db: AsyncSession) -> int:
    """Complete check runs left open by scans that ended without a worker to report them.

    A user cancelling in the app, a reaped stale scan, a worker that died: each
    ends the job without posting the result, and an open check run blocks a
    PR that requires it. Runs from the worker cron.
    """
    if not settings.github_app_enabled:
        return 0
    jobs = (await db.execute(
        select(ScanJob)
        .where(
            ScanJob.check_state == "open",
            ScanJob.status.in_((ScanStatus.SUCCEEDED, ScanStatus.FAILED, ScanStatus.CANCELLED)),
        )
        .options(selectinload(ScanJob.repo))
        .limit(100)
    )).scalars().all()
    for job in jobs:
        await sync_check_run(db, job, job.repo)
    return len(jobs)
