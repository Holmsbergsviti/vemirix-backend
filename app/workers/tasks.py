"""
Worker tasks.

Purpose:
- run_scan: the main scan pipeline task executed by ARQ workers.
  clone → secrets/deps/sast → normalize → AI engine → store findings → generate PDF → update job.
"""
from __future__ import annotations

import asyncio
import base64
import json
import shutil
import subprocess
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import selectinload

from app.ai.engine import AIEngine
from app.core.config import settings
from app.core.logging import get_logger
from app.core.modes import get_mode
from app.core.plans import get_budget
from app.db.base import new_uuid
from app.db.session import AsyncSessionLocal
from app.models.finding import Finding
from app.models.repo import Repo
from app.models.scan_architecture import ScanArchitecture
from app.models.scan_job import ScanJob, ScanStatus
from app.scanners.architecture import ArchitectureScanner, pin_index
from app.scanners.base import IgnoreRules, tool_env
from app.scanners.history import GitHistorySecretsScanner
from app.scanners.normalize import CanonicalFinding, normalize
from app.scanners.python.deps import DepsScanner
from app.scanners.python.sast import SASTScanner
from app.scanners.python.secrets import SecretsScanner, live_digests
from app.services.ai_usage_service import record_usage
from app.services.pr_check_service import sync_check_run
from app.services.report_service import build_report_context, get_scan_with_findings, render_pdf
from app.services.storage_service import is_s3_backend, upload_pdf
from app.services.tracking_service import reopen_seen
from app.services.webhook_service import notify_scan_finished

logger = get_logger(__name__)


def _file_scanner_classes(mode) -> list:
    """The checkout scanners a mode runs, in order."""
    classes = [SecretsScanner, DepsScanner]
    if mode.sast:
        classes.append(SASTScanner)
    # ArchLens runs in every mode: every scan has an architecture map, with
    # its logic findings and everything else pinned onto it.
    classes.append(ArchitectureScanner)
    return classes


def _run_scanners(
    scanner_classes: list, clone_dir: Path, ignore, ran: dict | None = None,
) -> list:
    """
    Run each scanner over a checkout, skipping any that fail. `ran`, when
    given, receives each scanner instance by name (the architecture scanner
    keeps its model there).
    """
    raw: list = []
    for scanner_cls in scanner_classes:
        try:
            scanner = scanner_cls(clone_dir, ignore=ignore)
            if ran is not None:
                ran[scanner_cls.name] = scanner
            raw.extend(scanner.scan())
            logger.info("Scanner complete", scanner=scanner_cls.name, count=len(raw))
        except Exception as e:
            logger.warning("Scanner failed", scanner=scanner_cls.name, error=str(e))
    return raw


async def _base_fingerprints(
    clone_url: str, base_ref: str, scanner_classes: list, token: str | None = None
) -> set[str]:
    """
    Fingerprints of the findings already present on `base_ref`.

    A pr-mode scan reports only what a branch introduces, so the base branch is
    cloned and scanned with the same scanners, and its findings are subtracted
    from the branch's. Fails open: if the base cannot be cloned, an empty set is
    returned and every finding on the branch is treated as new, which over-reports
    rather than hiding a real problem.
    """
    base_dir = Path(tempfile.mkdtemp(prefix="vemirix-base-", dir=settings.clone_base_dir))
    try:
        try:
            await _clone_repo(clone_url, base_dir, depth=1, branch=base_ref, token=token)
        except Exception as e:
            logger.warning(
                "PR base clone failed; reporting all branch findings as new",
                base_ref=base_ref, error=str(e),
            )
            return set()
        ignore = IgnoreRules.for_repo(base_dir)
        raw = _run_scanners(scanner_classes, base_dir, ignore)
        return {cf.fingerprint for cf in normalize(raw)}
    finally:
        shutil.rmtree(base_dir, ignore_errors=True)


# A clone that has not finished in this long is not going to. Without a bound a
# stalled transfer holds a worker slot until the job timeout kills the whole scan.
CLONE_TIMEOUT_SECONDS = 300


def _git_env(token: str | None) -> dict[str, str]:
    """
    The environment for a git subprocess: never prompts, and authenticates to
    GitHub with `token` through an HTTP header.

    The header is set with GIT_CONFIG_* variables (git 2.31+) so the token is in
    neither the argv nor the cloned repository's .git/config, and is scoped to
    https://github.com/ so a redirect elsewhere does not carry it.
    """
    # Never the worker's full environment: see `tool_env`.
    env = tool_env(GIT_TERMINAL_PROMPT="0")
    if token:
        basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
        env.update({
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "http.https://github.com/.extraheader",
            "GIT_CONFIG_VALUE_0": f"AUTHORIZATION: basic {basic}",
        })
    return env


def _redact(text: str, token: str | None) -> str:
    """Remove the token, raw or base64-encoded, from text that may be stored or shown."""
    if not token:
        return text
    basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
    return text.replace(token, "***").replace(basic, "***")


async def _git(args: list[str], token: str | None, what: str) -> None:
    proc = await asyncio.create_subprocess_exec(
        "git", *args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=_git_env(token),
    )
    try:
        _, stderr = await asyncio.wait_for(proc.communicate(), timeout=CLONE_TIMEOUT_SECONDS)
    except TimeoutError:
        proc.kill()
        await proc.wait()
        raise RuntimeError(f"git {what} did not finish within {CLONE_TIMEOUT_SECONDS} seconds.") from None
    if proc.returncode != 0:
        message = _redact(stderr.decode(errors="replace"), token)
        raise RuntimeError(f"git {what} failed: {message[:500]}")


async def _fetch_pull_request(
    clone_url: str, target_dir: Path, pr_number: int, head_sha: str | None, token: str | None,
) -> str:
    """
    Check out a pull request's head commit and return its hash.

    A PR's branch may live in a fork, so it is not a branch of this repository
    and `git clone --branch` cannot reach it. GitHub serves every PR head as
    `refs/pull/<n>/head` on the base repository, and lets a client fetch any
    reachable commit by hash, so the exact commit the check run is attached to
    is fetched first and the PR ref is the fallback.
    """
    await _git(["init", "--quiet", str(target_dir)], None, "init")
    refs = ([head_sha] if head_sha else []) + [f"refs/pull/{int(pr_number)}/head"]
    last: Exception | None = None
    for ref in refs:
        try:
            await _git(
                ["-C", str(target_dir), "fetch", "--depth=1", "--no-tags", "--", clone_url, ref],
                token, "fetch",
            )
            break
        except RuntimeError as e:
            last = e
    else:
        raise last or RuntimeError("git fetch failed")
    await _git(["-C", str(target_dir), "checkout", "--quiet", "--detach", "FETCH_HEAD"], None, "checkout")
    proc = await asyncio.create_subprocess_exec(
        "git", "-C", str(target_dir), "rev-parse", "HEAD",
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    stdout, _ = await proc.communicate()
    return stdout.decode().strip()


async def _clone_repo(
    clone_url: str,
    target_dir: Path,
    depth: int = 1,
    branch: str | None = None,
    token: str | None = None,
) -> str:
    """
    Clone the repo (at `branch`, or its default branch) and return the HEAD commit hash.

    `depth` is how many commits of history to fetch: the git-history secrets
    scan reads exactly that window, so the plan's history budget is also what
    bounds clone bandwidth and disk.
    """
    # The branch name was validated when the job was created; `--` still keeps
    # the URL and directory from ever being read as options.
    branch_args = [f"--branch={branch}"] if branch else []
    proc = await asyncio.create_subprocess_exec(
        "git", "clone", f"--depth={max(depth, 1)}", "--single-branch", "--no-tags",
        *branch_args, "--", clone_url, str(target_dir),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=_git_env(token),
    )
    try:
        _, stderr = await asyncio.wait_for(proc.communicate(), timeout=CLONE_TIMEOUT_SECONDS)
    except TimeoutError:
        proc.kill()
        await proc.wait()
        raise RuntimeError(
            f"git clone did not finish within {CLONE_TIMEOUT_SECONDS} seconds."
        ) from None
    if proc.returncode != 0:
        message = _redact(stderr.decode(errors="replace"), token)
        raise RuntimeError(f"git clone failed: {message[:500]}")

    # Get commit hash
    proc2 = await asyncio.create_subprocess_exec(
        "git", "-C", str(target_dir), "rev-parse", "HEAD",
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    stdout, _ = await proc2.communicate()
    return stdout.decode().strip()


async def _scan_deployment(db, repo: Repo) -> list:
    """
    Passively inspect the site this repository is running on.

    Returns findings, or an explanatory one when the check could not be made.
    Silence would be wrong either way: a user who configured a deployment URL
    and sees no web findings should be able to tell "nothing wrong" from
    "never looked".
    """
    if not repo.deployed_url:
        return []

    from app.scanners.base import RawFinding
    from app.scanners.web.passive import run_passive_scan
    from app.services.web import safe_http
    from app.services.web.ownership import DomainNotVerifiedError, require_verified

    hostname = repo.deployed_url.replace("https://", "").replace("http://", "").split("/")[0]

    # Ownership is required before any traffic, unless the operator has turned
    # on the testing escape hatch. safe_http still bounds where that traffic can
    # go regardless (public host, ports 80/443).
    if not settings.live_scans_skip_verification:
        try:
            await require_verified(db, repo.workspace_id, hostname)
        except DomainNotVerifiedError as exc:
            logger.warning("Deployment scan skipped", hostname=hostname, reason=str(exc))
            return [RawFinding(
                scanner="web", severity="info", category="other",
                title=f"The deployment at {hostname} was not checked",
                description=(
                    f"This repository is configured as deployed at {hostname}, but Vemirix "
                    f"did not send it any traffic: {exc}\n\n"
                    "Ownership verification expires, and is required before every scan. "
                    "Nothing about the running site was examined."
                ),
                remediation=f"Re-verify {hostname} under the workspace's domains, then rescan.",
                extra={"confidence": "high"},
            )]

    import httpx

    async with httpx.AsyncClient(
        timeout=safe_http.DEFAULT_TIMEOUT, follow_redirects=False
    ) as client:
        async def fetch(url: str):
            return await safe_http.fetch(url, client=client)

        result = await run_passive_scan(hostname, fetch)

    logger.info(
        "Deployment scanned", hostname=hostname,
        findings=len(result.findings), requests=result.requests_made,
    )
    for note in result.notes:
        logger.info("Deployment scan note", hostname=hostname, note=note)
    return result.findings


async def _scan_active(db, repo: Repo, job: ScanJob) -> list:
    """
    Actively probe the running deployment (DAST).

    This sends the site real requests, so it runs under three locks, checked
    here before a single request leaves:

    1. The kill switch (`settings.live_scans_enabled`). Off by default.
    2. The repository must have a deployment URL to probe.
    3. Domain ownership must still be verified for that host.

    Each lock that stops the scan returns an explanatory info finding rather
    than silence: a user who asked for a live scan and got no web findings
    should be able to tell "nothing wrong" from "never looked". Every request
    that is sent is written to the audit log (`web_scan_requests`).
    """
    from app.models.web_scan_request import WebScanRequest
    from app.scanners.base import RawFinding
    from app.scanners.web.active import run_active_scan
    from app.services.web import safe_http
    from app.services.web.ownership import DomainNotVerifiedError, require_verified

    def _skipped(title: str, body: str, remediation: str) -> list:
        return [RawFinding(
            scanner="web", severity="info", category="other",
            title=title, description=body, remediation=remediation,
            extra={"confidence": "high"},
        )]

    if not settings.live_scans_enabled:
        return _skipped(
            "The live scan did not run",
            "Live (active) scanning is turned off on this server, so the running "
            "site was not probed. Only passive and code checks ran.",
            "Enable live scans on the server (LIVE_SCANS_ENABLED), then rescan.",
        )

    if not repo.deployed_url:
        return _skipped(
            "There was nothing to probe",
            "Live mode probes a running deployment, but this repository has no "
            "deployment URL configured.",
            "Set the repository's deployment URL, then run a live scan.",
        )

    hostname = repo.deployed_url.replace("https://", "").replace("http://", "").split("/")[0]

    # Verified ownership is required before active traffic, unless the operator
    # has turned on the testing escape hatch. safe_http still bounds the target
    # (public host, ports 80/443) either way.
    if not settings.live_scans_skip_verification:
        try:
            await require_verified(db, repo.workspace_id, hostname)
        except DomainNotVerifiedError as exc:
            logger.warning("Active scan skipped", hostname=hostname, reason=str(exc))
            return _skipped(
                f"The deployment at {hostname} was not probed",
                f"A live scan sends real traffic, so it only runs against a domain "
                f"whose ownership is verified: {exc}",
                f"Re-verify {hostname} under the workspace's domains, then rescan.",
            )

    import httpx

    audited: list = []
    async with httpx.AsyncClient(
        timeout=safe_http.DEFAULT_TIMEOUT, follow_redirects=False
    ) as client:
        async def fetch(url: str, method: str = "GET"):
            return await safe_http.fetch(url, client=client, method=method)

        result = await run_active_scan(hostname, fetch)
        audited = result.requests

    # One audit row per request actually sent, whatever its outcome.
    for req in audited:
        db.add(WebScanRequest(
            id=new_uuid(),
            scan_job_id=job.id,
            workspace_id=repo.workspace_id,
            host=hostname,
            method=req.method,
            path=req.path,
            status_code=req.status_code,
        ))

    logger.info(
        "Deployment actively scanned", hostname=hostname,
        findings=len(result.findings), requests=len(audited),
    )
    for note in result.notes:
        logger.info("Active scan note", hostname=hostname, note=note)
    return result.findings


async def _mark_failed(db, job: ScanJob, message: str) -> None:
    """Record a failure, unless the scan was cancelled: that is the outcome to keep."""
    try:
        await db.rollback()
        await db.refresh(job, ["status"])
        if job.status == ScanStatus.CANCELLED:
            return
        job.status = ScanStatus.FAILED
        job.finished_at = datetime.now(UTC)
        job.error_message = message[:1000]
        await db.commit()
    except Exception as e:  # noqa: BLE001 -- the stale-scan reaper is the backstop
        logger.error("Could not record scan failure", job_id=job.id, error=str(e))


async def _was_cancelled(db, job: ScanJob) -> bool:
    """
    True if someone cancelled the scan since it started.

    Cancelling only flips the row's status; nothing interrupts the worker. So
    the pipeline asks at each stage boundary, and stops rather than finishing
    the work and overwriting "cancelled" with a result nobody wants.
    """
    await db.refresh(job, ["status"])
    return job.status == ScanStatus.CANCELLED


async def run_scan(ctx: dict, scan_job_id: str) -> None:
    """Main scan pipeline. Executed by the ARQ worker."""
    async with AsyncSessionLocal() as db:
        job = await db.scalar(
            select(ScanJob)
            .where(ScanJob.id == scan_job_id)
            .options(selectinload(ScanJob.repo))
        )
        if not job:
            logger.error("Scan job not found", job_id=scan_job_id)
            return
        if job.status == ScanStatus.CANCELLED:
            logger.info("Scan was cancelled before start", job_id=scan_job_id)
            return

        repo: Repo = job.repo
        job.status = ScanStatus.RUNNING
        job.started_at = datetime.now(UTC)
        await db.commit()
        # PR checks: the check run on GitHub goes from queued to in progress.
        await sync_check_run(db, job, repo)

        clone_dir: Path | None = None
        access_token: str | None = None
        try:
            if job.installation_id:
                # A pull request check clones with the GitHub App's own token
                # for the installation that sent the webhook.
                from app.services.github_app import GitHubApp
                async with GitHubApp() as gh_app:
                    access_token = await gh_app.installation_token(job.installation_id)
            else:
                # Any member's GitHub token, renewed first if it has expired.
                from app.services.github_tokens import workspace_token
                access_token = await workspace_token(db, repo.workspace_id)

            if not access_token:
                raise RuntimeError(
                    "No workspace member has a working GitHub connection. "
                    "Sign in with GitHub again to reconnect it."
                )

            from app.services.github_service import GitHubService
            clone_url = GitHubService.clone_url(repo.owner, repo.name)

            # Workspace.plan does not exist yet; see create_scan_job.
            budget = get_budget(settings.default_plan)
            # The mode picks which stages run; the budget caps each of them.
            mode = get_mode(job.mode)
            history_depth = budget.max_history_commits if mode.history else 1

            # Clone to sandbox
            clone_dir = Path(tempfile.mkdtemp(prefix="vemirix-", dir=settings.clone_base_dir))
            if job.pr_number:
                commit_hash = await _fetch_pull_request(
                    clone_url, clone_dir, job.pr_number, job.head_sha, token=access_token,
                )
            else:
                commit_hash = await _clone_repo(
                    clone_url, clone_dir, depth=history_depth, branch=job.branch, token=access_token,
                )
            job.commit_hash = commit_hash
            await db.commit()
            logger.info("Repo cloned", job_id=scan_job_id, commit=commit_hash)
            if await _was_cancelled(db, job):
                logger.info("Scan cancelled", job_id=scan_job_id, stage="clone")
                return

            # Run all scanners. The repository's .vemirixignore (plus the
            # built-in defaults) is read once and handed to each scanner, so
            # every scanner honours exactly the same exclusions.
            ignore = IgnoreRules.for_repo(clone_dir)
            scanners = _file_scanner_classes(mode)
            ran: dict = {}
            raw_findings = _run_scanners(scanners, clone_dir, ignore, ran=ran)
            arch = ran.get(ArchitectureScanner.name)
            arch_model = arch.model if arch is not None else None

            # Credentials removed from the code but still in old commits. The
            # tree scan's results say which values are still present, so those
            # are reported once, where they are now, not again from history.
            if mode.history:
                try:
                    live = live_digests(raw_findings)
                    history = GitHistorySecretsScanner(
                        clone_dir, ignore=ignore,
                        max_commits=budget.max_history_commits,
                        timeout_seconds=budget.max_scanner_seconds,
                        live_digests=live,
                    )
                    raw_findings.extend(history.scan())
                    logger.info("Scanner complete", scanner=history.name, count=len(raw_findings))
                except Exception as e:
                    logger.warning("Scanner failed", scanner="secrets_history", error=str(e))

            # The running deployment, if this repository has one and the
            # hostname is still verified. Re-checked here rather than trusted
            # from when it was configured: domains change hands.
            if mode.deployment:
                raw_findings.extend(await _scan_deployment(db, repo))

            # Live mode only: actively probe the running site (DAST). Gated by
            # the kill switch and domain ownership, both re-checked inside.
            if mode.active_web:
                raw_findings.extend(await _scan_active(db, repo, job))

            # Normalize
            canonical: list[CanonicalFinding] = normalize(raw_findings)
            logger.info("Findings normalized", count=len(canonical))

            # pr mode: keep only the findings this branch introduces against its
            # base. The base branch is scanned the same way and its findings are
            # subtracted by fingerprint.
            if mode.diff_only and job.base_ref:
                base_fps = await _base_fingerprints(
                    clone_url, job.base_ref, scanners, token=access_token,
                )
                before = len(canonical)
                canonical = [cf for cf in canonical if cf.fingerprint not in base_fps]
                logger.info(
                    "PR diff applied", base_ref=job.base_ref,
                    kept=len(canonical), dropped=before - len(canonical),
                )

            # Findings someone dismissed for this repository stay dismissed:
            # out of the score, and not sent to the triage agent.
            from app.services.suppression_service import apply_to_findings
            dismissed = await apply_to_findings(db, repo, canonical)
            if dismissed:
                logger.info("Dismissals applied", job_id=scan_job_id, count=dismissed)

            # The AI stage is the slow, paid one: do not start it for nobody.
            if await _was_cancelled(db, job):
                logger.info("Scan cancelled", job_id=scan_job_id, stage="scanners")
                return

            # AI reasoning
            engine = AIEngine()
            # The triage agent reads the checkout, so this runs before cleanup.
            analysis = await engine.run(
                canonical, repo_name=repo.full_name, repo_path=clone_dir, ignore=ignore,
                use_ai=mode.ai, architecture=arch_model,
            )

            if await _was_cancelled(db, job):
                logger.info("Scan cancelled", job_id=scan_job_id, stage="ai")
                return

            # The architecture map, and where each finding sits on it.
            pin = pin_index(arch_model)
            if arch_model:
                db.add(ScanArchitecture(
                    scan_job_id=job.id,
                    archlens_version=str((arch_model.get("meta") or {}).get("version") or "")[:50] or None,
                    model=json.dumps(arch_model),
                ))

            # Store findings in DB: all of them, including ones triage
            # dismissed, which stay visible with the agent's reason.
            for cf in analysis.findings:
                expl = analysis.explanations.get(cf.fingerprint)
                finding = Finding(
                    id=new_uuid(),
                    scan_job_id=job.id,
                    category=cf.category,
                    severity=cf.severity,
                    confidence=cf.confidence,
                    title=cf.title,
                    description=cf.description,
                    file_path=cf.file_path,
                    line_start=cf.line_start,
                    line_end=cf.line_end,
                    evidence=cf.evidence,
                    remediation=cf.remediation,
                    cve_id=cf.cve_id,
                    cvss_score=cf.cvss_score,
                    fingerprint=cf.fingerprint,
                    commit_sha=cf.commit_sha,
                    suppressed=cf.suppressed,
                    suppressed_reason=cf.suppressed_reason,
                    agent_verdict=cf.agent_verdict,
                    agent_rationale=cf.agent_rationale,
                    agent_reported=cf.agent_reported,
                    ai_explanation=expl.why_it_matters if expl else None,
                    ai_fix_step=expl.developer_context if expl else None,
                    arch_node_id=pin(cf.file_path, cf.line_start),
                )
                db.add(finding)

            # Record AI usage
            for u in analysis.usage:
                await record_usage(
                    db=db,
                    workspace_id=repo.workspace_id,
                    task_name=u.task_name,
                    provider=u.provider,
                    model_profile=u.model_profile,
                    model_name=u.model_profile,
                    prompt_tokens=u.prompt_tokens,
                    completion_tokens=u.completion_tokens,
                    scan_job_id=job.id,
                )

            # Update job with results
            bd = analysis.breakdown
            job.risk_score = bd.score
            job.score_version = bd.score_version
            job.findings_count = len(analysis.active_findings)
            job.critical_count = bd.critical_count
            job.high_count = bd.high_count
            job.medium_count = bd.medium_count
            job.low_count = bd.low_count
            job.info_count = bd.info_count
            if analysis.executive_summary:
                job.executive_summary = analysis.executive_summary.model_dump_json()
            if analysis.fix_plan:
                job.fix_plan = analysis.fix_plan.model_dump_json()
            await db.commit()

            # Reports are rendered by the API when someone asks for one, from
            # the scan and findings that were just written. Rendering here only
            # makes sense when there is object storage to put the result in:
            # with local storage the file lands on this worker's disk, which
            # the API -- a separate service -- cannot read. That is what made
            # every report download fail. See app/services/report_service.py.
            if is_s3_backend():
                try:
                    full_job = await get_scan_with_findings(db, job.id)
                    context = build_report_context(full_job, arch_model)
                    pdf_bytes = render_pdf(context)
                    storage_key = await upload_pdf(job.id, pdf_bytes)
                    job.pdf_path = storage_key
                    logger.info("PDF stored", key=storage_key)
                except Exception as e:
                    # Still non-fatal: the scan succeeded, and the API can
                    # render the report on demand without this copy.
                    logger.error("PDF upload failed", job_id=scan_job_id, error=str(e))

            if await _was_cancelled(db, job):
                return
            job.status = ScanStatus.SUCCEEDED
            job.finished_at = datetime.now(UTC)
            await db.commit()
            logger.info("Scan completed", job_id=scan_job_id, risk_score=job.risk_score)
            # A finding someone marked fixed that this scan still reports goes
            # back to open. Bookkeeping only: never fails the scan.
            try:
                if await reopen_seen(db, job, repo.default_branch):
                    await db.commit()
            except Exception as e:
                await db.rollback()
                logger.error("Reopening fixed findings failed", job_id=scan_job_id, error=str(e))
            # Tell the team about new critical / high findings. Never raises.
            # A PR check reports on the pull request itself instead.
            if not job.pr_number:
                await notify_scan_finished(db, job)

        except asyncio.CancelledError:
            # ARQ cancels the task when the job timeout passes. CancelledError
            # is not an Exception, so before this branch a timed-out scan was
            # left "running" forever -- and a running scan blocks every new
            # scan of its repository.
            logger.error("Scan timed out", job_id=scan_job_id)
            await asyncio.shield(_mark_failed(
                db, job, "The scan ran past the time limit and was stopped."
            ))
            raise
        except Exception as e:
            message = _redact(str(e), access_token)
            logger.error("Scan failed", job_id=scan_job_id, error=message)
            await _mark_failed(db, job, message)
        finally:
            if clone_dir and clone_dir.exists():
                shutil.rmtree(clone_dir, ignore_errors=True)
            # Post the result on the pull request, whatever the outcome. Never
            # raises; a check left open is closed by the worker cron.
            if job.pr_number:
                try:
                    await asyncio.shield(sync_check_run(db, job, repo))
                except Exception as e:  # noqa: BLE001
                    logger.warning("Check run not updated", job_id=scan_job_id, error=str(e))
