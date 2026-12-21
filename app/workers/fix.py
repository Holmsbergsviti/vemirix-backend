"""
Worker task behind "Fix with AI".

clone the branch -> scan it (is the finding still there?) -> fix agent edits
the checkout -> scan again (gone, and nothing new?) -> pull request.

The GitHub write token stays in this module: the agent only ever has files.
No code from the repository is run.
"""
from __future__ import annotations

import asyncio
import re
import shutil
import tempfile
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from app.ai.agent.fix import FixAgent, FixBudget, FixResult
from app.ai.agent.workspace import RepoWorkspace, WorkspaceError
from app.ai.providers.router import get_provider
from app.core.config import settings
from app.core.logging import get_logger
from app.db.session import AsyncSessionLocal
from app.models.finding import Finding
from app.models.fix_attempt import FixAttempt, FixStatus, FixVerification
from app.models.repo import Repo
from app.models.scan_job import ScanJob
from app.scanners.architecture import ArchitectureScanner
from app.scanners.base import IgnoreRules
from app.scanners.normalize import CanonicalFinding, mask_source, normalize
from app.scanners.python.sast import SASTScanner
from app.scanners.python.secrets import SecretsScanner
from app.services.ai_usage_service import record_usage
from app.services.fix_service import FIX_TIMEOUT_SECONDS
from app.services.github_app import AppPermissionError, GitHubApp
from app.services.github_service import GitHubService
from app.workers.tasks import _clone_repo, _redact

logger = get_logger(__name__)

# Dependencies are left out: the agent may not touch lockfiles, and it would
# mean asking OSV about every package twice.
_SCANNERS = (SecretsScanner, SASTScanner, ArchitectureScanner)
MAX_SUMMARY = 2000
MAX_DIFF = 100_000


class FixError(Exception):
    """No pull request, for a reason written for the user."""


# ── Checking ───────────────────────────────────────────────────────────────


def _key(f: CanonicalFinding) -> tuple[str, str, str]:
    # Not the fingerprint: it holds the line number, which any edit above moves.
    return f.category, f.title, f.file_path or ""


def _scan(clone_dir: Path, ignore: IgnoreRules) -> list[CanonicalFinding]:
    """
    Scan the checkout. Unlike a normal scan a failing scanner is fatal here:
    its silence would read as "the finding is gone".
    """
    raw = []
    for cls in _SCANNERS:
        try:
            raw.extend(cls(clone_dir, ignore=ignore).scan())
        except Exception as e:
            raise RuntimeError(f"{cls.name} scanner failed: {e}") from e
    return normalize(raw)


async def _rescan(
    clone_dir: Path, ignore: IgnoreRules, before: list[CanonicalFinding], changed: set[str],
) -> list[CanonicalFinding]:
    """
    Scan the edited checkout, refusing a result that cannot be trusted.

    Bandit and ArchLens return nothing when they time out. An edit cannot
    remove findings of theirs from every file it did not touch, so when that
    happens the scanner did not run.
    """
    # Resolved, because a symlink to an edited file changed with it.
    edited = {(clone_dir / rel).resolve() for rel in changed}

    def by_category(findings: list[CanonicalFinding]) -> Counter:
        return Counter(
            f.category for f in findings if f.file_path and (clone_dir / f.file_path).resolve() not in edited
        )

    expected = by_category(before)
    for _ in range(2):
        after = await asyncio.to_thread(_scan, clone_dir, ignore)
        found = by_category(after)
        if all(found[c] for c in expected):
            return after
    raise RuntimeError("a scanner returned nothing on the edited code")


def _problem(
    target: CanonicalFinding, before: list[CanonicalFinding], after: list[CanonicalFinding],
    checkable: bool,
) -> str | None:
    """What is wrong with the edited code, in words for the model; None when it passes."""
    was, now = Counter(map(_key, before)), Counter(map(_key, after))
    if checkable and now[_key(target)] >= was[_key(target)]:
        lines = ", ".join(str(f.line_start) for f in after if _key(f) == _key(target))
        return f"The scanner still reports this finding in {target.file_path} (line {lines}): {target.title}."
    new = [f for f in after if f.severity != "info" and now[_key(f)] > was[_key(f)]]
    if new:
        listed = "; ".join(f"[{f.severity}] {f.title} at {f.file_path}:{f.line_start}" for f in new[:5])
        return f"Your change introduces new findings: {listed}."
    return None


def _locate(
    finding: Finding, clone_dir: Path, ignore: IgnoreRules, before: list[CanonicalFinding],
    same_commit: bool,
) -> tuple[CanonicalFinding, bool]:
    """
    The finding as it is in the branch now, and whether a scanner can confirm
    it gone. The branch may have moved since the scan.
    """
    target = CanonicalFinding(
        scanner="", category=finding.category, severity=finding.severity, confidence=finding.confidence,
        title=finding.title, description=finding.description, fingerprint=finding.fingerprint,
        file_path=finding.file_path, line_start=finding.line_start, line_end=finding.line_end,
        evidence=finding.evidence, remediation=finding.remediation,
        agent_rationale=finding.agent_rationale, agent_reported=finding.agent_reported,
    )
    near = lambda n: abs(n - (finding.line_start or 1))  # noqa: E731
    if not finding.agent_reported:
        matches = [f for f in before if _key(f) == _key(target) and f.line_start]
        if not matches:
            raise FixError(
                "The scanners no longer report this on the branch: it was probably fixed or moved "
                "since the scan. Scan again to be sure."
            )
        now = min(matches, key=lambda f: near(f.line_start))
        target.line_start, target.line_end = now.line_start, now.line_end
        return target, True

    moved = FixError("This code changed since the scan. Scan again, then ask for the fix.")
    try:
        lines = RepoWorkspace(clone_dir, ignore).lines(finding.file_path)
    except WorkspaceError:
        raise moved from None
    if not same_commit:
        hits = [
            n for n, text in enumerate(lines, 1)
            if finding.evidence and mask_source(text.strip()) == finding.evidence
        ]
        if not hits:
            raise moved
        target.line_start = target.line_end = min(hits, key=near)
    return target, False


# ── The pull request ───────────────────────────────────────────────────────


def _plain(text: str, limit: int) -> str:
    """
    Model or finding text made safe to post as the App. Both can quote the
    repository, so nothing in it may ping people, close issues, load images
    or hide content.
    """
    text = mask_source(text)
    text = re.sub(r"<!--.*?(-->|$)", "", text, flags=re.DOTALL)
    text = re.sub(r"<(?=[\w/!])", "<\u200b", text).replace("![", "[")
    text = re.sub(r"@(?=\w)", "@\u200b", text)
    text = re.sub(r"#(?=\d)", "#\u200b", text)
    return text.strip()[:limit]


def _pr_text(attempt: FixAttempt, target: CanonicalFinding, result: FixResult, verification: str) -> tuple[str, str]:
    name = _plain(" ".join(target.title.split()), 150)
    title = f"Fix: {name}"
    link = f"{settings.frontend_url.rstrip('/')}/app/scans/{attempt.scan_job_id}?tab=findings"
    if verification == FixVerification.VERIFIED:
        checked = "Vemirix scanned the change: the finding is gone and nothing new appeared."
    else:
        checked = (
            "Vemirix scanned the change and nothing new appeared. The finding itself was reported by "
            "the AI triage agent, not a scanner, so check by eye that it is gone."
        )
    body = "\n".join([
        f"Fixes a **{target.severity}** finding in `{(target.file_path or '').replace('`', '')}`: {name}.",
        "",
        "### What changed",
        "",
        _plain(result.summary, MAX_SUMMARY),
        "",
        "### Before you merge",
        "",
        f"- {checked}",
        "- An AI wrote this. Your tests were **not** run by Vemirix; review the diff and let CI pass.",
        "",
        f"[Open the finding in Vemirix]({link})",
    ])
    return title, body


# ── The task ───────────────────────────────────────────────────────────────


async def run_fix(ctx: dict, attempt_id: str) -> None:
    """Write a fix for one finding and open a pull request. Executed by the ARQ worker."""
    async with AsyncSessionLocal() as db:
        attempt = await db.get(FixAttempt, attempt_id)
        # Anything but queued is a redelivery. Running it again could open a
        # second pull request; a dead one is failed by the reaper.
        if attempt is None or attempt.status != FixStatus.QUEUED:
            logger.info("Fix attempt not runnable", attempt_id=attempt_id)
            return
        attempt.status = FixStatus.RUNNING
        attempt.started_at = datetime.now(UTC)
        await db.commit()

        clone_dir = Path(tempfile.mkdtemp(prefix="vemirix-fix-", dir=settings.clone_base_dir))
        secrets: list[str] = []
        try:
            async with asyncio.timeout(FIX_TIMEOUT_SECONDS):
                await _run(db, attempt, clone_dir, secrets)
            attempt.status = FixStatus.SUCCEEDED
        except (FixError, AppPermissionError) as e:
            attempt.status, attempt.error_message = FixStatus.FAILED, str(e)
        except TimeoutError:
            attempt.status = FixStatus.FAILED
            attempt.error_message = "The fix ran past the time limit and was stopped."
        except asyncio.CancelledError:
            attempt.status = FixStatus.FAILED
            attempt.error_message = "The worker was restarted. Try again."
            attempt.finished_at = datetime.now(UTC)
            await asyncio.shield(db.commit())
            raise
        except Exception as e:
            message = str(e)
            for token in secrets:
                message = _redact(message, token)
            logger.error("Fix failed", attempt_id=attempt_id, error=message)
            attempt.status = FixStatus.FAILED
            attempt.error_message = f"The fix could not be finished: {message[:500]}"
        finally:
            shutil.rmtree(clone_dir, ignore_errors=True)
        attempt.finished_at = datetime.now(UTC)
        await db.commit()
        logger.info("Fix attempt finished", attempt_id=attempt_id, status=attempt.status, pr=attempt.pr_number)


async def _run(db, attempt: FixAttempt, clone_dir: Path, secrets: list[str]) -> None:
    repo = await db.get(Repo, attempt.repo_id)
    finding = await db.get(Finding, attempt.finding_id)
    job = await db.get(ScanJob, attempt.scan_job_id)

    async with GitHubApp() as app:
        installation_id = await app.repo_installation(repo.owner, repo.name)
        if installation_id is None:
            raise FixError(f"The Vemirix GitHub App is no longer installed on {repo.full_name}.")
        # First, so a missing permission is reported before any AI is paid for.
        token = await app.write_token(installation_id, repo.github_repo_id)
    secrets.append(token)

    base_sha = await _clone_repo(
        GitHubService.clone_url(repo.owner, repo.name), clone_dir, depth=1,
        branch=attempt.base_branch, token=token,
    )
    ignore = IgnoreRules.for_repo(clone_dir)
    before = await asyncio.to_thread(_scan, clone_dir, ignore)
    target, checkable = _locate(finding, clone_dir, ignore, before, same_commit=base_sha == job.commit_hash)

    async def check(changed: set[str]) -> str | None:
        return _problem(target, before, await _rescan(clone_dir, ignore, before, changed), checkable)

    provider = get_provider()
    profile = settings.ai_fix_model_profile
    agent = FixAgent(provider, profile, FixBudget(max_tokens=settings.ai_fix_max_tokens))
    try:
        result = await agent.run(clone_dir, target, check, ignore=ignore)
    finally:
        # Metered even when the run timed out or a check failed: it was paid for.
        if agent.result.steps:
            await record_usage(
                db=db, workspace_id=repo.workspace_id, task_name="ai_fix", provider=provider.name,
                model_profile=profile, model_name=profile, prompt_tokens=agent.result.prompt_tokens,
                completion_tokens=agent.result.completion_tokens, user_id=attempt.requested_by,
                scan_job_id=attempt.scan_job_id,
            )
            await db.commit()
    if not result.ok:
        raise FixError(result.error or "The AI did not produce a fix.")

    verification = FixVerification.VERIFIED if checkable else FixVerification.PARTIAL
    title, body = _pr_text(attempt, target, result, verification)
    branch = f"vemirix/fix-{attempt.id[:8]}"
    files = {
        rel: ("100755" if (clone_dir / rel).stat().st_mode & 0o100 else "100644", text)
        for rel, text in result.files.items()
    }
    async with GitHubApp() as app:
        number, url = await app.open_fix_pull_request(
            token, repo.owner, repo.name, base=attempt.base_branch, base_sha=base_sha, branch=branch,
            files=files, message=title, title=title, body=body,
        )
    attempt.pr_number, attempt.pr_url, attempt.head_branch = number, url, branch
    attempt.verification = verification
    attempt.summary = mask_source(result.summary)[:MAX_SUMMARY]
    attempt.diff = result.diff[:MAX_DIFF]
