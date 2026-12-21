"""
Tell the team when a scan finds something new.

Purpose:
- A workspace owner or admin sets one webhook URL (Slack, Discord, or any HTTPS
  endpoint). When a scan finishes with NEW critical or high findings -- ones the
  previous scan of that branch did not have -- Vemirix posts a short summary.
- Requests are signed (HMAC-SHA256 of the body, `X-Vemirix-Signature`) so the
  receiver can check they are ours.

Safety:
- The URL is user-supplied, so every request goes through `safe_http` (public
  addresses only, ports 80/443, pinned connection) and redirects are NOT
  followed: a webhook that redirects is a misconfiguration, not a path to follow.
- The signing secret is encrypted at rest and shown once, when it is created.
- The payload never contains evidence, and no secrets: titles, severities and
  locations only.
- A failing webhook never affects a scan; the error is logged and dropped.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import crypto
from app.core.config import settings
from app.core.errors import ForbiddenError, NotFoundError, ValidationError
from app.core.logging import get_logger
from app.models.finding import Finding
from app.models.repo import Repo
from app.models.scan_job import ScanJob, ScanStatus
from app.models.workspace import Workspace, WorkspaceMember
from app.services.web import safe_http

logger = get_logger(__name__)

NOTIFY_SEVERITIES = ("critical", "high")
MAX_LISTED = 8
SIGNATURE_HEADER = "X-Vemirix-Signature"


async def manager_workspace(db: AsyncSession, workspace_id: str, user_id: str) -> Workspace:
    member = await db.scalar(
        select(WorkspaceMember).where(
            WorkspaceMember.workspace_id == workspace_id, WorkspaceMember.user_id == user_id
        )
    )
    ws = await db.scalar(select(Workspace).where(Workspace.id == workspace_id))
    if not member or not ws:
        raise NotFoundError("Workspace not found.")
    if member.role not in ("owner", "admin"):
        raise ForbiddenError("Only owners and admins can manage the webhook.")
    return ws


async def set_webhook(db: AsyncSession, workspace_id: str, url: str, user_id: str) -> tuple[Workspace, str]:
    """Set (or replace) the webhook. Returns the workspace and the NEW signing secret."""
    ws = await manager_workspace(db, workspace_id, user_id)
    try:
        parsed, _ = safe_http.validate_url(url.strip())
    except safe_http.UnsafeTargetError as e:
        raise ValidationError(str(e)) from e
    if parsed.scheme != "https":
        raise ValidationError("A webhook must use https.")
    secret = "whsec_" + secrets.token_urlsafe(32)
    ws.webhook_url = str(parsed)
    ws.webhook_secret = crypto.encrypt(secret)
    logger.info("Webhook set", workspace_id=workspace_id)
    return ws, secret


async def clear_webhook(db: AsyncSession, workspace_id: str, user_id: str) -> None:
    ws = await manager_workspace(db, workspace_id, user_id)
    ws.webhook_url = None
    ws.webhook_secret = None
    logger.info("Webhook removed", workspace_id=workspace_id)


def sign(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def _where(f: Finding) -> str | None:
    if not f.file_path:
        return None
    return f"{f.file_path}:{f.line_start}" if f.line_start else f.file_path


@dataclass
class ScanSummary:
    new: list[Finding]
    first_scan: bool


async def new_findings(db: AsyncSession, job: ScanJob) -> ScanSummary:
    """Open critical/high findings of this scan that the previous scan of the branch lacked."""
    now = (await db.execute(
        select(Finding).where(
            Finding.scan_job_id == job.id,
            Finding.suppressed.is_(False),
            Finding.severity.in_(NOTIFY_SEVERITIES),
        )
    )).scalars().all()
    query = select(ScanJob).where(
        ScanJob.repo_id == job.repo_id,
        ScanJob.status == ScanStatus.SUCCEEDED,
        ScanJob.created_at < job.created_at,
    )
    query = query.where(
        ScanJob.branch.is_(None) if job.branch is None else ScanJob.branch == job.branch,
        ScanJob.pr_number.is_(None),
    )
    previous = await db.scalar(query.order_by(ScanJob.created_at.desc()).limit(1))
    if previous is None:
        return ScanSummary(new=list(now), first_scan=True)
    before = set((await db.execute(
        select(Finding.fingerprint).where(Finding.scan_job_id == previous.id)
    )).scalars().all())
    return ScanSummary(new=[f for f in now if f.fingerprint not in before], first_scan=False)


def build_payload(
    ws: Workspace, repo: Repo, job: ScanJob, summary: ScanSummary, event: str = "scan.finished"
) -> dict:
    crit = sum(1 for f in summary.new if f.severity == "critical")
    high = sum(1 for f in summary.new if f.severity == "high")
    parts = [p for p in (f"{crit} critical" if crit else "", f"{high} high" if high else "") if p]
    headline = (
        f"Vemirix: {' and '.join(parts)} finding{'s' if crit + high != 1 else ''} "
        f"{'in' if summary.first_scan else 'new in'} {repo.full_name}"
    )
    link = f"{settings.frontend_url.rstrip('/')}/app/scans/{job.id}?tab=findings"
    lines = [headline]
    for f in sorted(summary.new, key=lambda x: (x.severity != "critical", x.title))[:MAX_LISTED]:
        lines.append(f"• [{f.severity.upper()}] {f.title}" + (f" ({_where(f)})" if _where(f) else ""))
    if len(summary.new) > MAX_LISTED:
        lines.append(f"…and {len(summary.new) - MAX_LISTED} more")
    lines.append(link)
    text = "\n".join(lines)
    return {
        "event": event,
        # `text` is what Slack reads, `content` what Discord reads.
        "text": text,
        "content": text,
        "workspace": {"id": ws.id, "name": ws.name},
        "repository": repo.full_name,
        "scan": {
            "id": job.id, "branch": job.branch, "risk_score": job.risk_score,
            "critical": job.critical_count, "high": job.high_count, "url": link,
        },
        "new_findings": [
            {"severity": f.severity, "title": f.title, "location": _where(f)}
            for f in summary.new[:50]
        ],
    }


async def deliver(ws: Workspace, payload: dict) -> int:
    """POST the signed payload. Returns the HTTP status; raises on a network or safety failure."""
    body = json.dumps(payload, separators=(",", ":")).encode()
    secret = crypto.decrypt(ws.webhook_secret or "")
    resp = await safe_http.fetch(
        ws.webhook_url or "",
        method="POST",
        content=body,
        extra_headers={
            "Content-Type": "application/json",
            "X-Vemirix-Event": payload["event"],
            SIGNATURE_HEADER: sign(secret, body),
        },
        follow_redirects=False,
        timeout=8.0,
    )
    return resp.status_code


async def send_test(db: AsyncSession, workspace_id: str, user_id: str) -> int:
    """A sample message, so the receiving side can be set up. Returns the HTTP status."""
    ws = await manager_workspace(db, workspace_id, user_id)
    if not ws.webhook_url:
        raise ValidationError("Set a webhook URL first.")
    text = "Vemirix test message: your webhook is working."
    payload = {
        "event": "webhook.test", "text": text, "content": text,
        "workspace": {"id": ws.id, "name": ws.name},
    }
    try:
        return await deliver(ws, payload)
    except safe_http.UnsafeTargetError as e:
        raise ValidationError(str(e)) from e
    except Exception as e:  # noqa: BLE001
        raise ValidationError(f"Could not reach the webhook: {type(e).__name__}") from e


async def notify_scan_finished(db: AsyncSession, job: ScanJob) -> bool:
    """
    Post to the workspace's webhook if this scan has new critical or high
    findings. Never raises: a broken webhook must not touch the scan. Returns
    whether a message was delivered.
    """
    try:
        repo = await db.scalar(select(Repo).where(Repo.id == job.repo_id))
        if repo is None:
            return False
        ws = await db.scalar(select(Workspace).where(Workspace.id == repo.workspace_id))
        if ws is None or not ws.webhook_url or not ws.webhook_secret:
            return False
        summary = await new_findings(db, job)
        if not summary.new:
            return False
        status = await deliver(ws, build_payload(ws, repo, job, summary))
        if status >= 300:
            logger.warning("Webhook answered with an error", workspace_id=ws.id, status=status)
            return False
        return True
    except Exception as e:  # noqa: BLE001
        logger.warning("Webhook delivery failed", job_id=job.id, error=type(e).__name__)
        return False
