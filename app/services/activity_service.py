"""
Workspace activity log.

Purpose:
- Record who did what in a workspace (sign-ins, members, repositories, scans,
  finding changes, API keys, alert and domain settings).
- Let owners and admins read it page by page, filter it, and export it as CSV
  or JSON for an audit.

Rules:
- `record` only adds a row to the caller's session; it commits with the
  action it describes, so a refused or failed action leaves no event.
- Never put a secret in an event: no tokens, no API keys, no webhook URLs
  (Slack and Discord webhook URLs are themselves credentials, so only the host
  is kept), no finding evidence.
- Read and export are for owners and admins only (404 outside the workspace,
  403 for members), like the other workspace settings.
"""
from __future__ import annotations

import csv
import io
import json
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

from sqlalchemy import and_, delete, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import ForbiddenError, NotFoundError, ValidationError
from app.core.logging import get_logger
from app.db.base import new_uuid
from app.models.activity_event import ActivityEvent, ActorKind
from app.models.workspace import WorkspaceMember

if TYPE_CHECKING:
    from app.models.api_key import ApiKey
    from app.models.user import User

logger = get_logger(__name__)

# Rows older than this are deleted by the worker's housekeeping cron.
RETENTION_DAYS = 365
MAX_PAGE = 200
EXPORT_MAX_ROWS = 50_000

_D = dict  # details, for the describers below


def _q(text: str | None) -> str:
    return f'"{text}"' if text else "a finding"


def _role(d: _D, key: str = "role") -> str:
    return {"owner": "owner", "admin": "admin", "member": "member"}.get(d.get(key) or "", "member")


def _signed_in(t: str | None, d: _D) -> str:
    via = {"github": " with GitHub", "password": " with a password"}.get(d.get("method") or "", "")
    return f"signed in{via}"


def _assigned(t: str | None, d: _D) -> str:
    if d.get("assignee"):
        return f"assigned {_q(t)} to {d['assignee']}"
    return f"unassigned {_q(t)}"


_STATUS = {"open": "open", "in_progress": "in progress", "fixed": "fixed"}
_DISMISS = {"false_positive": "a false positive", "accepted_risk": "an accepted risk"}
_SCHEDULE = {"off": "off", "daily": "daily", "weekly": "weekly"}
_PR = {
    "off": "off", "report": "report only", "critical": "fail on new critical",
    "high": "fail on new high or worse", "medium": "fail on new medium or worse",
}


def _scan_started(t: str | None, d: _D) -> str:
    mode = {"pr": "pull request"}.get(d.get("mode") or "", d.get("mode") or "standard")
    text = f"started a {mode} scan of {t or 'a repository'}"
    if d.get("branch"):
        text += f" ({d['branch']})"
    if d.get("pr_number"):
        text += f" for pull request #{d['pr_number']}"
    return text


def _deployment(t: str | None, d: _D) -> str:
    if d.get("url"):
        return f"set the site of {t} to {d['url']}"
    return f"cleared the site of {t}"


# action -> (category, describer(target_name, details) -> text after the actor's name)
ACTIONS: dict[str, tuple[str, Callable[[str | None, _D], str]]] = {
    "auth.signed_in": ("auth", _signed_in),
    "auth.signed_up": ("auth", lambda t, d: "created an account"),
    "auth.signed_out_everywhere": ("auth", lambda t, d: "signed out on every device"),
    "member.invited": ("member", lambda t, d: f"invited {t} as {_role(d)}"),
    "member.added": ("member", lambda t, d: f"added {t} as {_role(d)}"),
    "member.invite_revoked": ("member", lambda t, d: f"cancelled the invitation for {t}"),
    "member.joined": ("member", lambda t, d: f"joined the workspace as {_role(d)}"),
    "member.role_changed": (
        "member", lambda t, d: f"changed {t}'s role from {_role(d, 'from')} to {_role(d, 'to')}",
    ),
    "member.removed": ("member", lambda t, d: f"removed {t} from the workspace"),
    "member.left": ("member", lambda t, d: "left the workspace"),
    "repo.connected": ("repo", lambda t, d: f"connected {t}"),
    "repo.removed": ("repo", lambda t, d: f"removed {t}"),
    "repo.deployment_changed": ("repo", _deployment),
    "repo.schedule_changed": (
        "repo", lambda t, d: f"set automatic scans of {t} to {_SCHEDULE.get(d.get('schedule'), '?')}",
    ),
    "repo.pr_checks_changed": (
        "repo", lambda t, d: f"set pull request checks on {t} to {_PR.get(d.get('mode'), '?')}",
    ),
    "scan.started": ("scan", _scan_started),
    "scan.cancelled": ("scan", lambda t, d: f"cancelled a scan of {t}"),
    "scan.report_downloaded": ("scan", lambda t, d: f"downloaded the PDF report of a scan of {t}"),
    "finding.dismissed": (
        "finding", lambda t, d: f"dismissed {_q(t)} as {_DISMISS.get(d.get('kind'), 'dismissed')}",
    ),
    "finding.restored": ("finding", lambda t, d: f"restored {_q(t)}"),
    "finding.status_changed": (
        "finding", lambda t, d: f"marked {_q(t)} {_STATUS.get(d.get('status'), d.get('status'))}",
    ),
    "finding.assigned": ("finding", _assigned),
    "finding.fix_requested": ("finding", lambda t, d: f"asked the AI to fix {_q(t)}"),
    "api_key.created": (
        "settings",
        lambda t, d: f"connected the AI app {t}" if d.get("connector") else f"created the API key {t}",
    ),
    "api_key.revoked": ("settings", lambda t, d: f"revoked the API key {t}"),
    "webhook.set": ("settings", lambda t, d: f"set the alert webhook to {d.get('host') or 'a URL'}"),
    "webhook.removed": ("settings", lambda t, d: "removed the alert webhook"),
    "domain.added": ("settings", lambda t, d: f"added the domain {t}"),
    "domain.verified": ("settings", lambda t, d: f"verified the domain {t}"),
    "domain.removed": ("settings", lambda t, d: f"removed the domain {t}"),
    "activity.exported": (
        "settings", lambda t, d: f"exported the activity log ({d.get('format', 'csv').upper()})",
    ),
}
CATEGORIES = ("auth", "member", "repo", "scan", "finding", "settings")


def category_of(action: str) -> str:
    return ACTIONS.get(action, ("settings", None))[0]


def describe(event: ActivityEvent) -> str:
    """What happened, in words, without the actor: "connected acme/api"."""
    entry = ACTIONS.get(event.action)
    if entry is None:
        return event.action
    try:
        return entry[1](event.target_name, event.details or {})
    except Exception:  # noqa: BLE001 - an odd old row must not break the page
        return event.action


def user_name(user: User) -> str:
    return user.display_name or user.email or "Unnamed user"


# ── Writing ────────────────────────────────────────────────────────────────


def record(
    db: AsyncSession,
    workspace_id: str,
    action: str,
    *,
    user: User | None = None,
    key: ApiKey | None = None,
    system: str | None = None,
    target_type: str | None = None,
    target_id: str | None = None,
    target_name: str | None = None,
    details: dict | None = None,
) -> ActivityEvent:
    """
    Add an event to the session. Pass `user` for a person, `user` and `key`
    for an API key acting as them, or `system` (a label such as
    "Scheduled scan") for Vemirix itself.
    """
    if action not in ACTIONS:
        raise ValueError(f"Unknown activity action {action!r}")
    if key is not None:
        kind, name = ActorKind.API_KEY, f"API key '{key.name}'"
        if user is not None:
            name = f"{user_name(user)} via {name}"
    elif user is not None:
        kind, name = ActorKind.USER, user_name(user)
    else:
        kind, name = ActorKind.SYSTEM, system or "Vemirix"
    event = ActivityEvent(
        id=new_uuid(),
        workspace_id=workspace_id,
        # Set here, not by the database: several events in one transaction then
        # keep the order they happened in.
        created_at=datetime.now(UTC),
        action=action,
        actor_kind=kind,
        actor_id=user.id if user is not None else None,
        actor_name=name[:320],
        target_type=target_type,
        target_id=target_id,
        target_name=target_name[:400] if target_name else None,
        details={k: v for k, v in (details or {}).items() if v is not None} or None,
    )
    db.add(event)
    return event


def record_finding(
    db: AsyncSession, job, finding, action: str, *, user: User | None,
    key: ApiKey | None = None, details: dict | None = None,
) -> ActivityEvent:
    """An event about a finding of `job` (a ScanJob with its repo loaded)."""
    return record(
        db, job.repo.workspace_id, action, user=user, key=key, target_type="finding",
        target_id=finding.id, target_name=finding.title,
        details={
            "repo": job.repo.full_name, "file": finding.file_path,
            "severity": finding.severity, "scan_id": job.id, **(details or {}),
        },
    )


async def record_by_id(
    db: AsyncSession, workspace_id: str, action: str, user_id: str, **kwargs,
) -> ActivityEvent:
    """`record` for code that has the acting user's id rather than the user."""
    from app.models.user import User

    return record(db, workspace_id, action, user=await db.get(User, user_id), **kwargs)


async def record_for_all_workspaces(
    db: AsyncSession, user: User, action: str, details: dict | None = None,
) -> None:
    """An account-level event (a sign-in) goes into every workspace the user is in."""
    await db.flush()  # a workspace created in this request (sign-up) counts too
    rows = await db.execute(
        select(WorkspaceMember.workspace_id).where(WorkspaceMember.user_id == user.id)
    )
    for (workspace_id,) in rows.all():
        record(db, workspace_id, action, user=user, target_type="user",
               target_id=user.id, target_name=user_name(user), details=details)


async def purge_old(db: AsyncSession, now: datetime | None = None) -> None:
    cutoff = (now or datetime.now(UTC)) - timedelta(days=RETENTION_DAYS)
    await db.execute(delete(ActivityEvent).where(ActivityEvent.created_at < cutoff))


# ── Reading ────────────────────────────────────────────────────────────────


async def _require_manager(db: AsyncSession, workspace_id: str, user_id: str) -> None:
    member = await db.scalar(
        select(WorkspaceMember).where(
            WorkspaceMember.workspace_id == workspace_id, WorkspaceMember.user_id == user_id,
        )
    )
    if member is None:
        raise NotFoundError("Workspace not found.")
    if member.role not in ("owner", "admin"):
        raise ForbiddenError("Only owners and admins can see the activity log.")


@dataclass
class Filters:
    category: str | None = None
    actor_id: str | None = None
    since: datetime | None = None
    until: datetime | None = None


def _filtered(workspace_id: str, f: Filters):
    q = select(ActivityEvent).where(ActivityEvent.workspace_id == workspace_id)
    if f.category:
        if f.category not in CATEGORIES:
            raise ValidationError(f"category must be one of: {', '.join(CATEGORIES)}.")
        q = q.where(ActivityEvent.action.in_([a for a, (c, _) in ACTIONS.items() if c == f.category]))
    if f.actor_id:
        q = q.where(ActivityEvent.actor_id == f.actor_id)
    if f.since:
        q = q.where(ActivityEvent.created_at >= f.since)
    if f.until:
        q = q.where(ActivityEvent.created_at < f.until)
    return q.order_by(ActivityEvent.created_at.desc(), ActivityEvent.id.desc())


async def list_events(
    db: AsyncSession, workspace_id: str, user_id: str, filters: Filters,
    limit: int = 50, before: str | None = None,
) -> tuple[list[ActivityEvent], str | None]:
    """Newest first. `before` is the last event id of the previous page."""
    await _require_manager(db, workspace_id, user_id)
    limit = max(1, min(limit, MAX_PAGE))
    q = _filtered(workspace_id, filters)
    if before:
        anchor = await db.scalar(
            select(ActivityEvent).where(
                ActivityEvent.id == before, ActivityEvent.workspace_id == workspace_id,
            )
        )
        if anchor is None:
            raise ValidationError("Unknown cursor.")
        q = q.where(or_(
            ActivityEvent.created_at < anchor.created_at,
            and_(ActivityEvent.created_at == anchor.created_at, ActivityEvent.id < anchor.id),
        ))
    rows = list((await db.execute(q.limit(limit + 1))).scalars().all())
    more = len(rows) > limit
    rows = rows[:limit]
    return rows, (rows[-1].id if more and rows else None)


async def export_events(
    db: AsyncSession, workspace_id: str, user: User, filters: Filters, fmt: str,
) -> tuple[str, bool]:
    """
    The matching events as CSV or JSON text, newest first, at most
    EXPORT_MAX_ROWS. Returns the text and whether it was cut short. The export
    is itself recorded.
    """
    if fmt not in ("csv", "json"):
        raise ValidationError("format must be csv or json.")
    await _require_manager(db, workspace_id, user.id)
    rows = list((await db.execute(
        _filtered(workspace_id, filters).limit(EXPORT_MAX_ROWS + 1)
    )).scalars().all())
    truncated = len(rows) > EXPORT_MAX_ROWS
    rows = rows[:EXPORT_MAX_ROWS]
    text = to_csv(rows) if fmt == "csv" else to_json(rows)
    record(db, workspace_id, "activity.exported", user=user, details={
        "format": fmt, "rows": len(rows), "category": filters.category,
        "since": filters.since.isoformat() if filters.since else None,
        "until": filters.until.isoformat() if filters.until else None,
    })
    logger.info("Activity exported", workspace_id=workspace_id, rows=len(rows), fmt=fmt)
    return text, truncated


def iso(d: datetime) -> str:
    """SQLite hands back naive datetimes (stored as UTC); always say UTC."""
    return (d if d.tzinfo else d.replace(tzinfo=UTC)).isoformat()


def event_dict(e: ActivityEvent) -> dict:
    return {
        "id": e.id,
        "at": iso(e.created_at),
        "action": e.action,
        "category": category_of(e.action),
        "summary": describe(e),
        "actor": {"kind": e.actor_kind, "id": e.actor_id, "name": e.actor_name},
        "target": (
            {"type": e.target_type, "id": e.target_id, "name": e.target_name}
            if e.target_type else None
        ),
        "details": e.details or {},
    }


def to_json(rows: list[ActivityEvent]) -> str:
    return json.dumps([event_dict(e) for e in rows], indent=2, ensure_ascii=False)


# A cell starting with one of these is run as a formula by Excel, Sheets and
# LibreOffice. Names, repository names and finding titles are user-controlled,
# so a leading quote keeps them text.
_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def _cell(value: object) -> str:
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(_FORMULA_START) else text


CSV_COLUMNS = (
    "time_utc", "actor", "actor_type", "action", "category", "summary",
    "target_type", "target_id", "target_name", "details",
)


def to_csv(rows: list[ActivityEvent]) -> str:
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(CSV_COLUMNS)
    for e in rows:
        w.writerow([_cell(v) for v in (
            iso(e.created_at), e.actor_name, e.actor_kind, e.action, category_of(e.action),
            f"{e.actor_name} {describe(e)}", e.target_type, e.target_id, e.target_name,
            json.dumps(e.details, ensure_ascii=False) if e.details else "",
        )])
    return out.getvalue()
