"""
Workspace/Organization endpoints.

Purpose:
- Create and manage workspaces.
- Invite members, manage roles.
- Daily risk trend across the workspace's repositories.
"""
from __future__ import annotations

from urllib.parse import urlsplit

from fastapi import APIRouter, Query
from pydantic import BaseModel, Field
from sqlalchemy import select

from app.api.deps import CurrentUser, DBDep
from app.core.errors import ConflictError, NotFoundError
from app.db.base import new_uuid
from app.models.user import User
from app.models.workspace import Workspace, WorkspaceMember
from app.services import activity_service, invite_service, webhook_service
from app.services.trend_service import MAX_DAYS, workspace_trend

router = APIRouter(prefix="/workspaces", tags=["workspaces"])


class WorkspaceOut(BaseModel):
    id: str
    name: str
    slug: str
    type: str
    role: str | None = None


class MemberOut(BaseModel):
    user_id: str
    email: str | None
    display_name: str | None
    role: str


class InviteMemberRequest(BaseModel):
    user_email: str
    role: str = Field(default="member", pattern="^(admin|member)$")


class CreateInviteRequest(BaseModel):
    email: str
    role: str = Field(default="member", pattern="^(admin|member)$")


class InviteOut(BaseModel):
    id: str
    email: str
    role: str
    created_at: str
    expires_at: str
    # The link to send. Only returned when the invitation is created.
    url: str | None = None


class InviteResultOut(BaseModel):
    """`member` when the person already had an account and was added; `invite` otherwise."""

    member: MemberOut | None = None
    invite: InviteOut | None = None


def _invite_out(i, url: str | None = None) -> InviteOut:
    return InviteOut(
        id=i.id, email=i.email, role=i.role,
        created_at=i.created_at.isoformat() if i.created_at else "",
        expires_at=i.expires_at.isoformat(), url=url,
    )


class UpdateRoleRequest(BaseModel):
    role: str = Field(pattern="^(admin|member)$")


class TrendPointOut(BaseModel):
    date: str
    # Repositories with at least one succeeded scan by the end of this day.
    repos_scanned: int
    critical: int
    high: int
    medium: int
    low: int
    total: int
    # Worst risk score among those scans, or null when they were scored by
    # different formulas (or none had a score). `score_version` is that
    # formula; null with a non-null `max_risk` means the pre-versioning v1.
    max_risk: int | None
    score_version: int | None


@router.get("", response_model=list[WorkspaceOut])
async def list_workspaces(current_user: CurrentUser, db: DBDep):
    memberships = await db.execute(
        select(WorkspaceMember).where(WorkspaceMember.user_id == current_user.id)
    )
    result = []
    for m in memberships.scalars():
        ws = await db.get(Workspace, m.workspace_id)
        if ws and ws.is_active:
            result.append(WorkspaceOut(id=ws.id, name=ws.name, slug=ws.slug, type=ws.type, role=m.role))
    return result


@router.get("/{workspace_id}", response_model=WorkspaceOut)
async def get_workspace(workspace_id: str, current_user: CurrentUser, db: DBDep):
    member = await db.scalar(
        select(WorkspaceMember).where(
            WorkspaceMember.workspace_id == workspace_id,
            WorkspaceMember.user_id == current_user.id,
        )
    )
    if not member:
        raise NotFoundError("Workspace not found.")
    ws = await db.get(Workspace, workspace_id)
    if not ws:
        raise NotFoundError("Workspace not found.")
    return WorkspaceOut(id=ws.id, name=ws.name, slug=ws.slug, type=ws.type, role=member.role)


@router.get("/{workspace_id}/members", response_model=list[MemberOut])
async def list_members(workspace_id: str, current_user: CurrentUser, db: DBDep):
    # Verify access
    member = await db.scalar(
        select(WorkspaceMember).where(
            WorkspaceMember.workspace_id == workspace_id,
            WorkspaceMember.user_id == current_user.id,
        )
    )
    if not member:
        raise NotFoundError("Workspace not found.")

    members = await db.execute(
        select(WorkspaceMember).where(WorkspaceMember.workspace_id == workspace_id)
    )
    result = []
    for m in members.scalars():
        user = await db.get(User, m.user_id)
        result.append(MemberOut(
            user_id=m.user_id,
            email=user.email if user else None,
            display_name=user.display_name if user else None,
            role=m.role,
        ))
    return result


@router.post("/{workspace_id}/members", response_model=MemberOut, status_code=201)
async def invite_member(
    workspace_id: str,
    body: InviteMemberRequest,
    current_user: CurrentUser,
    db: DBDep,
):
    # Must be owner or admin to invite
    requester = await db.scalar(
        select(WorkspaceMember).where(
            WorkspaceMember.workspace_id == workspace_id,
            WorkspaceMember.user_id == current_user.id,
        )
    )
    if not requester or requester.role not in ("owner", "admin"):
        from app.core.errors import ForbiddenError
        raise ForbiddenError("Only owners and admins can invite members.")

    invitee = await db.scalar(select(User).where(User.email == body.user_email.lower()))
    if not invitee:
        raise NotFoundError("No user found with that email address.")

    existing = await db.scalar(
        select(WorkspaceMember).where(
            WorkspaceMember.workspace_id == workspace_id,
            WorkspaceMember.user_id == invitee.id,
        )
    )
    if existing:
        raise ConflictError("User is already a member of this workspace.")

    new_member = WorkspaceMember(
        id=new_uuid(), workspace_id=workspace_id, user_id=invitee.id, role=body.role
    )
    db.add(new_member)
    activity_service.record(
        db, workspace_id, "member.added", user=current_user, target_type="member",
        target_id=invitee.id, target_name=activity_service.user_name(invitee),
        details={"role": body.role},
    )
    return MemberOut(
        user_id=invitee.id, email=invitee.email, display_name=invitee.display_name, role=body.role
    )


@router.patch("/{workspace_id}/members/{user_id}", response_model=MemberOut)
async def update_member_role(
    workspace_id: str,
    user_id: str,
    body: UpdateRoleRequest,
    current_user: CurrentUser,
    db: DBDep,
):
    requester = await db.scalar(
        select(WorkspaceMember).where(
            WorkspaceMember.workspace_id == workspace_id,
            WorkspaceMember.user_id == current_user.id,
        )
    )
    if not requester or requester.role not in ("owner", "admin"):
        from app.core.errors import ForbiddenError
        raise ForbiddenError("Only owners and admins can change roles.")

    target = await db.scalar(
        select(WorkspaceMember).where(
            WorkspaceMember.workspace_id == workspace_id,
            WorkspaceMember.user_id == user_id,
        )
    )
    if not target:
        raise NotFoundError("Member not found.")
    if target.role == "owner":
        from app.core.errors import ForbiddenError
        raise ForbiddenError("Cannot change the role of the workspace owner.")

    old_role = target.role
    target.role = body.role
    user = await db.get(User, user_id)
    if old_role != body.role:
        activity_service.record(
            db, workspace_id, "member.role_changed", user=current_user, target_type="member",
            target_id=user_id, target_name=activity_service.user_name(user) if user else None,
            details={"from": old_role, "to": body.role},
        )
    return MemberOut(
        user_id=user_id, email=user.email if user else None,
        display_name=user.display_name if user else None, role=body.role
    )


@router.delete("/{workspace_id}/members/{user_id}", status_code=204)
async def remove_member(workspace_id: str, user_id: str, current_user: CurrentUser, db: DBDep):
    """Remove a member (owner or admin), or leave the workspace (yourself)."""
    await invite_service.remove_member(db, workspace_id, user_id, current_user.id)


@router.post("/{workspace_id}/invites", response_model=InviteResultOut, status_code=201)
async def create_invite(
    workspace_id: str, body: CreateInviteRequest, current_user: CurrentUser, db: DBDep
):
    """
    Invite someone by email. Owner or admin only.

    Someone who already has an account is added at once. Anyone else gets a
    pending invitation, and the response carries the link to send them.
    """
    result = await invite_service.invite(db, workspace_id, body.email, body.role, current_user.id)
    if result.member:
        user = await db.get(User, result.member.user_id)
        return InviteResultOut(member=MemberOut(
            user_id=result.member.user_id, email=user.email if user else None,
            display_name=user.display_name if user else None, role=result.member.role,
        ))
    await db.refresh(result.invite)
    return InviteResultOut(invite=_invite_out(result.invite, result.url))


@router.get("/{workspace_id}/invites", response_model=list[InviteOut])
async def list_invites(workspace_id: str, current_user: CurrentUser, db: DBDep):
    """Invitations not yet accepted and not expired. Owner or admin only."""
    return [_invite_out(i) for i in await invite_service.list_pending(db, workspace_id, current_user.id)]


@router.delete("/{workspace_id}/invites/{invite_id}", status_code=204)
async def revoke_invite(workspace_id: str, invite_id: str, current_user: CurrentUser, db: DBDep):
    await invite_service.revoke(db, workspace_id, invite_id, current_user.id)


class WebhookOut(BaseModel):
    url: str | None
    # Only present in the response that creates the webhook: it is never shown again.
    secret: str | None = None


class SetWebhookRequest(BaseModel):
    url: str = Field(min_length=8, max_length=500)


@router.get("/{workspace_id}/webhook", response_model=WebhookOut)
async def get_webhook(workspace_id: str, current_user: CurrentUser, db: DBDep):
    """The webhook URL (never the secret). Owners and admins only."""
    ws = await webhook_service.manager_workspace(db, workspace_id, current_user.id)
    return WebhookOut(url=ws.webhook_url)


@router.put("/{workspace_id}/webhook", response_model=WebhookOut)
async def put_webhook(
    workspace_id: str, body: SetWebhookRequest, current_user: CurrentUser, db: DBDep,
):
    """
    Post to this URL (Slack, Discord or any https endpoint) when a scan finds
    new critical or high findings. Returns a signing secret once: requests carry
    `X-Vemirix-Signature: sha256=<HMAC-SHA256 of the body>`. Replaces any
    earlier webhook and its secret.
    """
    ws, secret = await webhook_service.set_webhook(db, workspace_id, body.url, current_user.id)
    # The host only: a Slack or Discord webhook URL is itself a credential.
    activity_service.record(
        db, workspace_id, "webhook.set", user=current_user,
        details={"host": urlsplit(ws.webhook_url or "").hostname},
    )
    return WebhookOut(url=ws.webhook_url, secret=secret)


@router.delete("/{workspace_id}/webhook", status_code=204)
async def delete_webhook(workspace_id: str, current_user: CurrentUser, db: DBDep):
    await webhook_service.clear_webhook(db, workspace_id, current_user.id)
    activity_service.record(db, workspace_id, "webhook.removed", user=current_user)


class WebhookTestOut(BaseModel):
    status: int
    ok: bool


@router.post("/{workspace_id}/webhook/test", response_model=WebhookTestOut)
async def test_webhook(workspace_id: str, current_user: CurrentUser, db: DBDep):
    """Send a sample message. 422 if the URL cannot be reached or is not allowed."""
    status = await webhook_service.send_test(db, workspace_id, current_user.id)
    return WebhookTestOut(status=status, ok=status < 300)


@router.get("/{workspace_id}/trends", response_model=list[TrendPointOut])
async def get_workspace_trend(
    workspace_id: str,
    current_user: CurrentUser,
    db: DBDep,
    days: int = Query(default=90, ge=1, le=MAX_DAYS),
):
    """One point per UTC day, oldest first. See app/services/trend_service.py."""
    points = await workspace_trend(db, workspace_id, current_user.id, days)
    return [
        TrendPointOut(
            date=p.date.isoformat(), repos_scanned=p.repos_scanned,
            critical=p.critical, high=p.high, medium=p.medium, low=p.low,
            total=p.total, max_risk=p.max_risk, score_version=p.score_version,
        )
        for p in points
    ]
