"""
Workspace invitations.

Purpose:
- Add people to a workspace by email, whether or not they have an account yet.

Someone with an account is added straight away, as before. Someone without one
gets a pending invitation and the inviter gets a link to send them; opening it
while signed in joins the workspace. Sign-up does not verify email addresses,
so an invitation is never handed to an account just because its email matches:
the link is the credential. It is single-use, expires after a week, and only
its hash is stored.
"""
from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.errors import ConflictError, ForbiddenError, NotFoundError, ValidationError
from app.core.logging import get_logger
from app.db.base import new_uuid
from app.models.user import User
from app.models.workspace import Workspace, WorkspaceInvite, WorkspaceMember
from app.services import activity_service

logger = get_logger(__name__)

INVITE_TTL = timedelta(days=7)


@dataclass
class InviteResult:
    """Exactly one of the two is set."""

    member: WorkspaceMember | None = None
    invite: WorkspaceInvite | None = None
    # Only ever returned once, to the inviter, when the invitation is made.
    url: str | None = None


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _clean_email(email: str) -> str:
    value = email.strip().lower()
    local, _, domain = value.partition("@")
    if not local or "." not in domain or " " in value or len(value) > 320:
        raise ValidationError(f"{email!r} is not an email address.")
    return value


async def membership(db: AsyncSession, workspace_id: str, user_id: str) -> WorkspaceMember | None:
    return await db.scalar(
        select(WorkspaceMember).where(
            WorkspaceMember.workspace_id == workspace_id,
            WorkspaceMember.user_id == user_id,
        )
    )


async def require_manager(db: AsyncSession, workspace_id: str, user_id: str) -> WorkspaceMember:
    """The requester's membership, if they are an owner or admin of the workspace."""
    member = await membership(db, workspace_id, user_id)
    if not member:
        raise NotFoundError("Workspace not found.")
    if member.role not in ("owner", "admin"):
        raise ForbiddenError("Only owners and admins can manage members.")
    return member


async def invite(
    db: AsyncSession, workspace_id: str, email: str, role: str, inviter_id: str
) -> InviteResult:
    await require_manager(db, workspace_id, inviter_id)
    address = _clean_email(email)

    user = await db.scalar(select(User).where(User.email == address))
    if user:
        if await membership(db, workspace_id, user.id):
            raise ConflictError(f"{address} is already a member of this workspace.")
        member = WorkspaceMember(id=new_uuid(), workspace_id=workspace_id, user_id=user.id, role=role)
        db.add(member)
        await db.flush()
        logger.info("Member added", workspace_id=workspace_id, user_id=user.id, role=role)
        await activity_service.record_by_id(
            db, workspace_id, "member.added", inviter_id, target_type="member",
            target_id=user.id, target_name=activity_service.user_name(user), details={"role": role},
        )
        return InviteResult(member=member)

    # One open invitation per address: inviting again replaces the old link,
    # which is also how a lost link is reissued.
    previous = await db.execute(
        select(WorkspaceInvite).where(
            WorkspaceInvite.workspace_id == workspace_id,
            WorkspaceInvite.email == address,
            WorkspaceInvite.accepted_at.is_(None),
        )
    )
    for old in previous.scalars():
        await db.delete(old)

    token = secrets.token_urlsafe(32)
    record = WorkspaceInvite(
        id=new_uuid(), workspace_id=workspace_id, email=address, role=role,
        token_hash=_hash(token), invited_by=inviter_id,
        expires_at=datetime.now(UTC) + INVITE_TTL,
    )
    db.add(record)
    await db.flush()
    logger.info("Invitation created", workspace_id=workspace_id, invite_id=record.id, role=role)
    await activity_service.record_by_id(
        db, workspace_id, "member.invited", inviter_id, target_type="invite",
        target_id=record.id, target_name=address, details={"role": role},
    )
    return InviteResult(invite=record, url=f"{settings.frontend_url.rstrip('/')}/app/invite/{token}")


async def list_pending(db: AsyncSession, workspace_id: str, user_id: str) -> list[WorkspaceInvite]:
    await require_manager(db, workspace_id, user_id)
    rows = await db.execute(
        select(WorkspaceInvite)
        .where(
            WorkspaceInvite.workspace_id == workspace_id,
            WorkspaceInvite.accepted_at.is_(None),
        )
        .order_by(WorkspaceInvite.created_at.desc())
    )
    now = datetime.now(UTC)
    return [i for i in rows.scalars() if _utc(i.expires_at) > now]


async def revoke(db: AsyncSession, workspace_id: str, invite_id: str, user_id: str) -> None:
    await require_manager(db, workspace_id, user_id)
    record = await db.scalar(
        select(WorkspaceInvite).where(
            WorkspaceInvite.id == invite_id, WorkspaceInvite.workspace_id == workspace_id,
        )
    )
    if not record:
        raise NotFoundError("Invitation not found.")
    await activity_service.record_by_id(
        db, workspace_id, "member.invite_revoked", user_id, target_type="invite",
        target_id=record.id, target_name=record.email,
    )
    await db.delete(record)


async def _open_invite(db: AsyncSession, token: str) -> tuple[WorkspaceInvite, Workspace]:
    record = await db.scalar(select(WorkspaceInvite).where(WorkspaceInvite.token_hash == _hash(token)))
    workspace = await db.get(Workspace, record.workspace_id) if record else None
    if not record or not workspace or not workspace.is_active:
        raise NotFoundError("This invitation link is not valid. Ask for a new one.")
    if record.accepted_at:
        raise NotFoundError("This invitation has already been used. Ask for a new one.")
    if _utc(record.expires_at) <= datetime.now(UTC):
        raise NotFoundError("This invitation has expired. Ask for a new one.")
    return record, workspace


async def preview(db: AsyncSession, token: str) -> tuple[WorkspaceInvite, Workspace, User | None]:
    record, workspace = await _open_invite(db, token)
    inviter = await db.get(User, record.invited_by) if record.invited_by else None
    return record, workspace, inviter


async def accept(
    db: AsyncSession, token: str, user_id: str
) -> tuple[Workspace, WorkspaceMember]:
    record, workspace = await _open_invite(db, token)
    member = await membership(db, workspace.id, user_id)
    joined = member is None
    if not member:
        member = WorkspaceMember(
            id=new_uuid(), workspace_id=workspace.id, user_id=user_id, role=record.role
        )
        db.add(member)
    record.accepted_at = datetime.now(UTC)
    record.accepted_by = user_id
    await db.flush()
    logger.info("Invitation accepted", workspace_id=workspace.id, invite_id=record.id, user_id=user_id)
    if joined:
        await activity_service.record_by_id(
            db, workspace.id, "member.joined", user_id, target_type="member", target_id=user_id,
            details={"role": member.role},
        )
    return workspace, member


async def remove_member(
    db: AsyncSession, workspace_id: str, target_user_id: str, user_id: str
) -> None:
    """Owners and admins remove others; anyone but the owner can leave."""
    target = await membership(db, workspace_id, target_user_id)
    if target_user_id != user_id:
        await require_manager(db, workspace_id, user_id)
    if not target:
        raise NotFoundError("Member not found.")
    if target.role == "owner":
        raise ForbiddenError("The workspace owner cannot be removed.")
    left = target_user_id == user_id
    gone = await db.get(User, target_user_id)
    await activity_service.record_by_id(
        db, workspace_id, "member.left" if left else "member.removed", user_id,
        target_type="member", target_id=target_user_id,
        target_name=activity_service.user_name(gone) if gone else None,
    )
    await db.delete(target)
    logger.info("Member removed", workspace_id=workspace_id, user_id=target_user_id, by=user_id)
