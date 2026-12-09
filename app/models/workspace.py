"""
Workspace/Organization models.

Purpose:
- Represents personal workspaces and orgs.
- Stores membership/roles and ownership structure for permissions and billing later.
"""
from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import Boolean, DateTime, Enum, ForeignKey, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin, new_uuid

if TYPE_CHECKING:
    from app.models.repo import Repo
    from app.models.user import User


class WorkspaceType(str):
    PERSONAL = "personal"
    ORG = "org"


class MemberRole(str):
    OWNER = "owner"
    ADMIN = "admin"
    MEMBER = "member"


class Workspace(Base, TimestampMixin):
    """A personal workspace or organization that owns repos and scans."""

    __tablename__ = "workspaces"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    slug: Mapped[str] = mapped_column(String(200), unique=True, nullable=False, index=True)
    type: Mapped[str] = mapped_column(
        Enum("personal", "org", name="workspace_type"),
        nullable=False,
        default="personal",
    )
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    # GitHub installation token (for org GitHub App connections, v2)
    github_installation_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    github_org_login: Mapped[str | None] = mapped_column(String(200), nullable=True)

    # Where to tell the team about new critical / high findings (Slack, Discord
    # or any HTTPS endpoint). The signing secret is encrypted at rest; it is
    # shown once, when the webhook is set. See app/services/webhook_service.py.
    webhook_url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    webhook_secret: Mapped[str | None] = mapped_column(String(500), nullable=True)

    members: Mapped[list[WorkspaceMember]] = relationship(
        "WorkspaceMember", back_populates="workspace", cascade="all, delete-orphan"
    )
    repos: Mapped[list[Repo]] = relationship(
        "Repo", back_populates="workspace", cascade="all, delete-orphan"
    )

    def __repr__(self) -> str:
        return f"<Workspace id={self.id} slug={self.slug} type={self.type}>"


class WorkspaceMember(Base, TimestampMixin):
    """Join table: User ↔ Workspace with a role."""

    __tablename__ = "workspace_members"
    __table_args__ = (UniqueConstraint("workspace_id", "user_id", name="uq_workspace_member"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    workspace_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False, index=True
    )
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    role: Mapped[str] = mapped_column(
        Enum("owner", "admin", "member", name="member_role"),
        nullable=False,
        default="member",
    )

    workspace: Mapped[Workspace] = relationship("Workspace", back_populates="members")
    user: Mapped[User] = relationship("User", back_populates="workspace_memberships")


class WorkspaceInvite(Base, TimestampMixin):
    """
    A pending invitation for someone who has no account yet.

    Accepted by opening a link that carries the token. Only a hash of the
    token is stored, so the table cannot be read back into working links.
    The email is who it was meant for, shown to the inviter; it is not proof
    of anything, because sign-up does not verify email addresses. The link
    itself is the credential, and it is single-use and expires.
    """

    __tablename__ = "workspace_invites"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    workspace_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False, index=True
    )
    email: Mapped[str] = mapped_column(String(320), nullable=False)
    role: Mapped[str] = mapped_column(String(20), nullable=False, default="member")
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    invited_by: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    accepted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    accepted_by: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
