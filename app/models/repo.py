"""
Repository model.

Purpose:
- Represents a GitHub repo connected to a workspace/org.
- Stores metadata needed for scans (provider IDs, owner/name, privacy flag).
"""
from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import BigInteger, Boolean, DateTime, ForeignKey, Integer, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin, new_uuid

if TYPE_CHECKING:
    from app.models.scan_job import ScanJob
    from app.models.workspace import Workspace


class Repo(Base, TimestampMixin):
    __tablename__ = "repos"
    __table_args__ = (
        UniqueConstraint("workspace_id", "github_repo_id", name="uq_workspace_repo"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    workspace_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False, index=True
    )

    # GitHub metadata
    github_repo_id: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    owner: Mapped[str] = mapped_column(String(200), nullable=False)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    full_name: Mapped[str] = mapped_column(String(400), nullable=False)
    is_private: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    default_branch: Mapped[str] = mapped_column(String(200), default="main", nullable=False)
    description: Mapped[str | None] = mapped_column(String(500), nullable=True)
    clone_url: Mapped[str | None] = mapped_column(String(500), nullable=True)

    # Where this repository is actually running. Setting it requires the
    # hostname to be verified for this workspace (see app/services/web/
    # ownership.py), and it is re-verified before every scan -- so a stale
    # value cannot quietly authorise traffic to a host someone else now owns.
    deployed_url: Mapped[str | None] = mapped_column(String(500), nullable=True)

    last_scanned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    # How the workspace lays out its repository list. Shared by every member,
    # like a team's pinned channels: a pinned repository is listed first,
    # `position` is the drag-and-drop order (null = after every ordered one,
    # by name), and `group_name` files the repository under a heading.
    pinned: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    position: Mapped[int | None] = mapped_column(Integer, nullable=True)
    group_name: Mapped[str | None] = mapped_column(String(80), nullable=True)

    # Automatic rescans: "off", "daily" or "weekly" (default branch, standard
    # mode). They run as `scheduled_by`, the member who turned it on, because a
    # scan clones with a member's GitHub grant; if that member leaves the
    # workspace the schedule is switched off rather than run as a stranger.
    scan_schedule: Mapped[str] = mapped_column(String(10), default="off", nullable=False)
    scheduled_by: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )

    # Automatic pull request checks through the GitHub App: "off", "report"
    # (post results, never fail) or the lowest severity that fails the check
    # ("critical", "high", "medium"). They run as `pr_checks_by`, who had write
    # access on GitHub when they turned it on, and only for webhooks from
    # `github_installation_id`: another workspace that attached the same public
    # repository cannot use its owner's installation.
    pr_checks: Mapped[str] = mapped_column(String(10), default="off", nullable=False)
    pr_checks_by: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    github_installation_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)

    workspace: Mapped[Workspace] = relationship("Workspace", back_populates="repos")
    scan_jobs: Mapped[list[ScanJob]] = relationship(
        "ScanJob", back_populates="repo", cascade="all, delete-orphan"
    )

    def __repr__(self) -> str:
        return f"<Repo id={self.id} full_name={self.full_name}>"
