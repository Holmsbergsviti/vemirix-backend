"""
Finding tracking model.

Purpose:
- Who on the team owns a finding, and how far along it is: open,
  in progress, or fixed (waiting for a scan to confirm).
- Kept per repository, not per finding row: every scan writes new finding
  rows, and the owner and status must carry over to the next scan.

Matched like a dismissal, on (category, title, file_path) (`suppression_key`):
the fingerprint includes the line number, so any edit above the line would
lose the assignment.
"""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TimestampMixin, new_uuid


class TrackingStatus:
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    # Someone says it is fixed. The next scan of the branch confirms it, or
    # puts it back to open if the finding is still there.
    FIXED = "fixed"

    ALL = (OPEN, IN_PROGRESS, FIXED)


class FindingTracking(Base, TimestampMixin):
    __tablename__ = "finding_tracking"
    __table_args__ = (
        UniqueConstraint("repo_id", "match_key", name="uq_finding_tracking_repo_key"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    repo_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("repos.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # sha256 of category|title|file_path; see `suppression_key`.
    match_key: Mapped[str] = mapped_column(String(64), nullable=False)
    # A plain string, not an Enum: a new status then needs no ALTER TYPE.
    status: Mapped[str] = mapped_column(String(20), nullable=False, default=TrackingStatus.OPEN)
    assignee_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    updated_by: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    # When it was marked fixed; a scan created after this that still has the
    # finding reopens it.
    fixed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # True when a scan found it again after it was marked fixed. Cleared on
    # the next change.
    reopened: Mapped[bool] = mapped_column(default=False, nullable=False)

    def __repr__(self) -> str:
        return f"<FindingTracking repo={self.repo_id} status={self.status}>"
