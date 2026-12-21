"""
Fix attempt model.

Purpose:
- One request for the AI to fix one finding, and what came of it: the pull
  request it opened, or why it opened none.
"""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TimestampMixin, new_uuid


class FixStatus:
    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"   # a pull request was opened
    FAILED = "failed"         # none was; error_message says why

    ACTIVE = (QUEUED, RUNNING)


class FixVerification:
    # The scanners no longer report the finding, and report nothing new.
    VERIFIED = "verified"
    # Nothing new, but no scanner can confirm the finding itself is gone
    # (the AI triage agent reported it).
    PARTIAL = "partial"


class FixAttempt(Base, TimestampMixin):
    __tablename__ = "fix_attempts"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    repo_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("repos.id", ondelete="CASCADE"), nullable=False, index=True
    )
    scan_job_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    finding_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # The same finding in later scans; see suppression_service.suppression_key.
    match_key: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    # Had write access to the repository on GitHub when they asked.
    requested_by: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )

    # Plain strings, not a database enum: see FixStatus and FixVerification.
    status: Mapped[str] = mapped_column(
        String(20), default=FixStatus.QUEUED, nullable=False, index=True
    )
    verification: Mapped[str | None] = mapped_column(String(20), nullable=True)

    base_branch: Mapped[str] = mapped_column(String(200), nullable=False)
    head_branch: Mapped[str | None] = mapped_column(String(200), nullable=True)
    pr_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    pr_url: Mapped[str | None] = mapped_column(String(500), nullable=True)

    # The model's own explanation, and the change with credentials masked.
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    diff: Mapped[str | None] = mapped_column(Text, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)

    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    def __repr__(self) -> str:
        return f"<FixAttempt id={self.id} status={self.status}>"
