"""
Scan job model.

Purpose:
- Tracks asynchronous scan execution state (queued/running/succeeded/failed).
- Stores timestamps, logs pointers, and links to findings/report artifacts.
"""
from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import BigInteger, DateTime, Enum, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin, new_uuid

if TYPE_CHECKING:
    from app.models.finding import Finding
    from app.models.repo import Repo


class ScanStatus:
    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"


# Scan modes live in app/core/modes.py with what each one runs.


class ScanJob(Base, TimestampMixin):
    __tablename__ = "scan_jobs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    repo_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("repos.id", ondelete="CASCADE"), nullable=False, index=True
    )
    triggered_by: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    # The API key that started this scan; NULL when a person started it in
    # the app. `triggered_by` is still the key's owner either way.
    api_key_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("api_keys.id", ondelete="SET NULL"), nullable=True
    )

    status: Mapped[str] = mapped_column(
        Enum("queued", "running", "succeeded", "failed", "cancelled", name="scan_status"),
        default="queued",
        nullable=False,
        index=True,
    )
    mode: Mapped[str] = mapped_column(
        Enum("quick", "standard", "deep", "pr", "live", name="scan_mode"),
        default="standard",
        nullable=False,
    )

    # Git context
    commit_hash: Mapped[str | None] = mapped_column(String(40), nullable=True)
    branch: Mapped[str | None] = mapped_column(String(200), nullable=True)
    # The base branch a `pr`-mode scan is diffed against; NULL for other modes.
    base_ref: Mapped[str | None] = mapped_column(String(200), nullable=True)

    # Pull request checks (GitHub App). Set only on scans a pull request
    # started: the PR, the exact commit the check run is attached to, the
    # installation whose token clones it and posts the result, and the check
    # run itself. check_state is "open" until the result is posted, "closed"
    # after; the worker cron closes any a dead worker left open.
    pr_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    head_sha: Mapped[str | None] = mapped_column(String(40), nullable=True)
    installation_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    check_run_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    check_state: Mapped[str | None] = mapped_column(String(10), nullable=True, index=True)

    # Timing
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    # Results
    risk_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # Which scoring formula produced `risk_score`. NULL means the scan predates
    # versioning (formula v1, which clipped at a raw ceiling of 40). Two scores
    # are only comparable when this matches -- see app/ai/risk_score.py.
    score_version: Mapped[int | None] = mapped_column(Integer, nullable=True)
    findings_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    critical_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    high_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    medium_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    low_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    info_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    # AI outputs (stored as JSON text)
    executive_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    fix_plan: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Report artifact
    pdf_path: Mapped[str | None] = mapped_column(String(500), nullable=True)

    # Error info
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)

    repo: Mapped[Repo] = relationship("Repo", back_populates="scan_jobs")
    findings: Mapped[list[Finding]] = relationship(
        "Finding", back_populates="scan_job", cascade="all, delete-orphan"
    )

    def __repr__(self) -> str:
        return f"<ScanJob id={self.id} repo_id={self.repo_id} status={self.status}>"
