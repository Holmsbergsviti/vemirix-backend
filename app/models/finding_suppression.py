"""
Finding suppression model.

Purpose:
- Records that a person dismissed a finding for a repository (a false
  positive, or a risk the team accepts), so the same finding stays dismissed
  in later scans instead of coming back on every run.

Matched on (category, title, file_path) rather than the finding fingerprint:
the fingerprint includes the line number, so a dismissal keyed on it would be
undone by any edit above the line.
"""
from __future__ import annotations

from sqlalchemy import Enum, ForeignKey, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TimestampMixin, new_uuid


class FindingSuppression(Base, TimestampMixin):
    __tablename__ = "finding_suppressions"
    __table_args__ = (
        UniqueConstraint("repo_id", "match_key", name="uq_finding_suppressions_repo_key"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    repo_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("repos.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # sha256 of category|title|file_path; see `suppression_key`.
    match_key: Mapped[str] = mapped_column(String(64), nullable=False)
    category: Mapped[str] = mapped_column(String(50), nullable=False)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    file_path: Mapped[str | None] = mapped_column(String(500), nullable=True)

    kind: Mapped[str] = mapped_column(
        Enum("false_positive", "accepted_risk", name="suppression_kind"), nullable=False
    )
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )

    def __repr__(self) -> str:
        return f"<FindingSuppression repo={self.repo_id} title={self.title[:40]}>"
