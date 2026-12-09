"""
Finding model.

Purpose:
- Stores normalized security findings produced by scanners + AI reasoning layer.
- Each finding includes severity, confidence, location, evidence, and remediation text.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from sqlalchemy import Boolean, Enum, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin, new_uuid

if TYPE_CHECKING:
    from app.models.scan_job import ScanJob


class FindingCategory:
    SECRETS = "secrets"
    DEPENDENCIES = "dependencies"
    SAST = "sast"
    CONFIGURATION = "configuration"
    AUTH = "auth"
    # Business-logic and correctness bugs from ArchLens's logic checks.
    LOGIC = "logic"
    OTHER = "other"


class FindingSeverity:
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Finding(Base, TimestampMixin):
    __tablename__ = "findings"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    scan_job_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False, index=True
    )

    # Classification
    category: Mapped[str] = mapped_column(
        Enum(
            "secrets", "dependencies", "sast", "configuration", "auth", "other", "logic",
            name="finding_category",
        ),
        nullable=False,
        index=True,
    )
    severity: Mapped[str] = mapped_column(
        Enum("critical", "high", "medium", "low", "info", name="finding_severity"),
        nullable=False,
        index=True,
    )
    confidence: Mapped[float] = mapped_column(Float, default=0.8, nullable=False)

    # Content
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)

    # Location
    file_path: Mapped[str | None] = mapped_column(String(500), nullable=True)
    line_start: Mapped[int | None] = mapped_column(Integer, nullable=True)
    line_end: Mapped[int | None] = mapped_column(Integer, nullable=True)

    # Set when the finding exists only in git history: the commit it was read
    # from. Null for findings in the scanned checkout.
    commit_sha: Mapped[str | None] = mapped_column(String(40), nullable=True)

    # Where the finding sits on the scan's architecture map (ArchLens): a
    # component id ("svc:OrderService", has a ':') or a service id. Null when
    # the scan has no map or the finding has no place on it.
    arch_node_id: Mapped[str | None] = mapped_column(String(300), nullable=True)

    # Evidence (always masked for secrets)
    evidence: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Remediation
    remediation: Mapped[str | None] = mapped_column(Text, nullable=True)
    cve_id: Mapped[str | None] = mapped_column(String(50), nullable=True)
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)

    # AI enrichment
    ai_explanation: Mapped[str | None] = mapped_column(Text, nullable=True)
    ai_fix_step: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Deduplication
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)

    # Triage
    suppressed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    suppressed_reason: Mapped[str | None] = mapped_column(Text, nullable=True)

    # AI triage agent: "exploitable", "needs_review" or "not_exploitable"
    # (also suppressed), with its reasoning. Null when the agent did not look
    # at the finding. agent_reported: found by the agent, not by a scanner.
    agent_verdict: Mapped[str | None] = mapped_column(String(20), nullable=True)
    agent_rationale: Mapped[str | None] = mapped_column(Text, nullable=True)
    agent_reported: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    scan_job: Mapped[ScanJob] = relationship("ScanJob", back_populates="findings")

    def __repr__(self) -> str:
        return f"<Finding id={self.id} severity={self.severity} title={self.title[:40]}>"
