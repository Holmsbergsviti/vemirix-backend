"""
Domain ownership model.

Purpose:
- Records that a workspace has proved control of a hostname.
- Nothing may be scanned over the network until this exists and is current.

This table is the legal boundary of the product, not a convenience. Probing a
host you do not own is a criminal offence in most jurisdictions regardless of
intent, and "the customer asked us to" is not a defence if the customer was
lying. A verification record is the evidence that they were not.
"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

from sqlalchemy import DateTime, Enum, ForeignKey, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin, new_uuid

if TYPE_CHECKING:
    from app.models.workspace import Workspace

# How long a proof of ownership stands before it has to be shown again.
# Domains change hands; a check from a year ago proves nothing about today.
VERIFICATION_TTL = timedelta(days=30)


class VerificationMethod:
    DNS_TXT = "dns_txt"
    HTTP_FILE = "http_file"
    HTML_META = "html_meta"


class VerifiedDomain(Base, TimestampMixin):
    __tablename__ = "verified_domains"
    __table_args__ = (
        UniqueConstraint("workspace_id", "hostname", name="uq_verified_domain"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    workspace_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False, index=True
    )
    hostname: Mapped[str] = mapped_column(String(253), nullable=False, index=True)

    # The value the owner has to publish. Unguessable, and regenerated if the
    # record is ever reset, so an old published token cannot be replayed.
    token: Mapped[str] = mapped_column(String(64), nullable=False)

    method: Mapped[str | None] = mapped_column(
        Enum("dns_txt", "http_file", "html_meta", name="verification_method"), nullable=True
    )
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)

    workspace: Mapped[Workspace] = relationship("Workspace")

    @property
    def is_current(self) -> bool:
        """Verified, and recently enough that it still means something."""
        if not self.verified_at:
            return False
        verified = self.verified_at
        if verified.tzinfo is None:
            verified = verified.replace(tzinfo=UTC)
        return datetime.now(UTC) - verified < VERIFICATION_TTL

    def __repr__(self) -> str:
        state = "verified" if self.is_current else "unverified"
        return f"<VerifiedDomain {self.hostname} {state}>"
