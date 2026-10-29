"""
Revoked token model.

Purpose:
- Records token ids that must no longer be accepted before they expire:
  a signed-out session (`sid` claim, shared by an access/refresh pair and
  kept across refreshes) and a used OAuth `state` (`jti` claim).

Session tokens are stateless JWTs, so without this list signing out only
deleted the client's copy: a stolen token kept working for up to 30 days.
Rows are useless once `expires_at` passes and are purged by the worker.
"""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TimestampMixin


class RevokedToken(Base, TimestampMixin):
    __tablename__ = "revoked_tokens"

    jti: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=True
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
