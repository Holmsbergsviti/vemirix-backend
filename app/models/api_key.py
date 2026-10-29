"""
API key model.

Purpose:
- Lets an outside program -- an AI agent, a CI job, a script -- use Vemirix
  without a person's browser session.

A key belongs to one person and works in one workspace only. It acts as that
person, so it can never do more than they can, and it stops working the moment
they leave the workspace. Scopes narrow it further: a `read` key can look at
scans and findings but cannot start one.

Only a SHA-256 hash of the key is stored. The key is 32 random bytes, so a
plain hash is enough (there is nothing to brute-force, unlike a password), and
it lets a request find its key with one indexed lookup. `prefix` is the first
few characters, kept in clear so a person can tell their keys apart.
"""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TimestampMixin, new_uuid


class ApiKeyScope:
    # List repositories, scans, findings and reports.
    READ = "read"
    # Start and cancel scans. Implies nothing else: a key that should also
    # read results needs `read` too.
    SCAN = "scan"
    # Dismiss findings (false positive / accepted risk) and restore them. This
    # changes the score people see and carries to later scans, so it is its
    # own scope rather than part of `scan`.
    TRIAGE = "triage"

    ALL = ("read", "scan", "triage")


class ApiKey(Base, TimestampMixin):
    __tablename__ = "api_keys"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    workspace_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    prefix: Mapped[str] = mapped_column(String(16), nullable=False)
    key_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    # Space-separated, from ApiKeyScope.ALL.
    scopes: Mapped[str] = mapped_column(String(100), nullable=False)

    # NULL: never expires.
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Revoked keys are kept, not deleted, so scans they started still say which
    # key started them.
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Set for a key made by an MCP client's OAuth consent rather than by hand.
    # Its secret is never shown; the client holds access and refresh tokens
    # that point here (app/models/oauth.py).
    oauth_client_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("oauth_clients.id", ondelete="SET NULL"), nullable=True
    )

    @property
    def scope_set(self) -> frozenset[str]:
        return frozenset(self.scopes.split())

    def __repr__(self) -> str:
        return f"<ApiKey id={self.id} prefix={self.prefix} scopes={self.scopes!r}>"
