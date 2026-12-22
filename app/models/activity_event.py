"""
Activity log model.

Purpose:
- One row per thing someone did in a workspace: signed in, invited a member,
  connected a repository, started a scan, dismissed a finding, created an
  API key... Owners and admins read it, filter it and export it (CSV / JSON)
  for audits.
- Append-only. Nothing in the app updates or deletes a row, except the daily
  prune of rows older than the retention period.

The actor's and target's names are copied in when the event is written, so the
log still reads correctly after a member leaves or a repository is removed.
`details` holds only small, non-secret facts (a mode, a role, a status):
never a token, a key, a webhook secret or finding evidence.
"""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import JSON, DateTime, ForeignKey, Index, String, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, new_uuid


class ActorKind:
    USER = "user"
    # A workspace API key (or an MCP connector, which resolves to a key).
    API_KEY = "api_key"
    # Vemirix itself: a scheduled scan, a GitHub pull request event.
    SYSTEM = "system"

    ALL = (USER, API_KEY, SYSTEM)


class ActivityEvent(Base):
    __tablename__ = "activity_events"
    __table_args__ = (
        Index("ix_activity_events_workspace_created", "workspace_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    workspace_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    # "repo.connected", "member.role_changed", ... See activity_service.ACTIONS.
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    actor_kind: Mapped[str] = mapped_column(String(16), nullable=False, default=ActorKind.USER)
    # Null for system events, or once the user's account is deleted.
    actor_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    actor_name: Mapped[str] = mapped_column(String(320), nullable=False, default="")
    # What it was done to: "repo", "member", "scan", "finding", "api_key", ...
    target_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    target_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    target_name: Mapped[str | None] = mapped_column(String(400), nullable=True)
    details: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    def __repr__(self) -> str:
        return f"<ActivityEvent {self.action} ws={self.workspace_id}>"
