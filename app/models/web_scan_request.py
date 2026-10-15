"""
Live-scan audit model.

Purpose:
- Records every request a Live (active DAST) scan sends to a running site, so
  there is an after-the-fact account of exactly what was probed and when.

Active scanning sends real traffic to a real site. An audit trail is a
prerequisite for doing that responsibly: if someone asks "what did Vemirix
send my site?", the answer is these rows, not a guess.

Only request metadata is stored -- method, path, response status -- never
request bodies or response contents.
"""
from __future__ import annotations

from sqlalchemy import ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TimestampMixin, new_uuid


class WebScanRequest(Base, TimestampMixin):
    __tablename__ = "web_scan_requests"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    scan_job_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    workspace_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False, index=True
    )

    host: Mapped[str] = mapped_column(String(255), nullable=False)
    method: Mapped[str] = mapped_column(String(10), nullable=False)
    path: Mapped[str] = mapped_column(String(500), nullable=False)
    # NULL when the request never got a response (blocked, timed out, refused).
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)

    def __repr__(self) -> str:
        return (
            f"<WebScanRequest {self.method} {self.host}{self.path} "
            f"-> {self.status_code}>"
        )
