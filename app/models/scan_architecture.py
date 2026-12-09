"""
Scan architecture model.

Purpose:
- Stores the architecture map ArchLens built for one scan: services,
  components, databases, queues, outside systems, links and flows, as one JSON
  document (see app/scanners/architecture). Findings point into it by
  `Finding.arch_node_id`.

One row per scan, written by the worker. A scan whose ArchLens run failed has
no row, and the API answers 404 for its map.
"""
from __future__ import annotations

from sqlalchemy import ForeignKey, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TimestampMixin, new_uuid


class ScanArchitecture(Base, TimestampMixin):
    __tablename__ = "scan_architectures"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    scan_job_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scan_jobs.id", ondelete="CASCADE"),
        nullable=False, unique=True, index=True,
    )
    # ArchLens's own version string, from the model's meta.
    archlens_version: Mapped[str | None] = mapped_column(String(50), nullable=True)
    # The model as JSON text, paths relative to the repository root.
    model: Mapped[str] = mapped_column(Text, nullable=False)

    def __repr__(self) -> str:
        return f"<ScanArchitecture scan={self.scan_job_id}>"
