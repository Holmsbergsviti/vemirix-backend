"""
SQLAlchemy base metadata.

Purpose:
- Central place to import/register all ORM models for migrations.
- Used by Alembic to autogenerate schema changes.
"""
import uuid
from datetime import datetime

from sqlalchemy import DateTime, func
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    """Declarative base for all ORM models."""

    pass


class TimestampMixin:
    """Adds created_at and updated_at columns to any model."""

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )


def new_uuid() -> str:
    return str(uuid.uuid4())


# Import all models here so Alembic autogenerate picks them up.
# Keep this at the bottom to avoid circular imports.
from app.models import (  # noqa: F401, E402
    activity_event,
    ai_usage,
    api_key,
    finding,
    finding_suppression,
    fix_attempt,
    oauth,
    repo,
    revoked_token,
    scan_architecture,
    scan_job,
    user,
    verified_domain,
    web_scan_request,
    workspace,
)
