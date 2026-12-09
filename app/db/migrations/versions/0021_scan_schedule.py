"""Scheduled scans: repos.scan_schedule and repos.scheduled_by.

Revision ID: 0021
Revises: 0020
Create Date: 2026-12-09
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0021"
down_revision: str | None = "0020"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "repos",
        sa.Column("scan_schedule", sa.String(length=10), server_default="off", nullable=False),
    )
    with op.batch_alter_table("repos") as batch:
        batch.add_column(sa.Column("scheduled_by", sa.String(length=36), nullable=True))
        batch.create_foreign_key(
            "fk_repos_scheduled_by_users", "users", ["scheduled_by"], ["id"], ondelete="SET NULL",
        )


def downgrade() -> None:
    with op.batch_alter_table("repos") as batch:
        batch.drop_constraint("fk_repos_scheduled_by_users", type_="foreignkey")
        batch.drop_column("scheduled_by")
    op.drop_column("repos", "scan_schedule")
