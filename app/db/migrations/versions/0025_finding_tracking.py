"""Finding assignment and status: the finding_tracking table.

Revision ID: 0025
Revises: 0024
Create Date: 2026-12-21
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0025"
down_revision: str | None = "0024"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "finding_tracking",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "repo_id", sa.String(length=36),
            sa.ForeignKey("repos.id", ondelete="CASCADE"), nullable=False,
        ),
        sa.Column("match_key", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False, server_default="open"),
        sa.Column(
            "assignee_id", sa.String(length=36),
            sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True,
        ),
        sa.Column(
            "updated_by", sa.String(length=36),
            sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True,
        ),
        sa.Column("fixed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("reopened", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("repo_id", "match_key", name="uq_finding_tracking_repo_key"),
    )
    op.create_index("ix_finding_tracking_repo_id", "finding_tracking", ["repo_id"])
    op.create_index("ix_finding_tracking_assignee_id", "finding_tracking", ["assignee_id"])


def downgrade() -> None:
    op.drop_index("ix_finding_tracking_assignee_id", table_name="finding_tracking")
    op.drop_index("ix_finding_tracking_repo_id", table_name="finding_tracking")
    op.drop_table("finding_tracking")
