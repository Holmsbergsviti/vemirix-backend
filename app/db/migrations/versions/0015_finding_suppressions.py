"""Dismissed findings that stay dismissed: the finding_suppressions table.

Revision ID: 0015
Revises: 0014
Create Date: 2026-10-28

A person can dismiss a finding as a false positive or an accepted risk. The
dismissal is stored per repository and applied to every later scan of it.
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0015"
down_revision: str | None = "0014"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "finding_suppressions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("repo_id", sa.String(length=36), nullable=False),
        sa.Column("match_key", sa.String(length=64), nullable=False),
        sa.Column("category", sa.String(length=50), nullable=False),
        sa.Column("title", sa.String(length=500), nullable=False),
        sa.Column("file_path", sa.String(length=500), nullable=True),
        sa.Column(
            "kind",
            sa.Enum("false_positive", "accepted_risk", name="suppression_kind"),
            nullable=False,
        ),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column("created_by", sa.String(length=36), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["repo_id"], ["repos.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("repo_id", "match_key", name="uq_finding_suppressions_repo_key"),
    )
    op.create_index("ix_finding_suppressions_repo_id", "finding_suppressions", ["repo_id"])


def downgrade() -> None:
    op.drop_index("ix_finding_suppressions_repo_id", table_name="finding_suppressions")
    op.drop_table("finding_suppressions")
    sa.Enum(name="suppression_kind").drop(op.get_bind(), checkfirst=True)
