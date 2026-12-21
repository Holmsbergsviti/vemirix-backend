"""AI fix pull requests: the fix_attempts table.

Revision ID: 0024
Revises: 0023
Create Date: 2026-12-21
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0024"
down_revision: str | None = "0023"
branch_labels = None
depends_on = None

_INDEXED = ("repo_id", "scan_job_id", "finding_id", "match_key", "status")


def upgrade() -> None:
    op.create_table(
        "fix_attempts",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "repo_id", sa.String(length=36),
            sa.ForeignKey("repos.id", ondelete="CASCADE"), nullable=False,
        ),
        sa.Column(
            "scan_job_id", sa.String(length=36),
            sa.ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False,
        ),
        sa.Column(
            "finding_id", sa.String(length=36),
            sa.ForeignKey("findings.id", ondelete="CASCADE"), nullable=False,
        ),
        sa.Column("match_key", sa.String(length=64), nullable=False),
        sa.Column(
            "requested_by", sa.String(length=36),
            sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True,
        ),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("verification", sa.String(length=20), nullable=True),
        sa.Column("base_branch", sa.String(length=200), nullable=False),
        sa.Column("head_branch", sa.String(length=200), nullable=True),
        sa.Column("pr_number", sa.Integer(), nullable=True),
        sa.Column("pr_url", sa.String(length=500), nullable=True),
        sa.Column("summary", sa.Text(), nullable=True),
        sa.Column("diff", sa.Text(), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    for column in _INDEXED:
        op.create_index(f"ix_fix_attempts_{column}", "fix_attempts", [column])


def downgrade() -> None:
    for column in _INDEXED:
        op.drop_index(f"ix_fix_attempts_{column}", table_name="fix_attempts")
    op.drop_table("fix_attempts")
