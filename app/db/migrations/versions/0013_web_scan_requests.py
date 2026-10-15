"""Live-scan audit log: the web_scan_requests table.

Revision ID: 0013
Revises: 0012
Create Date: 2026-10-15

Live (active DAST) mode records every request it sends to a running site, so
there is an account of what was probed. One row per request.
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0013"
down_revision: str | None = "0012"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "web_scan_requests",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("scan_job_id", sa.String(length=36), nullable=False),
        sa.Column("workspace_id", sa.String(length=36), nullable=False),
        sa.Column("host", sa.String(length=255), nullable=False),
        sa.Column("method", sa.String(length=10), nullable=False),
        sa.Column("path", sa.String(length=500), nullable=False),
        sa.Column("status_code", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["scan_job_id"], ["scan_jobs.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_web_scan_requests_scan_job_id", "web_scan_requests", ["scan_job_id"])
    op.create_index("ix_web_scan_requests_workspace_id", "web_scan_requests", ["workspace_id"])


def downgrade() -> None:
    op.drop_index("ix_web_scan_requests_workspace_id", table_name="web_scan_requests")
    op.drop_index("ix_web_scan_requests_scan_job_id", table_name="web_scan_requests")
    op.drop_table("web_scan_requests")
