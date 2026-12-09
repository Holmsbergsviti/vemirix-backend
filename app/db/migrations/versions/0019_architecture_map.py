"""Architecture map: scan_architectures, findings.arch_node_id, the `logic` category.

Revision ID: 0019
Revises: 0018
Create Date: 2026-12-09

ArchLens runs on every scan. Its model of the application is stored per scan in
scan_architectures, each finding records where it sits on that map
(arch_node_id), and its logic checks report findings in a new `logic` category.

PostgreSQL stores the category as an enum type, so the new value is added
outside the migration's transaction (a value added inside one cannot be used
until it commits). SQLite has no enum type, so there is nothing to do there.
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0019"
down_revision: str | None = "0018"
branch_labels = None
depends_on = None


def upgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        with op.get_context().autocommit_block():
            op.execute("ALTER TYPE finding_category ADD VALUE IF NOT EXISTS 'logic'")

    op.add_column("findings", sa.Column("arch_node_id", sa.String(length=300), nullable=True))

    op.create_table(
        "scan_architectures",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("scan_job_id", sa.String(length=36), nullable=False),
        sa.Column("archlens_version", sa.String(length=50), nullable=True),
        sa.Column("model", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["scan_job_id"], ["scan_jobs.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_scan_architectures_scan_job_id", "scan_architectures", ["scan_job_id"], unique=True,
    )


def downgrade() -> None:
    op.drop_index("ix_scan_architectures_scan_job_id", table_name="scan_architectures")
    op.drop_table("scan_architectures")
    op.drop_column("findings", "arch_node_id")
    # PostgreSQL cannot drop an enum value; `logic` stays in the type unused.
