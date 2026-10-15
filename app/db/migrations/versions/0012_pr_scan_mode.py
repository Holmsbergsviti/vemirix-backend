"""PR scan mode: the `pr` mode value and a base_ref column.

Revision ID: 0012
Revises: 0011
Create Date: 2026-10-15

`pr` mode scans a branch against a base branch and keeps only the findings it
introduces, so a scan records which base it was diffed against.

PostgreSQL stores the mode as an enum type, so the new value is added outside
the migration's transaction (a value added inside one cannot be used until it
commits). SQLite has no enum type, so only the column is added there.
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0012"
down_revision: str | None = "0011"
branch_labels = None
depends_on = None


def upgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        with op.get_context().autocommit_block():
            op.execute("ALTER TYPE scan_mode ADD VALUE IF NOT EXISTS 'pr'")
    op.add_column("scan_jobs", sa.Column("base_ref", sa.String(length=200), nullable=True))


def downgrade() -> None:
    op.drop_column("scan_jobs", "base_ref")
    # PostgreSQL cannot drop an enum value; `pr` stays in the type unused, as
    # `safe`/`aggressive` did after 0010.
