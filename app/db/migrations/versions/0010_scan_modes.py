"""Scan modes: quick, standard, deep.

Revision ID: 0010
Revises: 0009
Create Date: 2026-10-14

`safe` and `aggressive` were stored but never read: every scan ran every
scanner. They become `standard`, which is what those scans actually did.

PostgreSQL stores the mode as an enum type, so the new values are added
outside the migration's transaction (a value added inside one cannot be used
until it commits). The old values stay in the type, since PostgreSQL cannot
drop them, but no row holds them afterwards. SQLite has no enum type.
"""
from __future__ import annotations

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0010"
down_revision: str | None = "0009"
branch_labels = None
depends_on = None


def upgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        with op.get_context().autocommit_block():
            for value in ("quick", "standard", "deep"):
                op.execute(f"ALTER TYPE scan_mode ADD VALUE IF NOT EXISTS '{value}'")
        op.execute("ALTER TABLE scan_jobs ALTER COLUMN mode SET DEFAULT 'standard'")
    op.execute("UPDATE scan_jobs SET mode = 'standard' WHERE mode IN ('safe', 'aggressive')")


def downgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        op.execute("ALTER TABLE scan_jobs ALTER COLUMN mode SET DEFAULT 'safe'")
    op.execute("UPDATE scan_jobs SET mode = 'safe' WHERE mode IN ('quick', 'standard', 'deep')")
