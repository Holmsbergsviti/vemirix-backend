"""Live scan mode: the `live` enum value.

Revision ID: 0014
Revises: 0013
Create Date: 2026-10-15

Live (active DAST) mode was added to the application in 0013, which created the
audit table but never taught the database about the new mode. Every attempt to
start a live scan then failed with `invalid input value for enum scan_mode:
"live"`, which surfaced in the browser as a CORS error because the 500 response
carries no CORS headers.

PostgreSQL stores the mode as an enum type, so the new value is added outside
the migration's transaction (a value added inside one cannot be used until it
commits). SQLite has no enum type, so there is nothing to do there.
"""
from __future__ import annotations

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0014"
down_revision: str | None = "0013"
branch_labels = None
depends_on = None


def upgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        with op.get_context().autocommit_block():
            op.execute("ALTER TYPE scan_mode ADD VALUE IF NOT EXISTS 'live'")


def downgrade() -> None:
    # PostgreSQL cannot drop an enum value; `live` stays in the type unused, as
    # `safe`/`aggressive`/`pr` did before it.
    pass
