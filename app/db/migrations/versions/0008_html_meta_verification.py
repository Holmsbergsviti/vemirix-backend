"""Allow domain verification by HTML meta tag.

Revision ID: 0008
Revises: 0007
Create Date: 2026-10-14

A meta tag in the home page's head is the easiest proof for most sites: one
line in a layout file, no DNS console and no special path to serve. It proves
the same thing as the file method, control of what answers on the host.

PostgreSQL stores the method as an enum type, which needs the new value
added. SQLite has no enum type, so there is nothing to change there.
"""
from __future__ import annotations

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0008"
down_revision: str | None = "0007"
branch_labels = None
depends_on = None


def upgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        op.execute("ALTER TYPE verification_method ADD VALUE IF NOT EXISTS 'html_meta'")


def downgrade() -> None:
    # PostgreSQL cannot drop an enum value. Rows verified this way are reset
    # to unverified so the old code never reads a value it does not know.
    op.execute(
        "UPDATE verified_domains SET method = NULL, verified_at = NULL "
        "WHERE method = 'html_meta'"
    )
