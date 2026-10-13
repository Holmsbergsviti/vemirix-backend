"""Record which commit a git-history finding was read from.

Revision ID: 0006
Revises: 0005
Create Date: 2026-10-13

Scans now walk git history for credentials that were removed from the code but
are still readable in old commits. Those findings point at a file and line that
may no longer exist, so the commit is what makes them actionable.

Nullable: every finding from the current checkout leaves it empty.
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0006"
down_revision: str | None = "0005"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("findings", sa.Column("commit_sha", sa.String(40), nullable=True))


def downgrade() -> None:
    op.drop_column("findings", "commit_sha")
