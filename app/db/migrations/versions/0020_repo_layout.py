"""Repository layout: pinned, position (drag order) and group_name on repos.

Revision ID: 0020
Revises: 0019
Create Date: 2026-12-09

Lets a workspace pin repositories, drag them into its own order and file them
under named groups. Shared by every member of the workspace.
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0020"
down_revision: str | None = "0019"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "repos",
        sa.Column("pinned", sa.Boolean(), server_default=sa.false(), nullable=False),
    )
    op.add_column("repos", sa.Column("position", sa.Integer(), nullable=True))
    op.add_column("repos", sa.Column("group_name", sa.String(length=80), nullable=True))


def downgrade() -> None:
    op.drop_column("repos", "group_name")
    op.drop_column("repos", "position")
    op.drop_column("repos", "pinned")
