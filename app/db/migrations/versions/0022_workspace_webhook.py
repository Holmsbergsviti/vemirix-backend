"""Workspace webhook: workspaces.webhook_url and webhook_secret.

Revision ID: 0022
Revises: 0021
Create Date: 2026-12-09
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0022"
down_revision: str | None = "0021"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("workspaces", sa.Column("webhook_url", sa.String(length=500), nullable=True))
    op.add_column("workspaces", sa.Column("webhook_secret", sa.String(length=500), nullable=True))


def downgrade() -> None:
    op.drop_column("workspaces", "webhook_secret")
    op.drop_column("workspaces", "webhook_url")
