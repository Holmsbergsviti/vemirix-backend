"""Record where a repository is deployed.

Revision ID: 0005
Revises: 0004
Create Date: 2026-09-27

A scan of a repository can now also inspect the site that repository is
running, which makes the two halves of the same question one answer: the code
says the cookie is set with SameSite, the deployment says it is not.

Nullable, and setting it is gated on a verified domain. The column on its own
authorises nothing -- ownership is re-checked before every scan that uses it.
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0005"
down_revision: str | None = "0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("repos", sa.Column("deployed_url", sa.String(500), nullable=True))


def downgrade() -> None:
    op.drop_column("repos", "deployed_url")
