"""Pull request checks through the GitHub App.

repos: pr_checks, pr_checks_by, github_installation_id.
scan_jobs: pr_number, head_sha, installation_id, check_run_id, check_state.

Revision ID: 0023
Revises: 0022
Create Date: 2026-12-21
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0023"
down_revision: str | None = "0022"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "repos",
        sa.Column("pr_checks", sa.String(length=10), nullable=False, server_default="off"),
    )
    with op.batch_alter_table("repos") as batch:
        batch.add_column(sa.Column("pr_checks_by", sa.String(length=36), nullable=True))
        batch.create_foreign_key(
            "fk_repos_pr_checks_by_users", "users", ["pr_checks_by"], ["id"], ondelete="SET NULL",
        )
    op.add_column("repos", sa.Column("github_installation_id", sa.BigInteger(), nullable=True))
    op.create_index("ix_repos_github_repo_id", "repos", ["github_repo_id"])

    op.add_column("scan_jobs", sa.Column("pr_number", sa.Integer(), nullable=True))
    op.add_column("scan_jobs", sa.Column("head_sha", sa.String(length=40), nullable=True))
    op.add_column("scan_jobs", sa.Column("installation_id", sa.BigInteger(), nullable=True))
    op.add_column("scan_jobs", sa.Column("check_run_id", sa.BigInteger(), nullable=True))
    op.add_column("scan_jobs", sa.Column("check_state", sa.String(length=10), nullable=True))
    op.create_index("ix_scan_jobs_check_state", "scan_jobs", ["check_state"])


def downgrade() -> None:
    op.drop_index("ix_scan_jobs_check_state", table_name="scan_jobs")
    for col in ("check_state", "check_run_id", "installation_id", "head_sha", "pr_number"):
        op.drop_column("scan_jobs", col)
    op.drop_index("ix_repos_github_repo_id", table_name="repos")
    op.drop_column("repos", "github_installation_id")
    with op.batch_alter_table("repos") as batch:
        batch.drop_constraint("fk_repos_pr_checks_by_users", type_="foreignkey")
        batch.drop_column("pr_checks_by")
    op.drop_column("repos", "pr_checks")
