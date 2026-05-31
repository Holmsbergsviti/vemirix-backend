"""Initial schema — all tables.

Revision ID: 0001
Revises: 
Create Date: 2026-05-31 16:39:27
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = "0001"
down_revision: str | None = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    # ── users ──────────────────────────────────────────────────────────────────
    op.create_table(
        "users",
        sa.Column("id", sa.String, primary_key=True),
        sa.Column("email", sa.String, nullable=False, unique=True),
        sa.Column("display_name", sa.String, nullable=True),
        sa.Column("avatar_url", sa.String, nullable=True),
        sa.Column("is_active", sa.Boolean, nullable=False, server_default="true"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_users_email", "users", ["email"], unique=True)

    # ── github_identities ──────────────────────────────────────────────────────
    op.create_table(
        "github_identities",
        sa.Column("id", sa.String, primary_key=True),
        sa.Column("user_id", sa.String, sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("github_user_id", sa.Integer, nullable=False, unique=True),
        sa.Column("github_login", sa.String, nullable=False),
        sa.Column("access_token", sa.String, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )

    # ── password_identities ────────────────────────────────────────────────────
    op.create_table(
        "password_identities",
        sa.Column("id", sa.String, primary_key=True),
        sa.Column("user_id", sa.String, sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("hashed_password", sa.String, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )

    # ── workspaces ─────────────────────────────────────────────────────────────
    op.create_table(
        "workspaces",
        sa.Column("id", sa.String, primary_key=True),
        sa.Column("name", sa.String, nullable=False),
        sa.Column("slug", sa.String, nullable=False, unique=True),
        sa.Column("owner_id", sa.String, sa.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_workspaces_slug", "workspaces", ["slug"], unique=True)

    # ── workspace_members ──────────────────────────────────────────────────────
    op.create_table(
        "workspace_members",
        sa.Column("workspace_id", sa.String, sa.ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False),
        sa.Column("user_id", sa.String, sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("role", sa.String, nullable=False, server_default="member"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint("workspace_id", "user_id"),
    )

    # ── repos ──────────────────────────────────────────────────────────────────
    op.create_table(
        "repos",
        sa.Column("id", sa.String, primary_key=True),
        sa.Column("workspace_id", sa.String, sa.ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False),
        sa.Column("github_repo_id", sa.Integer, nullable=False),
        sa.Column("full_name", sa.String, nullable=False),
        sa.Column("owner", sa.String, nullable=False),
        sa.Column("name", sa.String, nullable=False),
        sa.Column("is_private", sa.Boolean, nullable=False, server_default="false"),
        sa.Column("default_branch", sa.String, nullable=False, server_default="main"),
        sa.Column("description", sa.String, nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("workspace_id", "github_repo_id", name="uq_repos_workspace_github_id"),
    )

    # ── scan_jobs ──────────────────────────────────────────────────────────────
    op.create_table(
        "scan_jobs",
        sa.Column("id", sa.String, primary_key=True),
        sa.Column("repo_id", sa.String, sa.ForeignKey("repos.id", ondelete="CASCADE"), nullable=False),
        sa.Column("status", sa.String, nullable=False, server_default="pending"),
        sa.Column("mode", sa.String, nullable=False, server_default="safe"),
        sa.Column("risk_score", sa.Integer, nullable=True),
        sa.Column("findings_count", sa.Integer, nullable=False, server_default="0"),
        sa.Column("critical_count", sa.Integer, nullable=False, server_default="0"),
        sa.Column("high_count", sa.Integer, nullable=False, server_default="0"),
        sa.Column("medium_count", sa.Integer, nullable=False, server_default="0"),
        sa.Column("low_count", sa.Integer, nullable=False, server_default="0"),
        sa.Column("commit_hash", sa.String, nullable=True),
        sa.Column("branch", sa.String, nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("error_message", sa.String, nullable=True),
        sa.Column("executive_summary", sa.Text, nullable=True),
        sa.Column("fix_plan", sa.Text, nullable=True),
        sa.Column("pdf_path", sa.String, nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_scan_jobs_repo_id", "scan_jobs", ["repo_id"])
    op.create_index("ix_scan_jobs_status", "scan_jobs", ["status"])

    # ── findings ───────────────────────────────────────────────────────────────
    op.create_table(
        "findings",
        sa.Column("id", sa.String, primary_key=True),
        sa.Column("scan_job_id", sa.String, sa.ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False),
        sa.Column("category", sa.String, nullable=False),
        sa.Column("severity", sa.String, nullable=False),
        sa.Column("confidence", sa.Float, nullable=False, server_default="1.0"),
        sa.Column("title", sa.String, nullable=False),
        sa.Column("description", sa.Text, nullable=False),
        sa.Column("file_path", sa.String, nullable=True),
        sa.Column("line_start", sa.Integer, nullable=True),
        sa.Column("line_end", sa.Integer, nullable=True),
        sa.Column("evidence", sa.Text, nullable=True),
        sa.Column("remediation", sa.Text, nullable=True),
        sa.Column("cve_id", sa.String, nullable=True),
        sa.Column("cvss_score", sa.Float, nullable=True),
        sa.Column("ai_explanation", sa.Text, nullable=True),
        sa.Column("ai_fix_step", sa.Text, nullable=True),
        sa.Column("fingerprint", sa.String, nullable=False),
        sa.Column("suppressed", sa.Boolean, nullable=False, server_default="false"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_findings_scan_job_id", "findings", ["scan_job_id"])
    op.create_index("ix_findings_fingerprint", "findings", ["fingerprint"])

    # ── ai_usage_records ───────────────────────────────────────────────────────
    op.create_table(
        "ai_usage_records",
        sa.Column("id", sa.String, primary_key=True),
        sa.Column("workspace_id", sa.String, sa.ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False),
        sa.Column("scan_job_id", sa.String, sa.ForeignKey("scan_jobs.id", ondelete="SET NULL"), nullable=True),
        sa.Column("task_name", sa.String, nullable=False),
        sa.Column("provider", sa.String, nullable=False),
        sa.Column("model_profile", sa.String, nullable=False),
        sa.Column("model_name", sa.String, nullable=False),
        sa.Column("prompt_tokens", sa.Integer, nullable=False, server_default="0"),
        sa.Column("completion_tokens", sa.Integer, nullable=False, server_default="0"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_ai_usage_workspace_id", "ai_usage_records", ["workspace_id"])


def downgrade() -> None:
    op.drop_table("ai_usage_records")
    op.drop_table("findings")
    op.drop_table("scan_jobs")
    op.drop_table("repos")
    op.drop_table("workspace_members")
    op.drop_table("workspaces")
    op.drop_table("password_identities")
    op.drop_table("github_identities")
    op.drop_table("users")
