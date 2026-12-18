"""Canary waves on remediation jobs and runs.

Revision ID: 103_canary_waves
Revises: 102_job_profile_lists
Create Date: 2026-12-14
"""

import sqlalchemy as sa

from alembic import op

revision = "103_canary_waves"
down_revision = "102_job_profile_lists"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "remediation_jobs",
        sa.Column("canary_enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.add_column("remediation_jobs", sa.Column("canary_environment", sa.String(length=64), nullable=True))
    op.add_column(
        "remediation_jobs",
        sa.Column("canary_percent", sa.Integer(), nullable=False, server_default="10"),
    )
    op.add_column(
        "remediation_jobs",
        sa.Column("canary_stop_percent", sa.Integer(), nullable=False, server_default="10"),
    )
    op.add_column("remediation_runs", sa.Column("host_ids", sa.JSON(), nullable=True))
    op.add_column("remediation_runs", sa.Column("wave_index", sa.Integer(), nullable=True))
    op.add_column("remediation_runs", sa.Column("wave_count", sa.Integer(), nullable=True))
    op.add_column("remediation_runs", sa.Column("wave_plan", sa.JSON(), nullable=True))
    op.add_column(
        "remediation_runs",
        sa.Column("canary_stopped", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.add_column("remediation_runs", sa.Column("error_host_count", sa.Integer(), nullable=True))


def downgrade() -> None:
    op.drop_column("remediation_runs", "error_host_count")
    op.drop_column("remediation_runs", "canary_stopped")
    op.drop_column("remediation_runs", "wave_plan")
    op.drop_column("remediation_runs", "wave_count")
    op.drop_column("remediation_runs", "wave_index")
    op.drop_column("remediation_runs", "host_ids")
    op.drop_column("remediation_jobs", "canary_stop_percent")
    op.drop_column("remediation_jobs", "canary_percent")
    op.drop_column("remediation_jobs", "canary_environment")
    op.drop_column("remediation_jobs", "canary_enabled")
