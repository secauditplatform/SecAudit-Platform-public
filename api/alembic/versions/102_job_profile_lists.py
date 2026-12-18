"""Ordered extra profiles for audit and remediation jobs.

Revision ID: 102_job_profile_lists
Revises: 101_inbox_dismissed
Create Date: 2026-12-09
"""

import sqlalchemy as sa

from alembic import op

revision = "102_job_profile_lists"
down_revision = "101_inbox_dismissed"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "job_profiles",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("job_id", sa.Integer(), sa.ForeignKey("jobs.id", ondelete="CASCADE"), nullable=False),
        sa.Column("profile_id", sa.Integer(), sa.ForeignKey("profiles.id", ondelete="CASCADE"), nullable=False),
        sa.Column(
            "profile_version_id",
            sa.Integer(),
            sa.ForeignKey("profile_versions.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("position", sa.Integer(), nullable=False, server_default="0"),
        sa.UniqueConstraint("job_id", "profile_id", name="uq_job_profile"),
    )
    op.create_index("ix_job_profiles_job_id", "job_profiles", ["job_id"])
    op.create_table(
        "remediation_job_profiles",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "job_id",
            sa.Integer(),
            sa.ForeignKey("remediation_jobs.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("profile_id", sa.Integer(), sa.ForeignKey("profiles.id", ondelete="CASCADE"), nullable=False),
        sa.Column(
            "remediation_script_id",
            sa.Integer(),
            sa.ForeignKey("check_scripts.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("position", sa.Integer(), nullable=False, server_default="0"),
        sa.UniqueConstraint("job_id", "profile_id", name="uq_remediation_job_profile"),
    )
    op.create_index("ix_remediation_job_profiles_job_id", "remediation_job_profiles", ["job_id"])
    op.add_column("job_runs", sa.Column("profile_id", sa.Integer(), sa.ForeignKey("profiles.id", ondelete="SET NULL"), nullable=True))
    op.add_column(
        "remediation_runs",
        sa.Column("profile_id", sa.Integer(), sa.ForeignKey("profiles.id", ondelete="SET NULL"), nullable=True),
    )
    op.add_column(
        "remediation_runs",
        sa.Column(
            "remediation_script_id",
            sa.Integer(),
            sa.ForeignKey("check_scripts.id", ondelete="SET NULL"),
            nullable=True,
        ),
    )


def downgrade() -> None:
    op.drop_column("remediation_runs", "remediation_script_id")
    op.drop_column("remediation_runs", "profile_id")
    op.drop_column("job_runs", "profile_id")
    op.drop_index("ix_remediation_job_profiles_job_id", table_name="remediation_job_profiles")
    op.drop_table("remediation_job_profiles")
    op.drop_index("ix_job_profiles_job_id", table_name="job_profiles")
    op.drop_table("job_profiles")
