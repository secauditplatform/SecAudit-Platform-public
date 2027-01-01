"""Check outputs table + re-audit default (former R&D 3.3.4 / 3.3.7).

Revision ID: 110_check_outputs
Revises: 109_collector_trust
Create Date: 2026-12-24
"""

import sqlalchemy as sa
from alembic import op

revision = "110_check_outputs"
down_revision = "109_collector_trust"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "check_outputs",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "job_run_id",
            sa.Integer(),
            sa.ForeignKey("job_runs.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "host_id",
            sa.Integer(),
            sa.ForeignKey("hosts.id"),
            nullable=False,
        ),
        sa.Column("output", sa.Text(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.UniqueConstraint("job_run_id", "host_id", name="uq_check_output_run_host"),
    )
    op.create_index("ix_check_outputs_run", "check_outputs", ["job_run_id"])
    op.create_index("ix_check_outputs_host", "check_outputs", ["host_id"])
    op.add_column(
        "check_results",
        sa.Column("output_id", sa.Integer(), nullable=True),
    )
    op.create_foreign_key(
        "fk_check_results_output",
        "check_results",
        "check_outputs",
        ["output_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_index("ix_check_results_output_id", "check_results", ["output_id"])
    # Re-audit after remediation ships enabled (R&D 3.3.7).
    op.alter_column(
        "remediation_jobs",
        "auto_recheck_failed",
        existing_type=sa.Boolean(),
        server_default=sa.text("true"),
        nullable=False,
    )
    op.execute("UPDATE remediation_jobs SET auto_recheck_failed = true WHERE auto_recheck_failed = false")


def downgrade() -> None:
    op.alter_column(
        "remediation_jobs",
        "auto_recheck_failed",
        existing_type=sa.Boolean(),
        server_default=sa.text("false"),
        nullable=False,
    )
    op.drop_index("ix_check_results_output_id", table_name="check_results")
    op.drop_constraint("fk_check_results_output", "check_results", type_="foreignkey")
    op.drop_column("check_results", "output_id")
    op.drop_index("ix_check_outputs_host", table_name="check_outputs")
    op.drop_index("ix_check_outputs_run", table_name="check_outputs")
    op.drop_table("check_outputs")
