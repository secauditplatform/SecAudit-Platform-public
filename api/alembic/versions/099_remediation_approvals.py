"""Remediation approvals and rule remediation risk.

Revision ID: 099_remediation_approvals
Revises: 098_directory_verify_tls_default
Create Date: 2026-12-05
"""

import sqlalchemy as sa

from alembic import op

revision = "099_remediation_approvals"
down_revision = "098_directory_verify_tls_default"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("rules", sa.Column("remediation_risk", sa.String(length=32), nullable=True))

    op.create_table(
        "remediation_approvals",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "remediation_run_id",
            sa.Integer(),
            sa.ForeignKey("remediation_runs.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("kind", sa.String(length=16), nullable=False, server_default="run"),
        sa.Column("host_id", sa.Integer(), sa.ForeignKey("hosts.id", ondelete="SET NULL"), nullable=True),
        sa.Column("status", sa.String(length=16), nullable=False, server_default="pending"),
        sa.Column("requested_by", sa.String(length=128), nullable=False),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("change_ticket", sa.String(length=128), nullable=True),
        sa.Column("decided_by", sa.String(length=128), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index(
        "ix_remediation_approvals_remediation_run_id",
        "remediation_approvals",
        ["remediation_run_id"],
    )
    op.create_index("ix_remediation_approvals_status", "remediation_approvals", ["status"])


def downgrade() -> None:
    op.drop_index("ix_remediation_approvals_status", table_name="remediation_approvals")
    op.drop_index("ix_remediation_approvals_remediation_run_id", table_name="remediation_approvals")
    op.drop_table("remediation_approvals")
    op.drop_column("rules", "remediation_risk")
