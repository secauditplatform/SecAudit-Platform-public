"""Job-run host progress and the in-app notification inbox.

Revision ID: 100_run_progress_inbox
Revises: 099_remediation_approvals
Create Date: 2026-12-09
"""

import sqlalchemy as sa

from alembic import op

revision = "100_run_progress_inbox"
down_revision = "099_remediation_approvals"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("job_runs", sa.Column("hosts_total", sa.Integer(), nullable=True))
    op.add_column("job_runs", sa.Column("hosts_done", sa.Integer(), nullable=True))
    op.add_column("job_runs", sa.Column("hosts_failed", sa.Integer(), nullable=True))
    op.create_table(
        "job_run_hosts",
        sa.Column("job_run_id", sa.Integer(), sa.ForeignKey("job_runs.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("host_id", sa.Integer(), sa.ForeignKey("hosts.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("status", sa.String(length=16), nullable=False, server_default="pending"),
    )
    op.create_table(
        "inbox_notifications",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("dedupe_key", sa.String(length=160), nullable=False),
        sa.Column("job_name", sa.String(length=256), nullable=True),
        sa.Column("run_id", sa.Integer(), nullable=True),
        sa.Column("waiver_id", sa.Integer(), nullable=True),
        sa.Column("rule_name", sa.String(length=256), nullable=True),
        sa.Column("days_left", sa.Integer(), nullable=True),
        sa.Column("href", sa.String(length=256), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("dedupe_key", name="uq_inbox_notifications_dedupe"),
    )
    op.create_table(
        "inbox_notification_reads",
        sa.Column(
            "notification_id",
            sa.Integer(),
            sa.ForeignKey("inbox_notifications.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("user_sub", sa.String(length=256), primary_key=True),
        sa.Column("read_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("inbox_notification_reads")
    op.drop_table("inbox_notifications")
    op.drop_table("job_run_hosts")
    op.drop_column("job_runs", "hosts_failed")
    op.drop_column("job_runs", "hosts_done")
    op.drop_column("job_runs", "hosts_total")
