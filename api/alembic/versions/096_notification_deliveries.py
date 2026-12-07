"""Journal of notification deliveries so retries skip channels already sent.

Revision ID: 096_notification_deliveries
Revises: 095_run_celery_task_ids
Create Date: 2026-12-01
"""

import sqlalchemy as sa

from alembic import op

revision = "096_notification_deliveries"
down_revision = "095_run_celery_task_ids"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "notification_deliveries",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("channel_id", sa.Integer(), nullable=True),
        sa.Column("target_key", sa.String(length=128), nullable=False),
        sa.Column("delivery_key", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["channel_id"], ["notification_channels.id"], ondelete="SET NULL"),
    )
    op.create_index("ix_notification_deliveries_channel_id", "notification_deliveries", ["channel_id"])
    op.create_index(
        "ix_notification_deliveries_dedupe",
        "notification_deliveries",
        ["target_key", "delivery_key"],
    )


def downgrade() -> None:
    op.drop_index("ix_notification_deliveries_dedupe", table_name="notification_deliveries")
    op.drop_index("ix_notification_deliveries_channel_id", table_name="notification_deliveries")
    op.drop_table("notification_deliveries")
