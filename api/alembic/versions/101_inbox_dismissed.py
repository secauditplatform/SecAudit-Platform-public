"""Hide cleared inbox rows per user.

Revision ID: 101_inbox_dismissed
Revises: 100_run_progress_inbox
Create Date: 2026-12-09
"""

import sqlalchemy as sa

from alembic import op

revision = "101_inbox_dismissed"
down_revision = "100_run_progress_inbox"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "inbox_notification_reads",
        sa.Column("dismissed", sa.Boolean(), nullable=False, server_default=sa.false()),
    )


def downgrade() -> None:
    op.drop_column("inbox_notification_reads", "dismissed")
