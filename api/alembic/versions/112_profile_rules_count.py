"""Cache profile rule counts so list endpoints do not read package files.

Revision ID: 112_profile_rules_count
Revises: 111_job_run_idempotency
Create Date: 2026-12-26
"""

import sqlalchemy as sa
from alembic import op

revision = "112_profile_rules_count"
down_revision = "111_job_run_idempotency"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "profiles",
        sa.Column("rules_count", sa.Integer(), nullable=False, server_default="0"),
    )
    op.execute(
        sa.text(
            """
            UPDATE profiles SET rules_count = COALESCE((
                SELECT COUNT(*) FROM rules WHERE rules.profile_id = profiles.id
            ), 0)
            """
        )
    )
    op.execute(
        sa.text(
            """
            UPDATE profiles SET rules_count = sub.cnt
            FROM (
                SELECT cs.profile_id AS profile_id, COUNT(ir.id) AS cnt
                FROM check_scripts cs
                JOIN interpreter_rules ir ON ir.check_script_id = cs.id
                GROUP BY cs.profile_id
            ) AS sub
            WHERE profiles.id = sub.profile_id AND profiles.rules_count = 0
            """
        )
    )
    op.alter_column("profiles", "rules_count", server_default=None)


def downgrade() -> None:
    op.drop_column("profiles", "rules_count")
