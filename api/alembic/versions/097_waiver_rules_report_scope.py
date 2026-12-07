"""Waiver rule lists and scheduled reports by site, environment, or profile.

Revision ID: 097_waiver_rules_report_scope
Revises: 096_notification_deliveries
Create Date: 2026-12-02
"""

import sqlalchemy as sa

from alembic import op

revision = "097_waiver_rules_report_scope"
down_revision = "096_notification_deliveries"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("compliance_waivers", sa.Column("rule_tech_names", sa.JSON(), nullable=True))
    op.alter_column("scheduled_reports", "job_id", existing_type=sa.Integer(), nullable=True)
    op.add_column("scheduled_reports", sa.Column("scope_site", sa.String(length=64), nullable=True))
    op.add_column(
        "scheduled_reports", sa.Column("scope_environment", sa.String(length=64), nullable=True)
    )
    op.add_column("scheduled_reports", sa.Column("profile_id", sa.Integer(), nullable=True))
    op.create_foreign_key(
        "fk_scheduled_reports_profile_id",
        "scheduled_reports",
        "profiles",
        ["profile_id"],
        ["id"],
        ondelete="SET NULL",
    )


def downgrade() -> None:
    op.drop_constraint("fk_scheduled_reports_profile_id", "scheduled_reports", type_="foreignkey")
    op.drop_column("scheduled_reports", "profile_id")
    op.drop_column("scheduled_reports", "scope_environment")
    op.drop_column("scheduled_reports", "scope_site")
    op.alter_column("scheduled_reports", "job_id", existing_type=sa.Integer(), nullable=False)
    op.drop_column("compliance_waivers", "rule_tech_names")
