"""Auto-enforce on audit jobs and finding campaigns.

Revision ID: 104_auto_enforce_campaigns
Revises: 103_canary_waves
Create Date: 2026-12-14
"""

import sqlalchemy as sa

from alembic import op

revision = "104_auto_enforce_campaigns"
down_revision = "103_canary_waves"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "jobs",
        sa.Column("auto_enforce_enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.add_column("jobs", sa.Column("auto_enforce_rules", sa.JSON(), nullable=True))
    op.create_table(
        "finding_campaigns",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("profile_id", sa.Integer(), sa.ForeignKey("profiles.id"), nullable=False, index=True),
        sa.Column("rule_tech_name", sa.String(length=256), nullable=False),
        sa.Column("scope_site", sa.String(length=64), nullable=True),
        sa.Column("scope_environment", sa.String(length=64), nullable=True),
        sa.Column("scope_tags", sa.JSON(), nullable=True),
        sa.Column("status", sa.String(length=16), nullable=False, server_default="open"),
        sa.Column("owner_sub", sa.String(length=256), nullable=True, index=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
        ),
    )


def downgrade() -> None:
    op.drop_table("finding_campaigns")
    op.drop_column("jobs", "auto_enforce_rules")
    op.drop_column("jobs", "auto_enforce_enabled")
