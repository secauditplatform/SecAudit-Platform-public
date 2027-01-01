"""Check script version history.

Revision ID: 108_check_script_versions
Revises: 107_new_transports
Create Date: 2026-12-23
"""

import sqlalchemy as sa
from alembic import op

revision = "108_check_script_versions"
down_revision = "107_new_transports"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "check_script_versions",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "check_script_id",
            sa.Integer(),
            sa.ForeignKey("check_scripts.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("source", sa.String(length=32), nullable=False),
        sa.Column("created_by", sa.String(length=128), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
    )
    op.create_index(
        "ix_check_script_versions_script",
        "check_script_versions",
        ["check_script_id", "id"],
    )


def downgrade() -> None:
    op.drop_index("ix_check_script_versions_script", table_name="check_script_versions")
    op.drop_table("check_script_versions")
