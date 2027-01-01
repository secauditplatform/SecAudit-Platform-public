"""Per-zone relay agent credentials.

Revision ID: 113_relay_agents
Revises: 112_profile_rules_count
Create Date: 2026-12-30
"""

import sqlalchemy as sa
from alembic import op

revision = "113_relay_agents"
down_revision = "112_profile_rules_count"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "relay_agents",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("zone", sa.String(length=64), nullable=False),
        sa.Column("token_hash", sa.String(length=128), nullable=False),
        sa.Column("encrypted_signing_key", sa.Text(), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False, server_default="active"),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("name"),
        sa.UniqueConstraint("token_hash"),
    )
    op.create_index("ix_relay_agents_zone", "relay_agents", ["zone"])


def downgrade() -> None:
    op.drop_index("ix_relay_agents_zone", table_name="relay_agents")
    op.drop_table("relay_agents")
