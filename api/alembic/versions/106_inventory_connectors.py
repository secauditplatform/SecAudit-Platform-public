"""Inventory connectors and host power state.

Revision ID: 106_inventory_connectors
Revises: 105_execution_zones
Create Date: 2026-12-20
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "106_inventory_connectors"
down_revision = "105_execution_zones"
branch_labels = None
depends_on = None

jobstatus = postgresql.ENUM(
    "PENDING",
    "RUNNING",
    "COMPLETED",
    "FAILED",
    "CANCELLED",
    name="jobstatus",
    create_type=False,
)


def upgrade() -> None:
    op.execute(sa.text("ALTER TYPE assetidentitykind ADD VALUE IF NOT EXISTS 'external_id'"))
    op.add_column("hosts", sa.Column("power_state", sa.String(length=16), nullable=True))
    op.create_table(
        "inventory_sources",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("base_url", sa.String(length=512), nullable=False),
        sa.Column("username", sa.String(length=256), nullable=True),
        sa.Column("encrypted_secret", sa.Text(), nullable=False),
        sa.Column("verify_tls", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("cron_expression", sa.String(length=128), nullable=True),
        sa.Column("is_scheduled", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("last_scheduled_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("owner_sub", sa.String(length=256), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_inventory_sources_owner_sub", "inventory_sources", ["owner_sub"])
    op.create_table(
        "inventory_source_syncs",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("source_id", sa.Integer(), nullable=False),
        sa.Column("status", jobstatus, nullable=False, server_default="PENDING"),
        sa.Column("hosts_found", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("hosts_created", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("hosts_updated", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("hosts_matched", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("owner_sub", sa.String(length=256), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["source_id"], ["inventory_sources.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_inventory_source_syncs_source_id", "inventory_source_syncs", ["source_id"])
    op.create_index("ix_inventory_source_syncs_owner_sub", "inventory_source_syncs", ["owner_sub"])


def downgrade() -> None:
    op.drop_index("ix_inventory_source_syncs_owner_sub", table_name="inventory_source_syncs")
    op.drop_index("ix_inventory_source_syncs_source_id", table_name="inventory_source_syncs")
    op.drop_table("inventory_source_syncs")
    op.drop_index("ix_inventory_sources_owner_sub", table_name="inventory_sources")
    op.drop_table("inventory_sources")
    op.drop_column("hosts", "power_state")
    # PostgreSQL cannot drop a single enum value; leave external_id in place.
