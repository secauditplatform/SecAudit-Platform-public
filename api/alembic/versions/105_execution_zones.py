"""Execution zones: zone label on hosts and runs.

Revision ID: 105_execution_zones
Revises: 104_auto_enforce_campaigns
Create Date: 2026-12-15
"""

import sqlalchemy as sa

from alembic import op

revision = "105_execution_zones"
down_revision = "104_auto_enforce_campaigns"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("hosts", sa.Column("zone", sa.String(length=64), nullable=True))
    op.create_index("ix_hosts_zone", "hosts", ["zone"])
    op.add_column("job_runs", sa.Column("zone", sa.String(length=64), nullable=True))
    op.create_index("ix_job_runs_zone", "job_runs", ["zone"])


def downgrade() -> None:
    op.drop_index("ix_job_runs_zone", table_name="job_runs")
    op.drop_column("job_runs", "zone")
    op.drop_index("ix_hosts_zone", table_name="hosts")
    op.drop_column("hosts", "zone")
