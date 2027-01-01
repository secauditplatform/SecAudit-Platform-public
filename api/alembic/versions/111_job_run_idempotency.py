"""Store Idempotency-Key on compliance job runs.

Revision ID: 111_job_run_idempotency
Revises: 110_check_outputs
Create Date: 2026-12-26
"""

import sqlalchemy as sa
from alembic import op

revision = "111_job_run_idempotency"
down_revision = "110_check_outputs"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("job_runs", sa.Column("idempotency_key", sa.String(length=128), nullable=True))
    op.create_index("ix_job_runs_idempotency_key", "job_runs", ["job_id", "idempotency_key"])


def downgrade() -> None:
    op.drop_index("ix_job_runs_idempotency_key", table_name="job_runs")
    op.drop_column("job_runs", "idempotency_key")
