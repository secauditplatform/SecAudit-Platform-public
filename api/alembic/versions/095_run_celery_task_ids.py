"""Widen run celery_task_id to Text for comma-separated chord shard ids.

Revision ID: 095_run_celery_task_ids
Revises: 094_profile_variables
Create Date: 2026-11-30
"""

import sqlalchemy as sa

from alembic import op

revision = "095_run_celery_task_ids"
down_revision = "094_profile_variables"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.alter_column(
        "job_runs",
        "celery_task_id",
        existing_type=sa.String(64),
        type_=sa.Text(),
        existing_nullable=True,
    )
    op.alter_column(
        "remediation_runs",
        "celery_task_id",
        existing_type=sa.String(64),
        type_=sa.Text(),
        existing_nullable=True,
    )


def downgrade() -> None:
    op.alter_column(
        "job_runs",
        "celery_task_id",
        existing_type=sa.Text(),
        type_=sa.String(64),
        existing_nullable=True,
    )
    op.alter_column(
        "remediation_runs",
        "celery_task_id",
        existing_type=sa.Text(),
        type_=sa.String(64),
        existing_nullable=True,
    )
