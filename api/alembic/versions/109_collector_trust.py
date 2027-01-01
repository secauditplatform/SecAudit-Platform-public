"""Collector result trust: enrollments, replay protection, run ingress, version script snapshot.

Revision ID: 109_collector_trust
Revises: 108_check_script_versions
Create Date: 2026-12-23
"""

import sqlalchemy as sa
from alembic import op

revision = "109_collector_trust"
down_revision = "108_check_script_versions"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("profile_versions", sa.Column("script_snapshot", sa.JSON(), nullable=True))
    op.add_column("job_runs", sa.Column("ingress", sa.String(length=32), nullable=True))
    op.create_table(
        "collector_enrollments",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("token", sa.String(length=64), nullable=False),
        sa.Column("public_key", sa.Text(), nullable=True),
        sa.Column("created_by", sa.String(length=128), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index(
        "ix_collector_enrollments_expires", "collector_enrollments", ["expires_at"]
    )
    op.create_unique_constraint(
        "uq_collector_enrollments_token", "collector_enrollments", ["token"]
    )
    op.create_table(
        "collector_imports",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("bundle_key", sa.String(length=200), nullable=False),
        sa.Column(
            "enrollment_id",
            sa.Integer(),
            sa.ForeignKey("collector_enrollments.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("results_sha256", sa.String(length=64), nullable=False),
        sa.Column(
            "job_run_id",
            sa.Integer(),
            sa.ForeignKey("job_runs.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("imported_by", sa.String(length=128), nullable=True),
        sa.Column(
            "imported_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
    )
    op.create_unique_constraint(
        "uq_collector_import_bundle", "collector_imports", ["bundle_key"]
    )
    op.create_index(
        "ix_collector_imports_enrollment", "collector_imports", ["enrollment_id"]
    )


def downgrade() -> None:
    op.drop_index("ix_collector_imports_enrollment", table_name="collector_imports")
    op.drop_constraint("uq_collector_import_bundle", "collector_imports", type_="unique")
    op.drop_table("collector_imports")
    op.drop_constraint("uq_collector_enrollments_token", "collector_enrollments", type_="unique")
    op.drop_index("ix_collector_enrollments_expires", table_name="collector_enrollments")
    op.drop_table("collector_enrollments")
    op.drop_column("job_runs", "ingress")
    op.drop_column("profile_versions", "script_snapshot")
