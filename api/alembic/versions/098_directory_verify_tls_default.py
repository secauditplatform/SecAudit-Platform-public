"""Directory sources verify TLS by default when StartTLS is used.

Revision ID: 098_directory_verify_tls_default
Revises: 097_waiver_rules_report_scope
Create Date: 2026-12-05
"""

import sqlalchemy as sa

from alembic import op

revision = "098_directory_verify_tls_default"
down_revision = "097_waiver_rules_report_scope"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.alter_column(
        "directory_sources",
        "verify_tls",
        server_default=sa.text("true"),
        existing_type=sa.Boolean(),
        existing_nullable=False,
    )


def downgrade() -> None:
    op.alter_column(
        "directory_sources",
        "verify_tls",
        server_default=sa.text("false"),
        existing_type=sa.Boolean(),
        existing_nullable=False,
    )
