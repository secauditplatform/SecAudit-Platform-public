"""WinRM auth method and network device transport.

Revision ID: 107_new_transports
Revises: 106_inventory_connectors
Create Date: 2026-12-20
"""

import sqlalchemy as sa
from alembic import op

revision = "107_new_transports"
down_revision = "106_inventory_connectors"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "credentials",
        sa.Column("winrm_auth", sa.String(length=16), nullable=False, server_default="ntlm"),
    )
    op.add_column("hosts", sa.Column("network_transport", sa.String(length=16), nullable=True))


def downgrade() -> None:
    op.drop_column("hosts", "network_transport")
    op.drop_column("credentials", "winrm_auth")
