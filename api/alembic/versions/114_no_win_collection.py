"""Rewrite stored Windows playbooks off ansible.windows collection modules.

Revision ID: 114_no_win_collection
Revises: 113_relay_agents
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

from secaudit_core.connectivity_playbook import upgrade_connectivity_check_content
from secaudit_core.playbook_windows import rewrite_windows_collection_playbook

revision: str = "114_no_win_collection"
down_revision: Union[str, None] = "113_relay_agents"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    conn = op.get_bind()
    rows = conn.execute(sa.text("SELECT id, content FROM playbooks")).fetchall()
    for row in rows:
        rewritten = rewrite_windows_collection_playbook(
            upgrade_connectivity_check_content(row.content)
        )
        if rewritten == (row.content or "").replace("\r\n", "\n"):
            continue
        conn.execute(
            sa.text(
                """
                UPDATE playbooks
                SET content = :content, updated_at = CURRENT_TIMESTAMP
                WHERE id = :id
                """
            ),
            {"content": rewritten, "id": row.id},
        )


def downgrade() -> None:
    # Collection modules are not restored: images no longer ship ansible.windows.
    return
