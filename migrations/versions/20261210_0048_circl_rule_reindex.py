"""Reindex saved CIRCL rules with a cursor independent of legacy workers."""

from alembic import op

revision = "20261210_0048"
down_revision = "20261203_0047"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE circl_sync_state ADD COLUMN rule_cursor text DEFAULT ''")


def downgrade() -> None:
    op.execute("ALTER TABLE circl_sync_state DROP COLUMN rule_cursor")
