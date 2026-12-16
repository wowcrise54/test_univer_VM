"""Normalize and retire the legacy CIRCL rule cursor."""

from alembic import op

revision = "20261210_0050"
down_revision = "20261210_0049"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("UPDATE circl_sync_state SET platform_rule_cursor = '' WHERE platform_rule_cursor IS NULL")
    op.execute("ALTER TABLE circl_sync_state DROP COLUMN IF EXISTS rule_cursor")


def downgrade() -> None:
    op.execute("ALTER TABLE circl_sync_state ADD COLUMN IF NOT EXISTS rule_cursor text DEFAULT ''")
