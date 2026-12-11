"""Rebuild CIRCL rules using platform and architecture-aware matching."""

from alembic import op

revision = "20261210_0049"
down_revision = "20261210_0048"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE circl_sync_state ADD COLUMN platform_rule_cursor text DEFAULT ''")


def downgrade() -> None:
    op.execute("ALTER TABLE circl_sync_state DROP COLUMN platform_rule_cursor")
