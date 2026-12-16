"""Rebuild CIRCL package rules using Debian release advisories."""

from alembic import op

revision = "20261211_0051"
down_revision = "20261210_0050"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("UPDATE circl_sync_state SET platform_rule_cursor = '' WHERE source = 'cvelistv5'")


def downgrade() -> None:
    op.execute("UPDATE circl_sync_state SET platform_rule_cursor = '' WHERE source = 'cvelistv5'")
