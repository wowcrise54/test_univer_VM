"""Rebuild CIRCL applicability rules from the saved catalog."""

from alembic import op

revision = "20261203_0047"
down_revision = "20261202_0046"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("UPDATE circl_sync_state SET passport_cursor = '' WHERE source = 'cvelistv5'")


def downgrade() -> None:
    pass
