"""Track background materialization of CIRCL passports."""

from alembic import op

revision = "20261202_0046"
down_revision = "20261202_0045"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE circl_sync_state ADD COLUMN passport_cursor text DEFAULT ''")
    op.execute("ALTER TABLE circl_sync_state ADD COLUMN passport_revision bigint NOT NULL DEFAULT 0")


def downgrade() -> None:
    op.execute("ALTER TABLE circl_sync_state DROP COLUMN passport_cursor, DROP COLUMN passport_revision")
