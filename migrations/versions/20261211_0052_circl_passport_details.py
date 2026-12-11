"""Reimport CIRCL records with the additional passport fields."""

from alembic import op

revision = "20261211_0052"
down_revision = "20261211_0051"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        "UPDATE circl_sync_state SET snapshot_at = NULL, synced_at = NULL "
        "WHERE source = 'cvelistv5'"
    )


def downgrade() -> None:
    pass
