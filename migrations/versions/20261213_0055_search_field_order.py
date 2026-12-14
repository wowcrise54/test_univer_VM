"""Support ordered field catalog pages and per-case event history."""

from alembic import op

revision = "20261213_0055"
down_revision = "20261212_0054"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.get_context().autocommit_block():
        op.execute(
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_search_field_catalog_order "
            "ON asset_card_search_field_catalog (field_path, value_type)"
        )
        op.execute(
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_remediation_case_history "
            "ON remediation_case_events (case_id, created_at DESC, event_id DESC)"
        )


def downgrade() -> None:
    with op.get_context().autocommit_block():
        op.execute("DROP INDEX CONCURRENTLY IF EXISTS idx_remediation_case_history")
        op.execute("DROP INDEX CONCURRENTLY IF EXISTS idx_search_field_catalog_order")
