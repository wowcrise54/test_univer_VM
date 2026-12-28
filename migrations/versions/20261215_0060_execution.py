"""Durable dispatch of manual card operations."""
from alembic import op

revision = "20261215_0060"
down_revision = "20261215_0059"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        ALTER TABLE operations ADD COLUMN execution_identity text,
            ADD COLUMN worker_assets jsonb,
            ADD COLUMN worker_cancel boolean NOT NULL DEFAULT false;
        CREATE INDEX operations_worker_pending ON operations(kind, status, created_at)
            WHERE execution_identity IS NOT NULL;
    """)


def downgrade() -> None:
    op.execute("ALTER TABLE operations DROP COLUMN execution_identity, DROP COLUMN worker_assets, DROP COLUMN worker_cancel")
