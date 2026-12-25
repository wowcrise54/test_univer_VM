"""Propagate trace metadata independently of business payload versions."""
from alembic import op

revision = "20270110_0081"
down_revision = "20270109_0080"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        ALTER TABLE runtime_jobs ADD COLUMN traceparent varchar(55);
        ALTER TABLE runtime_outbox ADD COLUMN traceparent varchar(55);
        ALTER TABLE runtime_outbox ALTER COLUMN traceparent
            SET DEFAULT nullif(current_setting('mpvm.traceparent',true),'');
        ALTER TABLE operations ADD COLUMN traceparent varchar(55);
    """)


def downgrade() -> None:
    op.execute("""
        ALTER TABLE operations DROP COLUMN traceparent;
        ALTER TABLE runtime_outbox DROP COLUMN traceparent;
        ALTER TABLE runtime_jobs DROP COLUMN traceparent;
    """)
