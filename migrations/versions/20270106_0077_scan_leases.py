"""Fence scan attempts and retain removal reconciliation evidence."""
from alembic import op

revision = "20270106_0077"
down_revision = "20270105_0076"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        ALTER TABLE scan_postprocess_runs
            ADD COLUMN lease_until timestamptz,
            ADD COLUMN heartbeat_at timestamptz,
            ADD COLUMN attempt integer NOT NULL DEFAULT 0,
            ADD COLUMN cancel_requested_at timestamptz;
        CREATE INDEX scan_postprocess_expiry ON scan_postprocess_runs(lease_until)
            WHERE worker_id IS NOT NULL;
        ALTER TABLE external_operations
            ADD COLUMN execution_identity text,
            ADD COLUMN endpoint text,
            ADD COLUMN attempts integer NOT NULL DEFAULT 1,
            ADD COLUMN checks integer NOT NULL DEFAULT 0,
            ADD COLUMN checked_at timestamptz,
            ADD COLUMN check_after timestamptz NOT NULL DEFAULT now(),
            ADD COLUMN result text,
            ADD COLUMN version bigint NOT NULL DEFAULT 1;
        CREATE INDEX removal_due ON external_operations(check_after)
            WHERE state='submitted';
        ALTER TABLE external_operations ADD CONSTRAINT removal_attempts CHECK (attempts > 0);
    """)


def downgrade() -> None:
    op.execute("""
        ALTER TABLE external_operations DROP COLUMN execution_identity, DROP COLUMN endpoint,
            DROP COLUMN attempts, DROP COLUMN checks, DROP COLUMN checked_at,
            DROP COLUMN check_after, DROP COLUMN result, DROP COLUMN version;
        ALTER TABLE scan_postprocess_runs DROP COLUMN lease_until, DROP COLUMN heartbeat_at,
            DROP COLUMN attempt, DROP COLUMN cancel_requested_at;
    """)
