"""Encrypted personal MP VM connections and durable execution identity."""
from alembic import op

revision = "20261215_0059"
down_revision = "20261214_0058"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE mpvm_personal_sessions (
            user_id bigint PRIMARY KEY REFERENCES app_users(id) ON DELETE CASCADE,
            binding text NOT NULL UNIQUE,
            version uuid NOT NULL,
            ciphertext bytea NOT NULL,
            updated_at timestamptz NOT NULL DEFAULT now()
        );
        ALTER TABLE scan_postprocess_runs ADD COLUMN execution_identity text;
        ALTER TABLE vm_workflow_runs ADD COLUMN execution_identity text;
        CREATE INDEX scan_postprocess_identity ON scan_postprocess_runs(execution_identity,status);
        CREATE INDEX vm_workflow_identity ON vm_workflow_runs(execution_identity,status);
    """)


def downgrade() -> None:
    op.execute("""
        ALTER TABLE vm_workflow_runs DROP COLUMN execution_identity;
        ALTER TABLE scan_postprocess_runs DROP COLUMN execution_identity;
        DROP TABLE mpvm_personal_sessions;
    """)
