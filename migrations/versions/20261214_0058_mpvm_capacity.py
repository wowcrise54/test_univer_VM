"""Coordinate outbound MP VM requests across API and worker processes."""
from alembic import op

revision = "20261214_0058"
down_revision = "20261214_0057"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE mpvm_capacity (
            endpoint text PRIMARY KEY,
            capacity integer NOT NULL CHECK (capacity > 0),
            turn integer NOT NULL DEFAULT 0,
            changed_at timestamptz NOT NULL DEFAULT '-infinity'
        );
        CREATE TABLE mpvm_permits (
            id uuid PRIMARY KEY,
            endpoint text NOT NULL REFERENCES mpvm_capacity(endpoint),
            lane text NOT NULL,
            requested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
            running boolean NOT NULL DEFAULT false,
            expires_at timestamptz NOT NULL
        );
        CREATE INDEX mpvm_permits_queue ON mpvm_permits(endpoint, running, requested_at);
    """)


def downgrade() -> None:
    op.drop_table("mpvm_permits")
    op.drop_table("mpvm_capacity")
