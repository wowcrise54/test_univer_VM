"""Persist runtime heartbeats and a single renewable scheduler lease."""
from alembic import op

revision = "20261214_0057"
down_revision = "20261214_0056"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE runtime_nodes (
            id uuid PRIMARY KEY,
            role text NOT NULL CHECK (role IN ('scheduler','worker')),
            kinds text[] NOT NULL DEFAULT '{}',
            seen_at timestamptz NOT NULL DEFAULT clock_timestamp()
        );
        CREATE TABLE runtime_leader (
            singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
            owner uuid NOT NULL,
            expires_at timestamptz NOT NULL,
            next_tick timestamptz NOT NULL DEFAULT '-infinity'
        );
    """)


def downgrade() -> None:
    op.drop_table("runtime_leader")
    op.drop_table("runtime_nodes")
