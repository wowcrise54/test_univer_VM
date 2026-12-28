"""Join the execution and inventory branches and journal irreversible requests."""

from alembic import op

revision = "20270104_0075"
down_revision = ("20270103_0074", "20261216_0061")
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE external_operations (
            request_key text PRIMARY KEY,
            kind text NOT NULL,
            asset_ids text[] NOT NULL,
            state text NOT NULL CHECK (state IN ('unknown','submitted','completed','failed')),
            operation_id text,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE INDEX external_unconfirmed ON external_operations(created_at)
            WHERE state IN ('unknown','submitted');
    """)


def downgrade() -> None:
    op.execute("DROP TABLE external_operations")
