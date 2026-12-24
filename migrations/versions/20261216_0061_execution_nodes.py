"""Publish singleton worker heartbeats alongside local workers."""
from alembic import op

revision = "20261216_0061"
down_revision = "20261215_0060"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        ALTER TABLE runtime_nodes DROP CONSTRAINT runtime_nodes_role_check,
        ADD CONSTRAINT runtime_nodes_role_check
        CHECK (role IN ('scheduler','worker','remote-worker','automation-worker'))
    """)


def downgrade() -> None:
    op.execute("""
        DELETE FROM runtime_nodes WHERE role IN ('remote-worker','automation-worker');
        ALTER TABLE runtime_nodes DROP CONSTRAINT runtime_nodes_role_check,
        ADD CONSTRAINT runtime_nodes_role_check CHECK (role IN ('scheduler','worker'))
    """)
