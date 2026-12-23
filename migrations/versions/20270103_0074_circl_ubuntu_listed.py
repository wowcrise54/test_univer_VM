"""Rebuild Ubuntu projections for enumerated affected versions."""

from alembic import op

revision = "20270103_0074"
down_revision = "20270102_0073"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("UPDATE circl_osv_state SET rules_ready=false WHERE source='osv_ubuntu'")


def downgrade() -> None:
    op.execute("DELETE FROM circl_osv_rules WHERE source='osv_ubuntu' AND versions->0 ? 'listed_versions'")
    op.execute("UPDATE circl_osv_state SET rules_ready=false WHERE source='osv_ubuntu'")
