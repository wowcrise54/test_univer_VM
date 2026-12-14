"""Index normalized CVEs used to exclude existing findings from CTI analytics."""

from alembic import op

revision = "20261212_0053"
down_revision = "20261211_0052"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        "CREATE INDEX idx_asset_card_vulnerabilities_normalized_cve "
        "ON asset_card_vulnerabilities (asset_id, upper(trim(cve_name)))"
    )


def downgrade() -> None:
    op.execute("DROP INDEX idx_asset_card_vulnerabilities_normalized_cve")
