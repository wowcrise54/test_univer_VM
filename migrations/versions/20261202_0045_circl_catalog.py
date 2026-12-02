"""Store the CIRCL catalog and its sync checkpoint."""

from alembic import op

revision = "20261202_0045"
down_revision = "20261127_0044"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE circl_vulnerabilities (
            cve text PRIMARY KEY,
            source_updated_at timestamptz NOT NULL,
            detail jsonb NOT NULL
        )
    """)
    op.execute("""
        CREATE TABLE circl_sync_state (
            source text PRIMARY KEY,
            snapshot_at timestamptz,
            synced_at timestamptz,
            snapshot_rows bigint NOT NULL DEFAULT 0
        )
    """)
    op.execute("INSERT INTO circl_sync_state (source) VALUES ('cvelistv5')")
    op.execute("""
        CREATE TABLE circl_package_rules (
            cve text NOT NULL REFERENCES circl_vulnerabilities(cve) ON DELETE CASCADE,
            vendor text NOT NULL,
            release text NOT NULL,
            package_name text NOT NULL,
            rules jsonb NOT NULL,
            PRIMARY KEY (vendor, release, package_name, cve)
        )
    """)
    op.execute("CREATE INDEX circl_package_rules_cve_idx ON circl_package_rules (cve)")
    op.execute("""
        CREATE VIEW local_cti_analytics_findings AS
        SELECT findings.*,
               CASE WHEN passport_id LIKE 'circl:%' THEN 'circl' ELSE 'wazuh' END AS source_type
        FROM wazuh_analytics_findings AS findings
    """)


def downgrade() -> None:
    op.execute("DROP VIEW local_cti_analytics_findings")
    op.execute("DROP TABLE circl_package_rules")
    op.execute("DROP TABLE circl_sync_state")
    op.execute("DROP TABLE circl_vulnerabilities")
