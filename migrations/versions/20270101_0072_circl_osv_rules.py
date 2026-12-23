"""Index OSV package ranges separately from advisory presentation metadata."""

from alembic import op

revision = "20270101_0072"
down_revision = "20261231_0071"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE circl_canonical_retry (
            cve text PRIMARY KEY REFERENCES circl_vulnerabilities(cve) ON DELETE CASCADE,
            attempted_at timestamptz NOT NULL DEFAULT clock_timestamp()
        )
    """)
    op.execute("""
        CREATE TABLE circl_osv_rules (
            source text NOT NULL, advisory_id text NOT NULL, position integer NOT NULL,
            cve text NOT NULL, release text NOT NULL, packages text[] NOT NULL,
            versions jsonb NOT NULL,
            PRIMARY KEY (source, advisory_id, position),
            FOREIGN KEY (source, advisory_id) REFERENCES circl_osv_advisories ON DELETE CASCADE
        )
    """)
    op.execute("CREATE INDEX circl_osv_packages_idx ON circl_osv_rules USING gin(packages)")
    op.execute("CREATE INDEX circl_osv_rule_cve_idx ON circl_osv_rules (cve)")
    op.execute("ALTER TABLE circl_osv_state ADD COLUMN rules_ready boolean NOT NULL DEFAULT false")


def downgrade() -> None:
    op.execute("ALTER TABLE circl_osv_state DROP COLUMN rules_ready")
    op.execute("DROP TABLE circl_osv_rules")
    op.execute("DROP TABLE circl_canonical_retry")
