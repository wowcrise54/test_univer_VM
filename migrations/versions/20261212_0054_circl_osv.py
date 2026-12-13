"""Keep OSV advisories separate from CVE passports and host findings."""

from alembic import op

revision = "20261212_0054"
down_revision = "20261212_0053"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE circl_osv_advisories (
            source text NOT NULL,
            advisory_id text NOT NULL,
            modified timestamptz NOT NULL,
            cves text[] NOT NULL,
            detail jsonb NOT NULL,
            PRIMARY KEY (source, advisory_id)
        )
    """)
    op.execute("CREATE INDEX circl_osv_cves_idx ON circl_osv_advisories USING gin(cves)")
    op.execute("""
        CREATE TABLE circl_osv_state (
            source text PRIMARY KEY,
            snapshot_at timestamptz NOT NULL,
            synced_at timestamptz NOT NULL,
            records bigint NOT NULL,
            linked_records bigint NOT NULL
        )
    """)


def downgrade() -> None:
    op.execute("DROP TABLE circl_osv_state")
    op.execute("DROP TABLE circl_osv_advisories")
