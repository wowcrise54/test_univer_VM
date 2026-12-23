"""Rebuild distro and Windows projections and index PostgreSQL vendor records."""

from alembic import op

revision = "20270102_0073"
down_revision = "20270101_0072"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("CREATE INDEX circl_windows_build_idx ON circl_osv_rules(release) WHERE source='csaf_microsoft'")
    op.execute("""
        CREATE INDEX circl_postgresql_advisories_idx ON circl_vulnerabilities(cve)
        WHERE detail @> '{"affected":[{"product":"PostgreSQL"}]}'::jsonb
    """)
    op.execute("""
        UPDATE circl_osv_state SET rules_ready = false
        WHERE source IN ('osv_ubuntu', 'osv_almalinux', 'osv_rocky', 'csaf_microsoft')
    """)


def downgrade() -> None:
    op.execute("DROP INDEX circl_windows_build_idx")
    op.execute("DROP INDEX circl_postgresql_advisories_idx")
    op.execute("DELETE FROM circl_osv_rules WHERE source IN ('osv_rocky','csaf_microsoft')")
    op.execute("UPDATE circl_osv_state SET rules_ready=false WHERE source IN ('osv_ubuntu','osv_almalinux')")
