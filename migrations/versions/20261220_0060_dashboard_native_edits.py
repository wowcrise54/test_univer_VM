"""Rebuild only affected rankings for native updates that preserve CTI suppression."""

from alembic import op

revision = "20261220_0060"
down_revision = "20261220_0059"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE vulnerability_dashboard_edits (
            writer xid8 DEFAULT pg_current_xact_id(), asset_id text, selector text,
            PRIMARY KEY (writer, asset_id, selector)
        )
    """)
    op.execute("""
        CREATE TABLE vulnerability_dashboard_population_hosts (
            origin text, scope text, asset_id text, severity_rank integer, cvss_score numeric,
            finding_count bigint, unique_vulnerabilities bigint, high_risk_vulnerabilities bigint,
            sources text[], PRIMARY KEY (origin, scope, asset_id)
        )
    """)
    op.execute("ALTER TABLE vulnerability_dashboard_rows ADD COLUMN cves text[]")
    op.execute("CREATE INDEX dashboard_edit_selector ON vulnerability_dashboard_rows(selector)")
    op.execute("CREATE INDEX dashboard_edit_cves ON vulnerability_dashboard_rows USING gin(cves)")
    op.execute("""
        CREATE FUNCTION dashboard_native_edits() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NOT EXISTS (SELECT FROM after_edit) THEN RETURN NULL; END IF;
            -- Changing a CVE or moving a finding can expose or hide packages.
            -- Such edits require a full refresh of the filtered CTI index.
            IF EXISTS (
                SELECT FROM before_edit o FULL JOIN after_edit n USING (id)
                WHERE o.id IS NULL OR n.id IS NULL OR
                      (o.asset_id, o.cve_name, o.selector) IS DISTINCT FROM (n.asset_id, n.cve_name, n.selector)
            ) OR EXISTS (SELECT FROM after_edit OFFSET 512) THEN
                INSERT INTO vulnerability_dashboard_dirty(writer, fixes_only)
                VALUES (pg_current_xact_id(), false) ON CONFLICT DO NOTHING;
            ELSE
                INSERT INTO vulnerability_dashboard_edits(asset_id, selector)
                SELECT DISTINCT asset_id, selector FROM after_edit WHERE selector IS NOT NULL
                ON CONFLICT DO NOTHING;
            END IF;
            INSERT INTO vulnerability_dashboard_changes(rebuild) VALUES (false) ON CONFLICT DO NOTHING;
            RETURN NULL;
        END $$
    """)
    op.execute("DROP TRIGGER invalidate_vulnerability_dashboard ON asset_card_vulnerabilities")
    op.execute("""
        CREATE TRIGGER invalidate_vulnerability_dashboard AFTER INSERT OR DELETE OR TRUNCATE
        ON asset_card_vulnerabilities FOR EACH STATEMENT EXECUTE FUNCTION mark_vulnerability_dashboard_dirty()
    """)
    op.execute("""
        CREATE TRIGGER dashboard_edit AFTER UPDATE ON asset_card_vulnerabilities
        REFERENCING OLD TABLE AS before_edit NEW TABLE AS after_edit
        FOR EACH STATEMENT EXECUTE FUNCTION dashboard_native_edits()
    """)
    # Older summaries have no per-host state to patch.
    op.execute("INSERT INTO vulnerability_dashboard_dirty(writer, fixes_only) VALUES (pg_current_xact_id(), false) ON CONFLICT DO NOTHING")


def downgrade() -> None:
    op.execute("DROP TRIGGER dashboard_edit ON asset_card_vulnerabilities")
    op.execute("DROP TRIGGER invalidate_vulnerability_dashboard ON asset_card_vulnerabilities")
    op.execute("""
        CREATE TRIGGER invalidate_vulnerability_dashboard AFTER INSERT OR DELETE OR TRUNCATE OR UPDATE
        ON asset_card_vulnerabilities FOR EACH STATEMENT EXECUTE FUNCTION mark_vulnerability_dashboard_dirty()
    """)
    op.execute("DROP FUNCTION dashboard_native_edits()")
    op.execute("DROP INDEX dashboard_edit_selector")
    op.execute("DROP INDEX dashboard_edit_cves")
    op.execute("ALTER TABLE vulnerability_dashboard_rows DROP COLUMN cves")
    op.execute("DROP TABLE vulnerability_dashboard_edits, vulnerability_dashboard_population_hosts")
    op.execute("INSERT INTO vulnerability_dashboard_dirty(writer, fixes_only) VALUES (pg_current_xact_id(), false) ON CONFLICT DO NOTHING")
