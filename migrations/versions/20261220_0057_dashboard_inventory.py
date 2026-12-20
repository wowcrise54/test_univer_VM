"""Normalize each assessment once and seed the unfiltered dashboard."""

from alembic import op

from app.repositories.vulnerabilities import dashboard_primary_source_sql

revision = "20261220_0057"
down_revision = "20261218_0056"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Keep raw matches independent of card freshness, native CVEs and passports.
    # A later change to any of those can make a previously hidden match visible.
    op.execute("""
        CREATE TABLE vulnerability_dashboard_inventory (
            asset_id text NOT NULL,
            passport_id text NOT NULL, cve_name text NOT NULL,
            group_ids text[] NOT NULL, object_names text[] NOT NULL,
            findings integer NOT NULL,
            PRIMARY KEY (asset_id, passport_id, cve_name),
            CHECK (findings = cardinality(group_ids) AND findings = cardinality(object_names))
        )
    """)
    op.execute("""
        CREATE FUNCTION dashboard_inventory_groups(host_id text, matches jsonb)
        RETURNS TABLE (passport_id text, cve_name text, group_ids text[], object_names text[], findings integer)
        LANGUAGE sql STABLE PARALLEL SAFE AS $$
            SELECT passport_id, cve_name,
                   array_agg(jsonb_build_array(host_id, package, version)::text ORDER BY package, version),
                   array_agg(concat_ws(' ', package, version) ORDER BY package, version),
                   count(*)::integer
            FROM (
                SELECT DISTINCT item->>'passport_id' AS passport_id,
                       upper(trim(item->>'cve')) AS cve_name,
                       item->>'package' AS package, item->>'version' AS version
                FROM jsonb_array_elements(matches) AS item
                WHERE NULLIF(trim(item->>'cve'), '') IS NOT NULL AND item->>'passport_id' IS NOT NULL
            ) packages
            GROUP BY passport_id, cve_name
        $$
    """)
    op.execute("""
        CREATE FUNCTION sync_dashboard_inventory() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'TRUNCATE' THEN
                DELETE FROM vulnerability_dashboard_inventory;
                RETURN NULL;
            END IF;
            IF TG_OP IN ('UPDATE', 'DELETE') THEN
                DELETE FROM vulnerability_dashboard_inventory WHERE asset_id = OLD.asset_id;
            END IF;
            IF TG_OP = 'DELETE' THEN
                RETURN NULL;
            END IF;
            INSERT INTO vulnerability_dashboard_inventory
            SELECT NEW.asset_id, groups.*
            FROM dashboard_inventory_groups(NEW.asset_id, NEW.result->'matches') groups;
            RETURN NULL;
        END $$
    """)
    op.execute("""
        CREATE TRIGGER dashboard_inventory_write AFTER INSERT OR DELETE ON wazuh_asset_assessments
        FOR EACH ROW EXECUTE FUNCTION sync_dashboard_inventory()
    """)
    op.execute("""
        CREATE TRIGGER dashboard_inventory_truncate AFTER TRUNCATE ON wazuh_asset_assessments
        FOR EACH STATEMENT EXECUTE FUNCTION sync_dashboard_inventory()
    """)
    op.execute("""
        CREATE TRIGGER dashboard_inventory_update AFTER UPDATE ON wazuh_asset_assessments
        FOR EACH ROW WHEN (OLD.asset_id IS DISTINCT FROM NEW.asset_id OR
                           OLD.result->'matches' IS DISTINCT FROM NEW.result->'matches')
        EXECUTE FUNCTION sync_dashboard_inventory()
    """)
    op.execute("""
        INSERT INTO vulnerability_dashboard_inventory
        SELECT a.asset_id, groups.*
        FROM wazuh_asset_assessments a
        CROSS JOIN LATERAL dashboard_inventory_groups(a.asset_id, a.result->'matches') groups
    """)
    op.execute("ANALYZE vulnerability_dashboard_inventory")
    op.execute("""
        CREATE VIEW vulnerability_dashboard_current_cti AS
        WITH passports AS MATERIALIZED (
            SELECT ids.passport_id, p.name, p.severity, p.score
            FROM (SELECT DISTINCT passport_id FROM vulnerability_dashboard_inventory) ids
            CROSS JOIN LATERAL (
                SELECT name, severity, score FROM vulnerability_passports
                WHERE internal_id = ids.passport_id LIMIT 1
            ) p
        )
        SELECT i.*, p.name, p.severity, p.score
        FROM vulnerability_dashboard_inventory i
        JOIN passports p USING (passport_id)
        JOIN wazuh_asset_assessments a USING (asset_id)
        JOIN asset_cards c ON c.asset_id = a.asset_id AND c.last_seen = a.inventory_at
        WHERE NOT EXISTS (
            SELECT 1 FROM asset_card_vulnerabilities f
            WHERE f.asset_id = i.asset_id AND upper(trim(f.cve_name)) = i.cve_name
        )
    """)
    op.execute("CREATE VIEW vulnerability_dashboard_primary_source AS " + dashboard_primary_source_sql())
    op.execute("""
        CREATE TABLE vulnerability_dashboard_primary (
            singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
            built_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
            hosts_total bigint NOT NULL, affected_hosts bigint NOT NULL,
            high_risk_hosts bigint NOT NULL, findings bigint NOT NULL, complete boolean NOT NULL,
            payload jsonb NOT NULL
        )
    """)
    op.execute("""
        ALTER TABLE vulnerability_dashboard_dirty
        ADD COLUMN primary_pending boolean NOT NULL DEFAULT true
    """)
    # Writers cannot enter the dirty table until this migration commits.
    # Existing markers still require rebuilding the filtered populations.
    op.execute("UPDATE vulnerability_dashboard_dirty SET primary_pending = false")
    op.execute("""
        INSERT INTO vulnerability_dashboard_primary
            (hosts_total, affected_hosts, high_risk_hosts, findings, complete, payload)
        SELECT * FROM vulnerability_dashboard_primary_source
    """)


def downgrade() -> None:
    op.execute("ALTER TABLE vulnerability_dashboard_dirty DROP COLUMN primary_pending")
    op.execute("DROP TABLE vulnerability_dashboard_primary")
    op.execute("DROP VIEW vulnerability_dashboard_primary_source")
    op.execute("DROP VIEW vulnerability_dashboard_current_cti")
    op.execute("DROP TRIGGER dashboard_inventory_truncate ON wazuh_asset_assessments")
    op.execute("DROP TRIGGER dashboard_inventory_write ON wazuh_asset_assessments")
    op.execute("DROP TRIGGER dashboard_inventory_update ON wazuh_asset_assessments")
    op.execute("DROP FUNCTION sync_dashboard_inventory()")
    op.execute("DROP FUNCTION dashboard_inventory_groups(text, jsonb)")
    op.execute("DROP TABLE vulnerability_dashboard_inventory")
