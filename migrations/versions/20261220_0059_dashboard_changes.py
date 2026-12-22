"""Track CTI contributions per host between primary dashboard updates."""

from alembic import op

from app.repositories.vulnerabilities import (
    CTI_SELECTOR_SQL,
    _severity_rank,
    cti_host_sql,
    dashboard_primary_source_sql,
)

revision = "20261220_0059"
down_revision = "20261220_0058"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE vulnerability_dashboard_changes (
            writer xid8 NOT NULL DEFAULT pg_current_xact_id(), asset_id text,
            passport_id text, rebuild boolean NOT NULL DEFAULT false,
            UNIQUE NULLS NOT DISTINCT (writer, asset_id, passport_id, rebuild)
        )
    """)
    # 0037 rewrites a single host rollup per affected native host. A change
    # can suppress a CTI match even when the native severity stays unchanged.
    op.execute("""
        CREATE FUNCTION dashboard_track_host() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP IN ('UPDATE', 'DELETE') THEN
                INSERT INTO vulnerability_dashboard_changes(asset_id) VALUES (OLD.asset_id) ON CONFLICT DO NOTHING;
            END IF;
            IF TG_OP IN ('INSERT', 'UPDATE') THEN
                INSERT INTO vulnerability_dashboard_changes(asset_id) VALUES (NEW.asset_id) ON CONFLICT DO NOTHING;
            END IF;
            RETURN NULL;
        END $$
    """)
    op.execute("""
        CREATE TRIGGER dashboard_track_host AFTER INSERT OR DELETE ON vulnerability_host_rollup
        FOR EACH ROW EXECUTE FUNCTION dashboard_track_host()
    """)
    # Statement transition tables distinguish actual inserts/deletes from
    # empty branches of an UPSERT. Queue IDs, not the assets visible to the
    # writer: an assessment may commit concurrently with a passport update.
    op.execute("""
        CREATE OR REPLACE FUNCTION mark_vulnerability_dashboard_dirty() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_NARGS > 0 THEN
                IF NOT EXISTS (SELECT FROM affected) THEN RETURN NULL; END IF;
            END IF;
            INSERT INTO vulnerability_dashboard_dirty(writer, fixes_only)
            VALUES (pg_current_xact_id(), false) ON CONFLICT DO NOTHING;
            IF TG_OP = 'TRUNCATE' THEN
                INSERT INTO vulnerability_dashboard_changes(rebuild) VALUES (true) ON CONFLICT DO NOTHING;
            ELSIF TG_TABLE_NAME = 'vulnerability_passports' THEN
                IF TG_OP = 'UPDATE' THEN
                    INSERT INTO vulnerability_dashboard_changes(passport_id)
                    VALUES (OLD.internal_id), (NEW.internal_id) ON CONFLICT DO NOTHING;
                ELSIF EXISTS (SELECT FROM affected OFFSET 2048) THEN
                    INSERT INTO vulnerability_dashboard_changes(rebuild) VALUES (true) ON CONFLICT DO NOTHING;
                ELSE
                    INSERT INTO vulnerability_dashboard_changes(passport_id)
                    SELECT internal_id FROM affected ON CONFLICT DO NOTHING;
                END IF;
            ELSIF TG_TABLE_NAME = 'asset_card_vulnerability_passports' THEN
                INSERT INTO vulnerability_dashboard_changes(rebuild) VALUES (false) ON CONFLICT DO NOTHING;
            ELSIF TG_LEVEL = 'ROW' THEN
                IF TG_OP IN ('UPDATE', 'DELETE') THEN
                    INSERT INTO vulnerability_dashboard_changes(asset_id) VALUES (OLD.asset_id) ON CONFLICT DO NOTHING;
                END IF;
                IF TG_OP IN ('INSERT', 'UPDATE') THEN
                    INSERT INTO vulnerability_dashboard_changes(asset_id) VALUES (NEW.asset_id) ON CONFLICT DO NOTHING;
                END IF;
            ELSE
                INSERT INTO vulnerability_dashboard_changes(rebuild) VALUES (false) ON CONFLICT DO NOTHING;
            END IF;
            RETURN NULL;
        END $$
    """)
    for table in ("vulnerability_passports", "asset_card_vulnerability_passports"):
        op.execute(f"DROP TRIGGER invalidate_vulnerability_dashboard ON {table}")
        op.execute(f"""
            CREATE TRIGGER invalidate_vulnerability_dashboard AFTER TRUNCATE ON {table}
            FOR EACH STATEMENT EXECUTE FUNCTION mark_vulnerability_dashboard_dirty()
        """)
        for action, rows in (("INSERT", "NEW"), ("DELETE", "OLD")):
            op.execute(f"""
                CREATE TRIGGER dashboard_{action} AFTER {action} ON {table}
                REFERENCING {rows} TABLE AS affected
                FOR EACH STATEMENT EXECUTE FUNCTION mark_vulnerability_dashboard_dirty('affected')
            """)
    op.execute("""
        CREATE TRIGGER dashboard_link_change AFTER UPDATE ON asset_card_vulnerability_passports
        FOR EACH ROW WHEN (
            (OLD.asset_vulnerability_id, OLD.passport_internal_id, OLD.match_method)
            IS DISTINCT FROM (NEW.asset_vulnerability_id, NEW.passport_internal_id, NEW.match_method)
        ) EXECUTE FUNCTION mark_vulnerability_dashboard_dirty()
    """)
    op.execute("CREATE INDEX dashboard_inventory_passport ON vulnerability_dashboard_inventory(('id:' || passport_id))")
    op.execute("""
        CREATE TRIGGER dashboard_passport_change AFTER UPDATE OF internal_id, name, severity, score
        ON vulnerability_passports FOR EACH ROW WHEN (
            (OLD.internal_id, OLD.name, OLD.severity, OLD.score)
            IS DISTINCT FROM (NEW.internal_id, NEW.name, NEW.severity, NEW.score)
        ) EXECUTE FUNCTION mark_vulnerability_dashboard_dirty()
    """)
    op.execute(f"""
        CREATE VIEW vulnerability_dashboard_compact_source AS
        SELECT 'id:' || i.passport_id AS selector, i.asset_id, i.cve_name, i.findings,
               {_severity_rank('p.severity')} AS rank,
               CASE WHEN p.score ~ '^[0-9]+([.][0-9]+)?$' THEN p.score::numeric END AS cvss_score,
               CASE WHEN starts_with(i.passport_id, 'circl:') THEN 'circl' ELSE 'wazuh' END AS source_type
        FROM vulnerability_dashboard_inventory i
        JOIN wazuh_asset_assessments a USING (asset_id)
        JOIN asset_cards c ON c.asset_id = a.asset_id AND c.last_seen = a.inventory_at
        JOIN vulnerability_passports p ON p.internal_id = i.passport_id
        WHERE NOT EXISTS (
            SELECT FROM asset_card_vulnerabilities f
            WHERE f.asset_id = i.asset_id AND upper(trim(f.cve_name)) = i.cve_name
        )
    """)
    op.execute("CREATE TABLE vulnerability_dashboard_compact AS SELECT * FROM vulnerability_dashboard_compact_source")
    op.execute("CREATE INDEX dashboard_compact_asset ON vulnerability_dashboard_compact(asset_id)")
    op.execute("CREATE INDEX dashboard_compact_selector ON vulnerability_dashboard_compact(selector, asset_id)")
    op.execute("ANALYZE vulnerability_dashboard_compact")
    for table, key, query in (("hosts", "asset_id", cti_host_sql()), ("selectors", "selector", CTI_SELECTOR_SQL)):
        op.execute(f"""
            CREATE TABLE vulnerability_dashboard_{table} AS
            WITH compact AS (SELECT * FROM vulnerability_dashboard_compact) {query}
        """)
        op.execute(f"ALTER TABLE vulnerability_dashboard_{table} ADD PRIMARY KEY ({key})")
        op.execute(f"ANALYZE vulnerability_dashboard_{table}")
    op.execute("CREATE OR REPLACE VIEW vulnerability_dashboard_primary_source AS "
               + dashboard_primary_source_sql(incremental=True))
    op.execute("""
        INSERT INTO vulnerability_dashboard_changes(writer)
        SELECT writer FROM vulnerability_dashboard_dirty WHERE primary_pending AND NOT fixes_only
    """)
    op.execute("ALTER TABLE vulnerability_dashboard_dirty DROP COLUMN primary_pending")


def downgrade() -> None:
    op.execute("ALTER TABLE vulnerability_dashboard_dirty ADD COLUMN primary_pending boolean NOT NULL DEFAULT true")
    op.execute("CREATE OR REPLACE VIEW vulnerability_dashboard_primary_source AS " + dashboard_primary_source_sql())
    op.execute("DROP TABLE vulnerability_dashboard_selectors, vulnerability_dashboard_hosts, vulnerability_dashboard_compact")
    op.execute("DROP VIEW vulnerability_dashboard_compact_source")
    op.execute("DROP INDEX dashboard_inventory_passport")
    for table in ("vulnerability_passports", "asset_card_vulnerability_passports"):
        op.execute(f"DROP TRIGGER dashboard_insert ON {table}")
        op.execute(f"DROP TRIGGER dashboard_delete ON {table}")
        op.execute(f"DROP TRIGGER invalidate_vulnerability_dashboard ON {table}")
    op.execute("DROP TRIGGER dashboard_link_change ON asset_card_vulnerability_passports")
    op.execute("""
        CREATE TRIGGER invalidate_vulnerability_dashboard AFTER INSERT OR DELETE OR TRUNCATE OR UPDATE
        ON asset_card_vulnerability_passports FOR EACH STATEMENT EXECUTE FUNCTION mark_vulnerability_dashboard_dirty()
    """)
    op.execute("DROP TRIGGER dashboard_passport_change ON vulnerability_passports")
    op.execute("""
        CREATE TRIGGER invalidate_vulnerability_dashboard AFTER INSERT OR DELETE OR TRUNCATE OR
        UPDATE OF internal_id, name, severity, score ON vulnerability_passports
        FOR EACH STATEMENT EXECUTE FUNCTION mark_vulnerability_dashboard_dirty()
    """)
    op.execute("""
        CREATE OR REPLACE FUNCTION mark_vulnerability_dashboard_dirty() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            INSERT INTO vulnerability_dashboard_dirty(writer, fixes_only)
            VALUES (pg_current_xact_id(), TG_NARGS > 0) ON CONFLICT DO NOTHING;
            RETURN NULL;
        END $$
    """)
    op.execute("DROP TRIGGER dashboard_track_host ON vulnerability_host_rollup")
    op.execute("DROP FUNCTION dashboard_track_host()")
    op.execute("DROP TABLE vulnerability_dashboard_changes")
