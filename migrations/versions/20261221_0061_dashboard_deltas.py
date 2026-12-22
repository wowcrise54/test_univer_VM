"""Track both sides of native edits and synchronize only changed aggregate rows."""

from alembic import op

revision = "20261221_0061"
down_revision = "20261220_0060"
branch_labels = None
depends_on = None

_ROLLUPS = {
    "vulnerability_rollup": (
        "selector", "target_selectors",
        "vulnerability_id cve name severity_rank cvss_score affected_hosts findings affected_objects "
        "components sources docker_containers docker_images severity_ranks cves",
    ),
    "vulnerability_host_rollup": (
        "asset_id", "target_assets",
        "findings unique_vulnerabilities high_risk_vulnerabilities severity_rank cvss_score sources "
        "findings_critical findings_high findings_medium findings_low findings_unknown",
    ),
}
_KEYS = {
    "compact": "asset_id, selector, cve_name",
    "hosts": "asset_id",
    "selectors": "selector",
    "cti": "asset_id, passport_id, cve_name",
}


def _rollups(incremental: bool) -> None:
    for table, (key, arg, fields) in _ROLLUPS.items():
        columns = fields.split()
        names = ", ".join([key, *columns])
        if incremental:
            updates = ", ".join(f"{c}=excluded.{c}" for c in columns)
            body = f"""
                WITH incoming AS MATERIALIZED (
                    SELECT {names} FROM {table}_source WHERE {key} = ANY({arg})
                ), removed AS (
                    DELETE FROM {table} t WHERE t.{key} = ANY({arg})
                    AND NOT EXISTS (SELECT FROM incoming i WHERE i.{key} = t.{key})
                )
                INSERT INTO {table} AS t ({names}) SELECT * FROM incoming
                ON CONFLICT ({key}) DO UPDATE SET {updates}
                WHERE t.* IS DISTINCT FROM excluded.*;
            """
        else:
            body = f"""
                DELETE FROM {table} WHERE {key} = ANY({arg});
                INSERT INTO {table} ({names}) SELECT {names} FROM {table}_source WHERE {key} = ANY({arg});
            """
        op.execute(f"""
            CREATE OR REPLACE FUNCTION refresh_{table}({arg} text[]) RETURNS void
            LANGUAGE plpgsql AS $$ BEGIN {body} END $$
        """)


def _asset_triggers(incremental: bool) -> None:
    target = "dashboard_asset_delta" if incremental else "mark_vulnerability_dashboard_dirty"
    for table, name, action in (
        ("asset_cards", "dashboard_card_write", "INSERT OR DELETE"),
        ("asset_cards", "dashboard_card_change", "UPDATE OF asset_id, last_seen"),
        ("wazuh_asset_assessments", "invalidate_vulnerability_dashboard", "INSERT OR DELETE"),
        ("wazuh_asset_assessments", "invalidate_vulnerability_dashboard_matches", "UPDATE"),
    ):
        condition = ""
        if action.startswith("UPDATE"):
            extra = ("OLD.last_seen IS DISTINCT FROM NEW.last_seen" if table == "asset_cards" else
                     "OLD.inventory_at IS DISTINCT FROM NEW.inventory_at OR "
                     "OLD.result->'matches' IS DISTINCT FROM NEW.result->'matches'")
            condition = f"WHEN (OLD.asset_id IS DISTINCT FROM NEW.asset_id OR {extra})"
        op.execute(f"DROP TRIGGER {name} ON {table}")
        op.execute(f"""
            CREATE TRIGGER {name} AFTER {action} ON {table} FOR EACH ROW {condition}
            EXECUTE FUNCTION {target}()
        """)
    for table in ("asset_card_vulnerabilities", "asset_card_vulnerability_groups"):
        op.execute(f"DROP TRIGGER invalidate_vulnerability_dashboard ON {table}")
        action = "TRUNCATE" if incremental else "INSERT OR DELETE OR TRUNCATE"
        if not incremental and table.endswith("groups"):
            action += " OR UPDATE"
        op.execute(f"""
            CREATE TRIGGER invalidate_vulnerability_dashboard AFTER {action} ON {table}
            FOR EACH STATEMENT EXECUTE FUNCTION mark_vulnerability_dashboard_dirty()
        """)


def _link_triggers(incremental: bool) -> None:
    table = "asset_card_vulnerability_passports"
    for action, transition in (("insert", "NEW"), ("delete", "OLD")):
        op.execute(f"DROP TRIGGER dashboard_{action} ON {table}")
        function = "dashboard_link_delta()" if incremental else "mark_vulnerability_dashboard_dirty('affected')"
        op.execute(f"""
            CREATE TRIGGER dashboard_{action} AFTER {action} ON {table}
            REFERENCING {transition} TABLE AS affected FOR EACH STATEMENT EXECUTE FUNCTION {function}
        """)
    op.execute(f"DROP TRIGGER dashboard_link_change ON {table}")
    target = "dashboard_link_delta" if incremental else "mark_vulnerability_dashboard_dirty"
    op.execute(f"""
        CREATE TRIGGER dashboard_link_change AFTER UPDATE ON {table} FOR EACH ROW WHEN (
            (OLD.asset_vulnerability_id, OLD.passport_internal_id, OLD.match_method)
            IS DISTINCT FROM (NEW.asset_vulnerability_id, NEW.passport_internal_id, NEW.match_method)
        ) EXECUTE FUNCTION {target}()
    """)


def upgrade() -> None:
    # Tables are maintained by a single builder. Keep reads available during index creation.
    with op.get_context().autocommit_block():
        for name, keys in _KEYS.items():
            op.execute(f"CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS dashboard_delta_{name} "
                       f"ON vulnerability_dashboard_{name} ({keys})")
    _rollups(True)
    op.execute("DROP TRIGGER dashboard_track_host ON vulnerability_host_rollup")
    op.execute("DROP TRIGGER dashboard_edit ON asset_card_vulnerabilities")
    # The host rollup may stay numerically equal while CTI suppression changes.
    for action, refs, source in (
        ("insert", "NEW TABLE AS n", "SELECT asset_id, selector FROM n"),
        ("delete", "OLD TABLE AS o", "SELECT asset_id, selector FROM o"),
        ("update", "OLD TABLE AS o NEW TABLE AS n",
         "SELECT asset_id, selector FROM o UNION ALL SELECT asset_id, selector FROM n"),
    ):
        op.execute(f"""
            CREATE FUNCTION dashboard_native_{action}() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                WITH keys AS MATERIALIZED (SELECT DISTINCT asset_id, selector FROM ({source}) s),
                edits AS (
                    INSERT INTO vulnerability_dashboard_edits(asset_id, selector)
                    SELECT asset_id, coalesce(selector, '') FROM keys ON CONFLICT DO NOTHING
                )
                INSERT INTO vulnerability_dashboard_changes(asset_id)
                SELECT DISTINCT asset_id FROM keys ON CONFLICT DO NOTHING;
                RETURN NULL;
            END $$
        """)
        op.execute(f"""
            CREATE TRIGGER dashboard_delta_{action} AFTER {action} ON asset_card_vulnerabilities
            REFERENCING {refs} FOR EACH STATEMENT EXECUTE FUNCTION dashboard_native_{action}()
        """)
    # Empty selector means refresh all native selectors of this host (e.g. last_seen).
    # CTI membership is diffed separately, so an assessment needs no native expansion.
    op.execute("""
        CREATE FUNCTION dashboard_asset_delta() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE marker text := CASE WHEN TG_TABLE_NAME='wazuh_asset_assessments' THEN '#cti' ELSE '' END;
        BEGIN
            IF TG_TABLE_NAME='asset_cards' AND TG_OP='UPDATE' THEN
                IF OLD.asset_id=NEW.asset_id AND NEW.last_seen > OLD.last_seen THEN
                    marker := '#seen';
                END IF;
            END IF;
            IF TG_TABLE_NAME='asset_card_vulnerability_groups' AND TG_OP='UPDATE' THEN
                -- 0036 already refreshes native rows on a source/name change.
                -- A Docker fallback can change without touching any finding.
                IF NEW.source_type='docker' AND OLD.source_type=NEW.source_type
                   AND OLD.name IS NOT DISTINCT FROM NEW.name
                   AND OLD.group_json IS DISTINCT FROM NEW.group_json THEN
                    PERFORM pg_advisory_xact_lock(1297106509, 1380009036);
                    PERFORM refresh_vulnerability_rollup(ARRAY(
                        SELECT DISTINCT selector FROM asset_card_vulnerabilities
                        WHERE group_id=NEW.id AND selector IS NOT NULL
                    ));
                END IF;
            END IF;
            IF TG_OP <> 'INSERT' THEN
                INSERT INTO vulnerability_dashboard_changes(asset_id) VALUES (OLD.asset_id) ON CONFLICT DO NOTHING;
                INSERT INTO vulnerability_dashboard_edits(asset_id,selector) VALUES (OLD.asset_id,marker)
                ON CONFLICT DO NOTHING;
            END IF;
            IF TG_OP <> 'DELETE' THEN
                INSERT INTO vulnerability_dashboard_changes(asset_id) VALUES (NEW.asset_id) ON CONFLICT DO NOTHING;
                INSERT INTO vulnerability_dashboard_edits(asset_id,selector) VALUES (NEW.asset_id,marker)
                ON CONFLICT DO NOTHING;
            END IF;
            RETURN NULL;
        END $$
    """)
    _asset_triggers(True)
    # A cascaded deletion with no surviving parent is already tracked by the native trigger.
    op.execute("""
        CREATE FUNCTION dashboard_link_delta() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'UPDATE' THEN
                INSERT INTO vulnerability_dashboard_edits(asset_id, selector)
                SELECT DISTINCT asset_id, coalesce(selector, '') FROM asset_card_vulnerabilities
                WHERE id IN (OLD.asset_vulnerability_id, NEW.asset_vulnerability_id) ON CONFLICT DO NOTHING;
            ELSE
                IF NOT EXISTS (SELECT FROM affected) THEN RETURN NULL; END IF;
                INSERT INTO vulnerability_dashboard_edits(asset_id, selector)
                SELECT DISTINCT f.asset_id, coalesce(f.selector, '') FROM affected a
                JOIN asset_card_vulnerabilities f ON f.id = a.asset_vulnerability_id ON CONFLICT DO NOTHING;
            END IF;
            INSERT INTO vulnerability_dashboard_changes(rebuild) VALUES(false) ON CONFLICT DO NOTHING;
            RETURN NULL;
        END $$
    """)
    _link_triggers(True)
    op.execute("""
        CREATE TRIGGER dashboard_group_delta AFTER INSERT OR DELETE OR UPDATE ON asset_card_vulnerability_groups
        FOR EACH ROW EXECUTE FUNCTION dashboard_asset_delta()
    """)
    op.execute("""
        CREATE OR REPLACE FUNCTION sync_dashboard_inventory() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'TRUNCATE' THEN
                DELETE FROM vulnerability_dashboard_inventory;
                RETURN NULL;
            END IF;
            IF TG_OP = 'DELETE' OR (TG_OP = 'UPDATE' AND OLD.asset_id <> NEW.asset_id) THEN
                DELETE FROM vulnerability_dashboard_inventory WHERE asset_id = OLD.asset_id;
                IF TG_OP = 'DELETE' THEN RETURN NULL; END IF;
            END IF;
            WITH incoming AS MATERIALIZED (
                SELECT NEW.asset_id AS asset_id, g.*
                FROM dashboard_inventory_groups(NEW.asset_id, NEW.result->'matches') g
            ), removed AS (
                DELETE FROM vulnerability_dashboard_inventory t WHERE asset_id=NEW.asset_id
                AND NOT EXISTS (SELECT FROM incoming i WHERE (i.passport_id,i.cve_name)=(t.passport_id,t.cve_name))
            )
            INSERT INTO vulnerability_dashboard_inventory AS t SELECT * FROM incoming
            ON CONFLICT (asset_id, passport_id, cve_name) DO UPDATE SET
                group_ids=excluded.group_ids, object_names=excluded.object_names, findings=excluded.findings
            WHERE t.* IS DISTINCT FROM excluded.*;
            RETURN NULL;
        END $$
    """)


def downgrade() -> None:
    # Older readers cannot interpret asset markers. Force one complete synchronized build.
    op.execute("INSERT INTO vulnerability_dashboard_dirty(writer,fixes_only) "
               "VALUES(pg_current_xact_id(),false) ON CONFLICT DO NOTHING")
    op.execute("INSERT INTO vulnerability_dashboard_changes(rebuild) VALUES(true)")
    op.execute("""
        CREATE OR REPLACE FUNCTION sync_dashboard_inventory() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP='TRUNCATE' THEN DELETE FROM vulnerability_dashboard_inventory; RETURN NULL; END IF;
            IF TG_OP <> 'INSERT' THEN DELETE FROM vulnerability_dashboard_inventory WHERE asset_id=OLD.asset_id; END IF;
            IF TG_OP <> 'DELETE' THEN
                INSERT INTO vulnerability_dashboard_inventory
                SELECT NEW.asset_id, g.* FROM dashboard_inventory_groups(NEW.asset_id, NEW.result->'matches') g;
            END IF;
            RETURN NULL;
        END $$
    """)
    op.execute("DROP TRIGGER dashboard_group_delta ON asset_card_vulnerability_groups")
    _asset_triggers(False)
    _link_triggers(False)
    op.execute("DROP FUNCTION dashboard_link_delta()")
    op.execute("DROP FUNCTION dashboard_asset_delta()")
    for action in ("insert", "update", "delete"):
        op.execute(f"DROP TRIGGER dashboard_delta_{action} ON asset_card_vulnerabilities")
        op.execute(f"DROP FUNCTION dashboard_native_{action}()")
    op.execute("""
        CREATE TRIGGER dashboard_edit AFTER UPDATE ON asset_card_vulnerabilities
        REFERENCING OLD TABLE AS before_edit NEW TABLE AS after_edit
        FOR EACH STATEMENT EXECUTE FUNCTION dashboard_native_edits()
    """)
    op.execute("""
        CREATE TRIGGER dashboard_track_host AFTER INSERT OR DELETE ON vulnerability_host_rollup
        FOR EACH ROW EXECUTE FUNCTION dashboard_track_host()
    """)
    _rollups(False)
    for name in _KEYS:
        op.execute(f"DROP INDEX dashboard_delta_{name}")
