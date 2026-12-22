"""Bound native edit hints and compact the rebuildable dashboard cache."""

from alembic import op

revision = "20261223_0063"
down_revision = "20261222_0062"
branch_labels = None
depends_on = None


def _queue(compact: bool) -> None:
    for action, tables in (("insert", ["n"]), ("delete", ["o"]), ("update", ["o", "n"])):
        source = " UNION ALL ".join(f"SELECT asset_id, selector, cve_name FROM {name}" for name in tables)
        columns = values = ""
        conflict = "NOTHING"
        keys = "DISTINCT asset_id"
        group = ""
        if compact:
            # NULL is a whole-card invalidation, also for pre-upgrade writers.
            keys = """asset_id, CASE WHEN count(*) <= 128 AND bool_and(selector IS NOT NULL)
                      THEN array_agg(DISTINCT selector) END AS hints,
                      CASE WHEN count(*) <= 128 THEN
                          array_remove(array_agg(DISTINCT upper(trim(cve_name))), NULL)
                      END AS native_cves"""
            group = "GROUP BY asset_id"
            columns = ", hints, native_cves"
            values = ", hints, native_cves"
            conflict = """UPDATE SET hints = CASE
                WHEN cardinality(q.hints) + cardinality(excluded.hints) <= 128
                THEN q.hints || excluded.hints END,
                native_cves = CASE
                WHEN cardinality(q.native_cves) + cardinality(excluded.native_cves) <= 128
                THEN q.native_cves || excluded.native_cves END
                WHERE q.hints IS NOT NULL OR q.native_cves IS NOT NULL"""
        op.execute(f"""
            CREATE OR REPLACE FUNCTION dashboard_native_{action}() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                WITH keys AS MATERIALIZED (SELECT {keys} FROM ({source}) s {group}),
                edits AS (
                    INSERT INTO vulnerability_dashboard_edits AS q(asset_id, selector{columns})
                    SELECT asset_id, '#native'{values} FROM keys
                    ON CONFLICT (writer,asset_id,selector) DO {conflict}
                )
                INSERT INTO vulnerability_dashboard_changes(asset_id)
                SELECT asset_id FROM keys ON CONFLICT DO NOTHING;
                RETURN NULL;
            END $$
        """)


def _reset() -> None:
    # Only derived state. The published snapshot remains available until rebuilt.
    op.execute("TRUNCATE vulnerability_dashboard_parts")
    op.execute("""
        INSERT INTO vulnerability_dashboard_dirty(writer, fixes_only)
        VALUES (pg_current_xact_id(), false) ON CONFLICT DO NOTHING
    """)


def upgrade() -> None:
    op.execute("ALTER TABLE vulnerability_dashboard_edits ADD COLUMN hints text[], ADD COLUMN native_cves text[]")
    _queue(True)
    _reset()
    op.execute("""
        ALTER TABLE vulnerability_dashboard_parts
        ADD COLUMN single_object text, ADD COLUMN single_component text,
        ADD COLUMN same_direct boolean, ADD COLUMN id_from_selector boolean,
        ADD COLUMN passport_from_selector boolean
    """)


def downgrade() -> None:
    _queue(False)
    op.execute("ALTER TABLE vulnerability_dashboard_edits DROP COLUMN hints, DROP COLUMN native_cves")
    _reset()
    op.execute("""
        ALTER TABLE vulnerability_dashboard_parts
        DROP COLUMN single_object, DROP COLUMN single_component,
        DROP COLUMN same_direct, DROP COLUMN id_from_selector, DROP COLUMN passport_from_selector
    """)
