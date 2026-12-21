"""Persist asset contributions and split out dashboard arrays."""

from alembic import op

revision = "20261222_0062"
down_revision = "20261221_0061"
branch_labels = None
depends_on = None

_ARRAYS = "components sources docker_containers docker_images native_passports direct_passports cves".split()


def _invalidate() -> None:
    op.execute("""
        INSERT INTO vulnerability_dashboard_dirty(writer, fixes_only)
        VALUES (pg_current_xact_id(), false) ON CONFLICT DO NOTHING
    """)


def _native_queue(ivm: bool) -> None:
    # Asset snapshots already contain both sides of moves. Keep writer in the
    # queue key so a concurrent commit cannot disappear behind another batch.
    for action, tables in (("insert", ["n"]), ("delete", ["o"]), ("update", ["o", "n"])):
        columns = "asset_id" if ivm else "asset_id, selector"
        source = " UNION ALL ".join(f"SELECT {columns} FROM {name}" for name in tables)
        marker = "'#native'" if ivm else "coalesce(selector,'')"
        op.execute(f"""
            CREATE OR REPLACE FUNCTION dashboard_native_{action}() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                WITH keys AS MATERIALIZED (SELECT DISTINCT {columns} FROM ({source}) s),
                edits AS (
                    INSERT INTO vulnerability_dashboard_edits(asset_id, selector)
                    SELECT asset_id, {marker} FROM keys ON CONFLICT DO NOTHING
                )
                INSERT INTO vulnerability_dashboard_changes(asset_id)
                SELECT DISTINCT asset_id FROM keys ON CONFLICT DO NOTHING;
                RETURN NULL;
            END $$
        """)


def upgrade() -> None:
    op.execute("""
        CREATE TABLE vulnerability_dashboard_parts (
            asset_id text, selector text, source_type text, severity text, fix_scope text,
            findings bigint NOT NULL CHECK (findings > 0), severity_rank smallint NOT NULL,
            cvss_score numeric, vulnerability_id text, cve text, name text, passport_id text,
            objects text[], components text[], containers text[], images text[],
            native_passports text[], direct_passports text[], cves text[],
            PRIMARY KEY (asset_id, selector, source_type, severity, fix_scope)
        )
    """)
    op.execute("CREATE INDEX dashboard_parts_selector ON vulnerability_dashboard_parts(selector)")
    op.execute("""
        CREATE TABLE vulnerability_dashboard_refs (
            origin text, scope text, cve text, refs bigint NOT NULL CHECK (refs > 0),
            PRIMARY KEY (origin, scope, cve)
        )
    """)
    columns = ", ".join(_ARRAYS)
    op.execute(f"""
        CREATE TABLE vulnerability_dashboard_details AS
        SELECT selector, origin, scope, {columns} FROM vulnerability_dashboard_rows
    """)
    op.execute("ALTER TABLE vulnerability_dashboard_details ADD PRIMARY KEY (selector, origin, scope)")
    op.execute("ALTER TABLE vulnerability_dashboard_rows " + ", ".join(f"DROP COLUMN {c}" for c in _ARRAYS))
    _native_queue(True)
    _invalidate()


def downgrade() -> None:
    _native_queue(False)
    op.execute("ALTER TABLE vulnerability_dashboard_rows " + ", ".join(f"ADD COLUMN {c} text[]" for c in _ARRAYS))
    assignments = ", ".join(f"{c}=d.{c}" for c in _ARRAYS)
    op.execute(f"""
        UPDATE vulnerability_dashboard_rows r SET {assignments}
        FROM vulnerability_dashboard_details d
        WHERE (r.selector,r.origin,r.scope)=(d.selector,d.origin,d.scope)
    """)
    op.execute("CREATE INDEX dashboard_edit_cves ON vulnerability_dashboard_rows USING gin(cves)")
    for table in ("details", "refs", "parts"):
        op.execute(f"DROP TABLE vulnerability_dashboard_{table}")
    _invalidate()
