"""Store only Docker overrides and tune vacuum on high churn projections."""

from importlib import import_module

from alembic import op
from sqlalchemy import text

revision = "20261228_0068"
down_revision = "20261227_0067"
branch_labels = None
depends_on = None

# Keep 0037's validity, severity and DISTINCT rules identical on both paths.
_base = import_module("migrations.versions.20261106_0037_vulnerability_rollup")
_JOIN = "LEFT JOIN vulnerability_docker_fields docker ON docker.finding_id=finding.id"
_CONTAINER = "coalesce(docker.container_name, vulnerability_group.docker_container_name)"
_IMAGE = "coalesce(docker.image_name, vulnerability_group.docker_image_name, docker.image_fallback)"

# Dynamic thresholds grow with the population. Do not adjust global workers
# or force a rewrite to repack old pages. Free space applies to new pages.
_STORAGE = {
    "asset_card_vulnerabilities": (90, 0.03),
    "asset_card_vulnerability_passports": (90, 0.05),
    "asset_card_search_fields": (None, 0.02),
    "asset_card_software_inventory": (90, 0.05),
    "vulnerability_dashboard_changes": (None, 0.02),
    "vulnerability_dashboard_edits": (None, 0.02),
    "primary_native_keys": (None, 0.02),
}


def _storage(enable: bool) -> None:
    for table, (fill, scale) in _STORAGE.items():
        settings = {"autovacuum_vacuum_scale_factor": scale, "autovacuum_analyze_scale_factor": scale}
        if fill:
            settings["fillfactor"] = fill
        # Respect table-specific settings installed by the operator.
        current = dict(op.get_bind().execute(text("""
            SELECT option_name, option_value
            FROM pg_class c CROSS JOIN LATERAL pg_options_to_table(c.reloptions)
            WHERE c.oid=to_regclass(:table)
        """), {"table": table}).all())
        if enable:
            settings = {k: v for k, v in settings.items() if k not in current}
            if not settings:
                continue
            values = ", ".join(f"{key}={value}" for key, value in settings.items())
            op.execute(f"ALTER TABLE {table} SET ({values})")
        else:
            reset = [k for k, v in settings.items() if current.get(k) == str(v)]
            if reset:
                op.execute(f"ALTER TABLE {table} RESET ({', '.join(reset)})")


def _project(source: str) -> str:
    # Parse once per changed Docker finding. Image ID must stay below the
    # group's image name, even when the latter changes independently.
    return f"""
        WITH parsed AS MATERIALIZED (
            SELECT f.id, f.vulnerability_json::jsonb AS doc FROM ({source}) f
            JOIN asset_card_vulnerability_groups g ON g.id=f.group_id WHERE g.source_type='docker'
        )
        SELECT id, coalesce(nullif(doc->>'container_name',''), nullif(doc#>>'{{docker_container,container_name}}','')),
               nullif(doc#>>'{{docker_image,image_name}}',''),
               coalesce(nullif(doc->>'image_id',''), nullif(doc#>>'{{docker_image,image_key}}',''))
        FROM parsed
    """


def upgrade() -> None:
    # Populate under the same write barrier as trigger installation. The
    # large findings heap and its indexes are never rewritten by the backfill.
    op.execute("LOCK TABLE asset_card_vulnerability_groups, asset_card_vulnerabilities IN SHARE ROW EXCLUSIVE MODE")
    op.execute("""
        ALTER TABLE asset_card_vulnerability_groups
        ADD COLUMN docker_container_name text GENERATED ALWAYS AS (
            CASE WHEN source_type='docker' THEN coalesce(nullif(group_json::jsonb->>'container_name',''),
                                                        nullif(name,'')) END
        ) STORED,
        ADD COLUMN docker_image_name text GENERATED ALWAYS AS (
            CASE WHEN source_type='docker' THEN nullif(group_json::jsonb->>'image_name','') END
        ) STORED
    """)
    op.execute("""
        CREATE TABLE vulnerability_docker_fields (
            finding_id bigint PRIMARY KEY REFERENCES asset_card_vulnerabilities(id) ON DELETE CASCADE ON UPDATE CASCADE,
            container_name text, image_name text, image_fallback text
        )
    """)
    op.execute("INSERT INTO vulnerability_docker_fields " + _project("SELECT * FROM asset_card_vulnerabilities"))
    op.execute("ANALYZE vulnerability_docker_fields")
    # 0036 issues a nested selector update on source changes, even when
    # finding JSON and group ID do not change. Fire before the rollup trigger.
    op.execute(f"""
        CREATE FUNCTION dashboard_docker_insert() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            INSERT INTO vulnerability_docker_fields {_project("SELECT * FROM n")};
            RETURN NULL;
        END $$
    """)
    op.execute("""
        CREATE TRIGGER dashboard_docker_insert AFTER INSERT ON asset_card_vulnerabilities
        REFERENCING NEW TABLE AS n FOR EACH STATEMENT EXECUTE FUNCTION dashboard_docker_insert()
    """)
    changed = """
        SELECT n.id, n.group_id, n.vulnerability_json
        FROM n LEFT JOIN o ON n.id=o.id
        WHERE pg_trigger_depth()>1 OR o.id IS NULL OR n.group_id<>o.group_id
           OR n.vulnerability_json IS DISTINCT FROM o.vulnerability_json
    """
    op.execute(f"""
        CREATE FUNCTION dashboard_docker_update() RETURNS trigger LANGUAGE plpgsql SET jit=off AS $$
        BEGIN
            WITH changed AS MATERIALIZED ({changed}),
            incoming(finding_id,container_name,image_name,image_fallback) AS MATERIALIZED (
                {_project("SELECT * FROM changed")}
            ), removed AS (
                DELETE FROM vulnerability_docker_fields d USING changed c
                WHERE d.finding_id=c.id AND NOT EXISTS (SELECT FROM incoming i WHERE i.finding_id=c.id)
            )
            INSERT INTO vulnerability_docker_fields AS d SELECT * FROM incoming
            ON CONFLICT(finding_id) DO UPDATE SET container_name=excluded.container_name,
                image_name=excluded.image_name, image_fallback=excluded.image_fallback
            WHERE d.* IS DISTINCT FROM excluded.*;
            RETURN NULL;
        END $$
    """)
    op.execute("""
        CREATE TRIGGER dashboard_docker_update AFTER UPDATE ON asset_card_vulnerabilities
        REFERENCING OLD TABLE AS o NEW TABLE AS n FOR EACH STATEMENT EXECUTE FUNCTION dashboard_docker_update()
    """)
    view = _base.SELECTOR_VIEW_SQL.replace(_base.CONTAINER_NAME_SQL, _CONTAINER).replace(_base.IMAGE_NAME_SQL, _IMAGE)
    op.execute(view.replace("WHERE " + _base.VALID_FINDING_SQL, _JOIN + " WHERE " + _base.VALID_FINDING_SQL))
    _storage(True)


def downgrade() -> None:
    _storage(False)
    op.execute(_base.SELECTOR_VIEW_SQL)
    for action in ("insert", "update"):
        op.execute(f"DROP TRIGGER dashboard_docker_{action} ON asset_card_vulnerabilities")
        op.execute(f"DROP FUNCTION dashboard_docker_{action}()")
    op.execute("DROP TABLE vulnerability_docker_fields")
    op.execute("ALTER TABLE asset_card_vulnerability_groups DROP COLUMN docker_container_name, DROP COLUMN docker_image_name")
