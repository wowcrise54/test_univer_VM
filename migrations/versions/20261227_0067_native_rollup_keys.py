"""Serialize native rollups by affected keys, including first insert and last delete."""

from alembic import op

revision = "20261227_0067"
down_revision = "20261226_0066"
branch_labels = None
depends_on = None

_GLOBAL = "PERFORM pg_advisory_xact_lock(1297106509, 1380009036);"


def _sync(keyed: bool) -> None:
    # A nested UPDATE from 0036 can change group data without changing any
    # stored finding column. Always refresh those contributions.
    changed = """
        WITH paired AS (
            SELECT o.asset_id AS old_asset, n.asset_id AS new_asset,
                   o.selector AS old_key, n.selector AS new_key,
                   pg_trigger_depth()>1 OR o.id IS NULL OR n.id IS NULL OR
                   (o.asset_id,o.selector,o.group_id)
                   IS DISTINCT FROM
                   (n.asset_id,n.selector,n.group_id) AS membership_changed,
                   (o.severity,o.cvss_score) IS DISTINCT FROM (n.severity,n.cvss_score) AS metrics_changed,
                   (o.vulnerability_id,o.cve_name,o.name,o.vulnerability_instance_id)
                   IS DISTINCT FROM
                   (n.vulnerability_id,n.cve_name,n.name,n.vulnerability_instance_id)
                   OR (o.vulnerability_json IS DISTINCT FROM n.vulnerability_json AND EXISTS (
                       SELECT FROM asset_card_vulnerability_groups g
                       WHERE g.id=n.group_id AND g.source_type='docker'
                   )) AS detail_changed
            FROM old_rows o FULL JOIN new_rows n USING(id)
        )
        SELECT array_agg(DISTINCT k.selector) FILTER (WHERE k.selector IS NOT NULL),
               array_agg(DISTINCT k.asset_id) FILTER (WHERE (membership_changed OR metrics_changed)
                                                       AND k.asset_id IS NOT NULL),
               bool_and(NOT membership_changed AND NOT detail_changed)
        INTO affected_selectors, affected_assets, metrics_only
        FROM paired CROSS JOIN LATERAL (VALUES(old_asset,old_key),(new_asset,new_key)) k(asset_id,selector)
        WHERE membership_changed OR metrics_changed OR detail_changed;
    """ if keyed else """
        SELECT array_agg(DISTINCT selector) FILTER (WHERE selector IS NOT NULL), array_agg(DISTINCT asset_id)
        INTO affected_selectors, affected_assets
        FROM (SELECT selector,asset_id FROM old_rows UNION SELECT selector,asset_id FROM new_rows) changed;
    """
    # A pure rank/score edit retains membership. Every contributing key
    # already exists and is pinned by a finding in this transaction. Project
    # just the 0037 rank and validity fields, avoiding the wide group join.
    metrics = """
            IF metrics_only AND affected_selectors IS NOT NULL THEN
                PERFORM 1 FROM vulnerability_rollup
                WHERE selector=ANY(affected_selectors) ORDER BY selector FOR NO KEY UPDATE;
                UPDATE vulnerability_rollup t
                SET severity_rank=s.severity_rank, severity_ranks=s.severity_ranks, cvss_score=s.cvss_score
                FROM (
                    SELECT selector, min(rank) AS severity_rank,
                           array_agg(DISTINCT rank ORDER BY rank) AS severity_ranks, max(cvss_score) AS cvss_score
                    FROM (
                        SELECT selector, cvss_score, CASE lower(trim(severity))
                            WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3
                            WHEN 'low' THEN 4 ELSE 5 END::smallint AS rank
                        FROM asset_card_vulnerabilities
                        WHERE selector=ANY(affected_selectors) AND coalesce(
                            nullif(trim(vulnerability_id),''), nullif(trim(cve_name),''),
                            nullif(trim(name),''), nullif(trim(vulnerability_instance_id),'')
                        ) IS NOT NULL
                    ) metrics GROUP BY selector
                ) s
                WHERE t.selector=s.selector AND (t.severity_rank,t.severity_ranks,t.cvss_score)
                    IS DISTINCT FROM (s.severity_rank,s.severity_ranks,s.cvss_score);
                affected_selectors := NULL;
            END IF;
    """ if keyed else ""
    op.execute(f"""
        CREATE OR REPLACE FUNCTION vulnerability_rollup_sync() RETURNS trigger LANGUAGE plpgsql
        {"SET jit=off" if keyed else ""} AS $$
        DECLARE affected_selectors text[]; affected_assets text[]; metrics_only boolean := false;
        BEGIN
            {"" if keyed else _GLOBAL}
            IF TG_OP='UPDATE' THEN
                {changed}
            ELSIF TG_OP='INSERT' THEN
                SELECT array_agg(DISTINCT selector) FILTER (WHERE selector IS NOT NULL), array_agg(DISTINCT asset_id)
                INTO affected_selectors, affected_assets FROM new_rows;
            ELSE
                SELECT array_agg(DISTINCT selector) FILTER (WHERE selector IS NOT NULL), array_agg(DISTINCT asset_id)
                INTO affected_selectors, affected_assets FROM old_rows;
            END IF;
            {metrics}
            IF affected_selectors IS NOT NULL THEN
                PERFORM refresh_vulnerability_rollup(affected_selectors);
            END IF;
            IF affected_assets IS NOT NULL THEN
                PERFORM refresh_vulnerability_host_rollup(affected_assets);
            END IF;
            RETURN NULL;
        END $$
    """)


def _groups(keyed: bool) -> None:
    # Serialize group metadata edits with findings entering the group. Otherwise
    # the group trigger can miss an uncommitted insert using stale Docker data.
    op.execute(f"""
        CREATE OR REPLACE FUNCTION asset_card_vulnerability_selector_sync() RETURNS trigger
        LANGUAGE plpgsql AS $$
        DECLARE group_row RECORD;
        BEGIN
            SELECT source_type, name INTO group_row FROM asset_card_vulnerability_groups
            WHERE id=NEW.group_id {"FOR SHARE" if keyed else ""};
            NEW.selector := vulnerability_selector(
                NEW.vulnerability_id, NEW.cve_name, NEW.name, NEW.vulnerability_instance_id,
                group_row.source_type, group_row.name
            );
            RETURN NEW;
        END $$
    """)
    op.execute(f"""
        CREATE OR REPLACE FUNCTION dashboard_asset_delta() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE marker text := CASE WHEN TG_TABLE_NAME='wazuh_asset_assessments' THEN '#cti' ELSE '' END;
        BEGIN
            IF TG_TABLE_NAME='asset_cards' AND TG_OP='UPDATE' THEN
                IF OLD.asset_id=NEW.asset_id AND NEW.last_seen > OLD.last_seen THEN
                    marker := '#seen';
                END IF;
            END IF;
            IF TG_TABLE_NAME='asset_card_vulnerability_groups' AND TG_OP='UPDATE' THEN
                IF NEW.source_type='docker' AND OLD.source_type=NEW.source_type
                   AND OLD.name IS NOT DISTINCT FROM NEW.name
                   AND OLD.group_json IS DISTINCT FROM NEW.group_json THEN
                    {"" if keyed else _GLOBAL}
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


_TARGETS = (
    ("vulnerability_rollup", "target_selectors", "selector",
     "severity_rank, affected_hosts, findings, affected_objects, sources, severity_ranks",
     "5, 0, 0, 0, ARRAY[]::text[], ARRAY[]::smallint[]"),
    ("vulnerability_host_rollup", "target_assets", "asset_id",
     "findings, unique_vulnerabilities, high_risk_vulnerabilities, severity_rank, sources, "
     "findings_critical, findings_high, findings_medium, findings_low, findings_unknown",
     "0, 0, 0, 5, ARRAY[]::text[], 0, 0, 0, 0, 0"),
)


def upgrade() -> None:
    # WHERE false still locks conflicting tuples. A missing key gets an
    # uncommitted zero row, replaced or deleted by 0061 in the next command.
    # No per-key advisory lock budget, lock table or hash collisions.
    for table, arg, key, required, defaults in _TARGETS:
        op.execute(f"ALTER FUNCTION refresh_{table}(text[]) RENAME TO apply_{table}")
        op.execute(f"""
            CREATE FUNCTION refresh_{table}({arg} text[]) RETURNS void LANGUAGE plpgsql AS $$
            BEGIN
                INSERT INTO {table} ({key}, {required})
                SELECT k, {defaults} FROM unnest({arg}) k WHERE k IS NOT NULL ORDER BY k
                ON CONFLICT ({key}) DO UPDATE SET findings=0 WHERE false;
                -- A separate volatile command sees the winner after a wait at READ COMMITTED.
                PERFORM apply_{table}({arg});
            END $$
        """)
    _sync(True)
    _groups(True)


def downgrade() -> None:
    _groups(False)
    _sync(False)
    for table, *_ in _TARGETS:
        op.execute(f"DROP FUNCTION refresh_{table}(text[])")
        op.execute(f"ALTER FUNCTION apply_{table}(text[]) RENAME TO refresh_{table}")
