"""Ignore external instance rotation in rollups with a stable vulnerability ID."""

from alembic import op

revision = "20270114_0085"
down_revision = "20270113_0084"
branch_labels = None
depends_on = None


def _update_trigger(function: str) -> None:
    op.execute("DROP TRIGGER trg_vulnerability_rollup_update ON asset_card_vulnerabilities")
    op.execute(f"""
        CREATE TRIGGER trg_vulnerability_rollup_update AFTER UPDATE ON asset_card_vulnerabilities
        REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows
        FOR EACH STATEMENT EXECUTE FUNCTION {function}()
    """)


def upgrade() -> None:
    # Preserve 0067's ordered locks, metrics-only path and nested group refresh.
    # This applies to every writer, including raw SQL. Docker JSON is still significant.
    op.execute("""
        CREATE FUNCTION vulnerability_rollup_update() RETURNS trigger LANGUAGE plpgsql SET jit=off AS $$
        DECLARE affected_selectors text[]; affected_assets text[]; metrics_only boolean;
        BEGIN
        WITH paired AS (
            SELECT o.asset_id AS old_asset, n.asset_id AS new_asset,
                   o.selector AS old_key, n.selector AS new_key,
                   pg_trigger_depth()>1 OR o.id IS NULL OR n.id IS NULL OR
                   (o.asset_id,o.selector,o.group_id)
                   IS DISTINCT FROM
                   (n.asset_id,n.selector,n.group_id) AS membership_changed,
                   (o.severity,o.cvss_score) IS DISTINCT FROM (n.severity,n.cvss_score) AS metrics_changed,
                   (o.vulnerability_id,o.cve_name,o.name)
                   IS DISTINCT FROM (n.vulnerability_id,n.cve_name,n.name)
                   -- Instance IDs only affect validity when the other identifiers
                   -- are absent. Selector changes are handled by membership_changed.
                   OR (nullif(trim(n.vulnerability_id),'') IS NULL
                       AND o.vulnerability_instance_id IS DISTINCT FROM n.vulnerability_instance_id)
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
        IF affected_selectors IS NOT NULL THEN
            PERFORM refresh_vulnerability_rollup(affected_selectors);
        END IF;
        IF affected_assets IS NOT NULL THEN
            PERFORM refresh_vulnerability_host_rollup(affected_assets);
        END IF;
        RETURN NULL;
        END $$
    """)
    _update_trigger("vulnerability_rollup_update")


def downgrade() -> None:
    _update_trigger("vulnerability_rollup_sync")
    op.execute("DROP FUNCTION vulnerability_rollup_update()")
