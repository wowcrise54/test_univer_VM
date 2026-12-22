"""Private Primary IVM. Only the Primary worker writes the derived tables."""

from typing import Any

from .vulnerabilities import (
    _SUMMARY_TOP_SELECT,
    _VALID_FINDING_SQL,
    VULNERABILITY_SEVERITIES,
    _filtered_findings_cte,
    _severity_rank,
)


def _replace(conn: Any, table: str, keys: str, key: str, fields: str, source: str) -> None:
    """Keep signed old/new contributions until all dependent counters are updated."""
    names = ", ".join([key, *fields.split()])
    updates = ", ".join(f"{f}=excluded.{f}" for f in fields.split())
    conn.execute(f"""
        CREATE TEMP TABLE {table}_delta ON COMMIT DROP AS
        WITH previous AS MATERIALIZED (SELECT t.* FROM {table} t JOIN {keys} USING ({key})),
        incoming ({names}) AS MATERIALIZED ({source})
        SELECT -1 AS sign, d.* FROM (TABLE previous EXCEPT TABLE incoming) d
        UNION ALL SELECT 1, d.* FROM (TABLE incoming EXCEPT TABLE previous) d
    """)
    conn.execute(f"""
        WITH removed AS (
            DELETE FROM {table} t USING {table}_delta d WHERE d.sign=-1 AND t.{key}=d.{key}
            AND NOT EXISTS (SELECT FROM {table}_delta n WHERE n.sign=1 AND n.{key}=d.{key})
        )
        INSERT INTO {table} ({names}) SELECT {names} FROM {table}_delta WHERE sign=1
        ON CONFLICT ({key}) DO UPDATE SET {updates}
    """)


def _selectors(conn: Any) -> None:
    # Re-evaluate the intersection even when the global native count stayed
    # equal (e.g. moving a finding between two hosts). CTI rank is per selector.
    conn.execute(f"""
        WITH incoming AS MATERIALIZED (
            SELECT k.selector, n.asset_id, c.severity_rank <= 2 AND n.high_risk AS both_high
            FROM primary_keys k JOIN vulnerability_dashboard_selectors c USING (selector)
            JOIN vulnerability_rollup r USING (selector)
            CROSS JOIN LATERAL (
                SELECT finding.asset_id, bool_or({_severity_rank("finding.severity")} <= 2) AS high_risk
                FROM asset_card_vulnerabilities finding
                WHERE finding.selector=k.selector AND {_VALID_FINDING_SQL}
                GROUP BY finding.asset_id
            ) n
            WHERE EXISTS (SELECT FROM vulnerability_dashboard_compact m
                          WHERE m.selector=k.selector AND m.asset_id=n.asset_id)
        ), removed AS (
            DELETE FROM primary_shared s USING primary_keys k WHERE s.selector=k.selector
            AND NOT EXISTS (SELECT FROM incoming i WHERE (i.selector,i.asset_id)=(s.selector,s.asset_id))
            RETURNING asset_id
        ), written AS (
            INSERT INTO primary_shared AS s SELECT * FROM incoming
            ON CONFLICT (selector,asset_id) DO UPDATE SET both_high=excluded.both_high
            WHERE s.both_high IS DISTINCT FROM excluded.both_high RETURNING asset_id
        )
        INSERT INTO primary_assets SELECT * FROM removed UNION SELECT * FROM written ON CONFLICT DO NOTHING
    """)
    _replace(conn, "primary_selectors", "primary_keys", "selector",
             "affected_hosts findings severity_rank severity_ranks cves", """
        SELECT k.selector, coalesce(n.affected_hosts,0)::bigint + coalesce(c.affected_hosts,0)
                   - (SELECT count(*) FROM primary_shared s WHERE s.selector=k.selector),
               (coalesce(n.findings,0) + coalesce(c.findings,0))::bigint,
               least(n.severity_rank,c.severity_rank)::smallint,
               (n.severity_ranks || c.severity_ranks)::smallint[],
               ARRAY(SELECT DISTINCT v FROM unnest(n.cves || c.cves) v ORDER BY v)
        FROM primary_keys k LEFT JOIN vulnerability_rollup n USING(selector)
        LEFT JOIN vulnerability_dashboard_selectors c USING(selector)
        WHERE n.selector IS NOT NULL OR c.selector IS NOT NULL
    """)


def _refs(conn: Any) -> int:
    # Apply net changes before counting zero crossings. A CVE migrating
    # between selectors in one batch must not disappear or be counted twice.
    return conn.execute("""
        WITH weights AS (
            SELECT v AS cve, sum(sign) AS weight FROM primary_selectors_delta, unnest(cves) v
            GROUP BY v HAVING sum(sign) <> 0
        ), changes AS MATERIALIZED (
            SELECT cve, r.refs IS NULL AS added, coalesce(r.refs,0)+w.weight AS refs
            FROM weights w LEFT JOIN primary_refs r USING(cve)
        ), removed AS (
            DELETE FROM primary_refs r USING changes c WHERE c.refs=0 AND c.cve=r.cve RETURNING 1
        ), written AS (
            INSERT INTO primary_refs SELECT cve, refs FROM changes WHERE refs<>0
            ON CONFLICT(cve) DO UPDATE SET refs=excluded.refs
        )
        SELECT count(*) FILTER (WHERE added) - (SELECT count(*) FROM removed) AS delta FROM changes
    """).fetchone()["delta"]


def _cards(conn: Any) -> None:
    counts = ", ".join(
        f"(coalesce(n.findings_{s},0)+coalesce(c.findings_{s},0))::bigint" for s in VULNERABILITY_SEVERITIES
    )
    fields = " ".join(f"findings_{s}" for s in VULNERABILITY_SEVERITIES)
    _replace(conn, "primary_cards", "primary_assets", "asset_id",
             "last_seen truncated_groups finding_count unique_vulnerabilities high_risk_vulnerabilities "
             f"severity_rank cvss_score sources {fields}", f"""
        SELECT a.asset_id, a.last_seen,
               (SELECT count(*) FROM asset_card_vulnerability_groups g WHERE g.asset_id=a.asset_id AND g.truncated),
               (coalesce(n.findings,0)+coalesce(c.findings,0))::bigint,
               coalesce(n.unique_vulnerabilities,0)::bigint+coalesce(c.unique_vulnerabilities,0)-d.duplicates,
               coalesce(n.high_risk_vulnerabilities,0)::bigint+coalesce(c.high_risk_vulnerabilities,0)-d.high,
               least(n.severity_rank,c.severity_rank)::smallint, greatest(n.cvss_score,c.cvss_score),
               ARRAY(SELECT DISTINCT v FROM unnest(n.sources || c.sources) v ORDER BY v), {counts}
        FROM primary_assets k JOIN asset_cards a USING(asset_id)
        LEFT JOIN vulnerability_host_rollup n USING(asset_id)
        LEFT JOIN vulnerability_dashboard_hosts c USING(asset_id)
        CROSS JOIN LATERAL (
            SELECT count(*) AS duplicates, count(*) FILTER (WHERE both_high) AS high
            FROM primary_shared s WHERE s.asset_id=a.asset_id
        ) d
    """)


def _totals(conn: Any, refs: int) -> None:
    cards = {
        "cards_total": "1", "truncated_groups": "truncated_groups", "findings": "finding_count",
        "affected_hosts": "(finding_count>0)::int", "high_risk_hosts": "(severity_rank<=2)::int",
    }
    selectors = {"unique_vulnerabilities": "1", "unrated_vulnerabilities": "(severity_rank=5)::int"}
    for rank, s in enumerate(VULNERABILITY_SEVERITIES, 1):
        cards[f"findings_{s}"] = f"findings_{s}"
        cards[f"hosts_{s}"] = f"(findings_{s}>0)::int"
        selectors[f"selectors_{s}"] = f"({rank}=ANY(severity_ranks))::int"

    def sums(fields: dict[str, str]) -> str:
        return ", ".join(f"coalesce(sum(sign*{expr}),0) AS {name}" for name, expr in fields.items())

    columns = [*cards, *selectors, "unique_cves"]
    updates = ", ".join(f"{name}=t.{name}+excluded.{name}" for name in columns)
    conn.execute(f"""
        INSERT INTO primary_totals AS t ({", ".join(columns)})
        SELECT a.*, s.*, %s FROM (SELECT {sums(cards)} FROM primary_cards_delta) a
        CROSS JOIN (SELECT {sums(selectors)} FROM primary_selectors_delta) s
        ON CONFLICT(singleton) DO UPDATE SET {updates}
    """, (refs,))


def apply(conn: Any, assets: list[str], rebuild: bool, cti_changed: bool) -> None:
    """Consume native keys in the same RR snapshot as the corresponding asset events."""
    conn.execute("CREATE TEMP TABLE primary_keys(selector text PRIMARY KEY) ON COMMIT DROP")
    conn.execute("CREATE TEMP TABLE primary_assets(asset_id text PRIMARY KEY) ON COMMIT DROP")
    if rebuild or not conn.execute("SELECT 1 FROM primary_totals").fetchone():
        # Empty private state also covers first install with an older queue backlog.
        conn.execute("DELETE FROM primary_native_keys")
        conn.execute("TRUNCATE primary_cards, primary_selectors, primary_refs, primary_shared, primary_totals")
        conn.execute("INSERT INTO primary_assets SELECT asset_id FROM asset_cards")
        conn.execute("""
            INSERT INTO primary_keys SELECT selector FROM vulnerability_rollup
            UNION SELECT selector FROM vulnerability_dashboard_selectors
        """)
    else:
        if not assets and not cti_changed:
            return
        if assets:
            conn.execute("INSERT INTO primary_assets SELECT unnest(%s::text[])", (assets,))
            conn.execute("""
                WITH pending AS (
                    DELETE FROM primary_native_keys WHERE asset_id=ANY(%s) RETURNING selectors
                )
                INSERT INTO primary_keys SELECT DISTINCT unnest(selectors) FROM pending
            """, (assets,))
        if cti_changed:
            conn.execute("INSERT INTO primary_keys SELECT DISTINCT selector FROM dashboard_delta ON CONFLICT DO NOTHING")
            conn.execute("INSERT INTO primary_assets SELECT DISTINCT asset_id FROM dashboard_delta ON CONFLICT DO NOTHING")
    conn.execute("ANALYZE primary_keys")
    _selectors(conn)
    conn.execute("ANALYZE primary_assets")
    _cards(conn)
    _totals(conn, _refs(conn))


def publication_sql() -> str:
    """Keep the original payload contract, expanding details only for the eight winners."""
    details, _ = _filtered_findings_cte(dashboard_page=True, primary_build=True)
    severities = ", ".join(
        f"('{s}', {i}, t.findings_{s}, t.hosts_{s}, t.selectors_{s})"
        for i, s in enumerate(VULNERABILITY_SEVERITIES, 1)
    )
    return f"""
        WITH selected AS (
            SELECT selector FROM primary_selectors ORDER BY affected_hosts DESC, findings DESC, selector LIMIT 8
        ), top_vulns AS (
            {details}
            {_SUMMARY_TOP_SELECT}
            FROM filtered_findings GROUP BY selector
        ), winners AS (
            SELECT * FROM primary_cards WHERE finding_count>0
            ORDER BY finding_count DESC, high_risk_vulnerabilities DESC, unique_vulnerabilities DESC, asset_id LIMIT 8
        ), top_hosts AS (
            SELECT h.asset_id, h.finding_count, h.severity_rank, h.cvss_score,
                   h.unique_vulnerabilities, h.high_risk_vulnerabilities,
                   h.findings_critical, h.findings_high, h.findings_medium, h.findings_low, h.findings_unknown,
                   c.display_name, c.hostname, c.fqdn, c.ip_address, c.os_name, c.os_version, c.asset_type, c.last_seen,
                   CASE h.severity_rank WHEN 1 THEN 'critical' WHEN 2 THEN 'high'
                       WHEN 3 THEN 'medium' WHEN 4 THEN 'low' ELSE 'unknown' END AS severity, h.sources
            FROM winners h JOIN asset_cards c USING(asset_id)
        )
        SELECT cards_total, affected_hosts, high_risk_hosts, findings, truncated_groups=0,
               jsonb_build_object(
                   'coverage', jsonb_build_object(
                       'cards_total', cards_total, 'oldest_at', (SELECT min(last_seen) FROM primary_cards),
                       'freshest_at', (SELECT max(last_seen) FROM primary_cards),
                       'truncated_groups', truncated_groups, 'cards_with_findings', affected_hosts),
                   'totals', jsonb_build_object(
                       'affected_hosts', affected_hosts, 'findings', nullif(findings,0),
                       'high_risk_hosts', high_risk_hosts, 'unique_vulnerabilities', unique_vulnerabilities,
                       'unrated_vulnerabilities', unrated_vulnerabilities, 'unique_cves', unique_cves),
                   'by_severity', (SELECT jsonb_agg(s ORDER BY severity_rank) FROM (VALUES {severities})
                       s(severity,severity_rank,findings,affected_hosts,unique_vulnerabilities) WHERE s.findings>0),
                   'top_hosts', (SELECT jsonb_agg(h ORDER BY finding_count DESC, high_risk_vulnerabilities DESC,
                        unique_vulnerabilities DESC, asset_id) FROM top_hosts h),
                   'top_vulnerabilities', (SELECT jsonb_agg(v ORDER BY v.affected_hosts DESC, v.findings DESC, selector)
                        FROM top_vulns v)
               )
        FROM primary_totals t
    """
