"""Incremental maintenance inside the dashboard builder's repeatable-read transaction."""

from typing import Any

PART_KEYS = "asset_id selector source_type severity fix_scope"
PART_FIELDS = (
    "findings severity_rank cvss_score vulnerability_id cve name passport_id "
    "objects components containers images native_passports direct_passports cves"
)
DETAILS = "components sources docker_containers docker_images native_passports direct_passports cves"
METRICS = "vulnerability_id cve name severity severity_rank cvss_score affected_hosts findings affected_objects last_seen passport_id"

PARTS = """
    SELECT asset_id, selector, source_type, severity, fix_scope,
           count(*) AS findings, min(severity_rank)::smallint AS severity_rank, max(cvss_score) AS cvss_score,
           max(nullif(vulnerability_id,'')) AS vulnerability_id, max(nullif(cve,'')) AS cve,
           max(nullif(name,'')) AS name, max(passport_id) AS passport_id,
           array_agg(DISTINCT group_id) AS objects,
           array_agg(DISTINCT object_name) FILTER (WHERE nullif(object_name,'') IS NOT NULL) AS components,
           array_agg(DISTINCT container_name) FILTER (WHERE nullif(container_name,'') IS NOT NULL) AS containers,
           array_agg(DISTINCT image_name) FILTER (WHERE nullif(image_name,'') IS NOT NULL) AS images,
           array_agg(DISTINCT passport_internal_id) FILTER (WHERE passport_internal_id IS NOT NULL) AS native_passports,
           array_agg(DISTINCT passport_internal_id) FILTER (WHERE match_method='vulner_id') AS direct_passports,
           array_agg(DISTINCT upper(trim(cve))) FILTER (WHERE nullif(trim(cve),'') IS NOT NULL) AS cves
    FROM dashboard_input GROUP BY asset_id, selector, source_type, severity, fix_scope
"""

# Collapse all buckets of one asset before subtracting. A host appearing in
# two sources or severities contributes one reference to the unfiltered total.
_EXPAND = """
    CROSS JOIN LATERAL (VALUES (''), (nullif(p.source_type,'')), (p.fix_scope)) o(origin)
    CROSS JOIN LATERAL (VALUES (''), (p.severity)) s(scope)
    WHERE o.origin IS NOT NULL
"""

DELTA = f"""
    CREATE TEMP TABLE dashboard_weights ON COMMIT DROP AS
    WITH pairs AS (
        SELECT p.selector, p.asset_id, origin, scope, sign, sum(p.findings) AS n
        FROM (
            SELECT *, -1 AS sign FROM dashboard_old_parts
            UNION ALL SELECT *, 1 FROM dashboard_new_parts
        ) p JOIN dashboard_keys USING (selector)
        {_EXPAND}
        GROUP BY p.selector, p.asset_id, origin, scope, sign
    )
    SELECT selector, origin, scope,
           coalesce(r.affected_hosts,0)+sum(sign) AS affected_hosts,
           coalesce(r.findings,0)+sum(sign*n)::bigint AS findings
    FROM pairs LEFT JOIN vulnerability_dashboard_rows r USING (selector,origin,scope)
    GROUP BY selector,origin,scope,r.affected_hosts,r.findings
"""

# Reconstruct only non-additive extrema and sets for changed keys. Zip the
# independent arrays (never a Cartesian product). Padding NULLs are ignored.
INCREMENTAL_ROWS = """
    WITH parts AS MATERIALIZED (
        -- A merge join on widely spaced selectors can walk most of the index.
        -- Keep each lookup bounded by one key, including in a multi-key batch.
        SELECT part.*
        FROM dashboard_keys k CROSS JOIN LATERAL (
            SELECT * FROM vulnerability_dashboard_parts WHERE selector=k.selector OFFSET 0
        ) part
    ), selected AS MATERIALIZED (
        SELECT p.*, c.last_seen FROM parts p JOIN asset_cards c USING (asset_id)
    ), common AS (
        SELECT selector,
            CASE WHEN min(source_type)=max(source_type) THEN min(source_type) END AS src,
            CASE WHEN min(fix_scope)=max(fix_scope) THEN min(fix_scope) END AS fix,
            CASE WHEN min(severity)=max(severity) THEN min(severity) END AS sev
        FROM selected GROUP BY selector
    ), buckets AS (
        SELECT p.*, origin, scope FROM selected p JOIN common USING (selector)
        CROSS JOIN LATERAL (VALUES (''), (CASE WHEN src IS NULL THEN nullif(source_type,'') END),
            (CASE WHEN fix IS NULL THEN fix_scope END)) o(origin)
        CROSS JOIN LATERAL (VALUES (''), (CASE WHEN sev IS NULL THEN severity END)) s(scope)
        WHERE origin IS NOT NULL AND scope IS NOT NULL
    ), merged AS (
        SELECT selector, origin, scope, max(vulnerability_id) AS vulnerability_id, max(cve) AS cve,
            max(name) AS name, min(severity_rank) AS severity_rank, max(cvss_score) AS cvss_score,
            max(last_seen) AS last_seen, max(passport_id) AS passport_id,
            count(DISTINCT obj) AS affected_objects,
            array_agg(DISTINCT comp) FILTER (WHERE comp IS NOT NULL) AS components,
            array_agg(DISTINCT source_type) AS sources,
            array_agg(DISTINCT ctr) FILTER (WHERE ctr IS NOT NULL) AS docker_containers,
            array_agg(DISTINCT img) FILTER (WHERE img IS NOT NULL) AS docker_images,
            array_agg(DISTINCT nat) FILTER (WHERE nat IS NOT NULL) AS native_passports,
            array_agg(DISTINCT direct) FILTER (WHERE direct IS NOT NULL) AS direct_passports,
            array_agg(DISTINCT cv) FILTER (WHERE cv IS NOT NULL) AS cves
        FROM buckets CROSS JOIN LATERAL unnest(objects, components, containers, images,
            native_passports, direct_passports, cves) u(obj,comp,ctr,img,nat,direct,cv)
        GROUP BY selector,origin,scope
    ), expanded AS (
        SELECT m.selector, o.origin, s.scope, m.vulnerability_id, m.cve, m.name, m.severity_rank,
            m.cvss_score, m.last_seen, m.passport_id, m.affected_objects, m.components, m.sources,
            m.docker_containers, m.docker_images, m.native_passports, m.direct_passports, m.cves
        FROM merged m JOIN common USING (selector)
        CROSS JOIN LATERAL (VALUES (m.origin), (CASE WHEN m.origin='' THEN nullif(src,'') END),
            (CASE WHEN m.origin='' THEN fix END)) o(origin)
        CROSS JOIN LATERAL (VALUES (m.scope), (CASE WHEN m.scope='' THEN sev END)) s(scope)
        WHERE o.origin IS NOT NULL AND s.scope IS NOT NULL
    )
    SELECT m.*, CASE m.severity_rank WHEN 1 THEN 'critical' WHEN 2 THEN 'high'
        WHEN 3 THEN 'medium' WHEN 4 THEN 'low' ELSE 'unknown' END AS severity,
        COALESCE(w.affected_hosts,r.affected_hosts) AS affected_hosts,
        COALESCE(w.findings,r.findings) AS findings
    FROM expanded m LEFT JOIN dashboard_weights w USING (selector,origin,scope)
    LEFT JOIN LATERAL (
        SELECT affected_hosts,findings FROM vulnerability_dashboard_rows
        WHERE (selector,origin,scope)=(m.selector,m.origin,m.scope) AND w.selector IS NULL OFFSET 0
    ) r ON true
"""


def stage(conn: Any, assets: list[str], expanded: list[str]) -> None:
    conn.execute("""
        CREATE TEMP TABLE dashboard_old_parts ON COMMIT DROP AS
        SELECT * FROM vulnerability_dashboard_parts WHERE asset_id=ANY(%s)
    """, (assets,))
    conn.execute("CREATE TEMP TABLE dashboard_new_parts ON COMMIT DROP AS " + PARTS)
    conn.execute("""
        CREATE TEMP TABLE dashboard_keys ON COMMIT DROP AS
        SELECT DISTINCT selector FROM (
            (TABLE dashboard_new_parts EXCEPT TABLE dashboard_old_parts)
            UNION ALL (TABLE dashboard_old_parts EXCEPT TABLE dashboard_new_parts)
        ) d
        UNION SELECT selector FROM dashboard_old_parts WHERE asset_id=ANY(%s)
    """, (expanded,))
    conn.execute("ANALYZE dashboard_keys")
    conn.execute("ANALYZE dashboard_new_parts")
    conn.execute(DELTA)
    conn.execute("""
        CREATE TEMP TABLE dashboard_previous ON COMMIT DROP AS
        SELECT origin, scope, severity_rank, cves FROM vulnerability_dashboard_rows
        JOIN vulnerability_dashboard_details USING (selector,origin,scope)
        JOIN dashboard_keys USING (selector)
    """)


# CVE references count selectors, not findings. Only transitions across zero
# change the unique total, including when several selectors move in one batch.
REF_DELTA = """
    CREATE TEMP TABLE dashboard_ref_delta ON COMMIT DROP AS
    WITH changes AS (
        SELECT origin, scope, unnest(cves) AS cve, -1 AS sign FROM dashboard_previous
        UNION ALL SELECT origin, scope, unnest(cves), 1 FROM dashboard_output
    ), net AS (
        SELECT origin, scope, cve, sum(sign) AS change FROM changes
        GROUP BY origin, scope, cve HAVING sum(sign) <> 0
    )
    SELECT origin, scope, cve, coalesce(refs,0)+change AS refs,
           CASE WHEN refs IS NULL THEN 1 WHEN refs+change=0 THEN -1 ELSE 0 END AS transition
    FROM net LEFT JOIN vulnerability_dashboard_refs USING (origin,scope,cve)
"""

HOST_TOTALS = """
    WITH net AS (
        SELECT origin, scope, sum(sign) AS hosts, sum(sign*finding_count) AS n,
               sum(sign) FILTER (WHERE severity_rank<=2) AS risky
        FROM (
            SELECT *, -1 AS sign FROM dashboard_old_hosts
            UNION ALL SELECT *, 1 FROM vulnerability_dashboard_population_hosts WHERE asset_id=ANY(%s)
        ) h GROUP BY origin,scope
    ), updated AS (
        SELECT origin,scope,
            coalesce((payload->'totals'->>'affected_hosts')::bigint,0)+coalesce(hosts,0) AS affected_hosts,
            coalesce((payload->'totals'->>'findings')::numeric,0)+coalesce(n,0) AS findings,
            coalesce((payload->'totals'->>'high_risk_hosts')::bigint,0)+coalesce(risky,0) AS high_risk_hosts
        FROM vulnerability_dashboard_summary LEFT JOIN net USING (origin,scope)
    )
    SELECT * FROM updated WHERE affected_hosts>0
"""

EDIT_COUNTS = """
    CREATE TEMP TABLE dashboard_counts ON COMMIT DROP AS
    WITH edited AS (
        SELECT origin, scope, severity_rank, -1 AS change FROM dashboard_previous
        UNION ALL SELECT origin, scope, severity_rank, 1 FROM dashboard_output
    ), selectors AS (
        SELECT origin, scope, SUM(change) AS delta, SUM(change) FILTER (WHERE severity_rank = 5) AS unrated
        FROM edited GROUP BY origin, scope
    ), cves AS (
        SELECT origin, scope, SUM(transition) AS cve_delta FROM dashboard_ref_delta GROUP BY origin,scope
    ), updated AS (
        SELECT origin, scope,
            COALESCE((payload->'totals'->>'unique_vulnerabilities')::bigint, 0) + COALESCE(delta, 0) AS unique_vulnerabilities,
            COALESCE((payload->'totals'->>'unrated_vulnerabilities')::bigint, 0) + COALESCE(unrated, 0) AS unrated_vulnerabilities,
            COALESCE((payload->'totals'->>'unique_cves')::bigint, 0) + COALESCE(cve_delta, 0) AS unique_cves
        FROM vulnerability_dashboard_summary LEFT JOIN selectors USING (origin, scope)
        LEFT JOIN cves USING (origin, scope)
    )
    SELECT origin, scope, unique_vulnerabilities, unrated_vulnerabilities, NULLIF(unique_cves, 0) AS unique_cves
    FROM updated WHERE unique_vulnerabilities <> 0
"""
