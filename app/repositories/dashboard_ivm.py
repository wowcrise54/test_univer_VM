"""Incremental maintenance inside the dashboard builder's repeatable-read transaction."""

from typing import Any

PART_KEYS = "asset_id selector source_type severity fix_scope"
PART_FIELDS = (
    "findings severity_rank cvss_score vulnerability_id cve name passport_id "
    "objects components containers images native_passports direct_passports cves "
    "single_object single_component same_direct id_from_selector passport_from_selector"
)
DETAILS = "components sources docker_containers docker_images native_passports direct_passports cves"
METRICS = "vulnerability_id cve name severity severity_rank cvss_score affected_hosts findings affected_objects last_seen passport_id"

# Preserve general multi-value sets. Singleton components and group IDs avoid
# array headers. Reconstruct only values proven identical at encoding time.
_PART_AGGREGATE = """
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
    FROM dashboard_input {restriction} GROUP BY asset_id, selector, source_type, severity, fix_scope
"""

def parts_sql(restriction: str = "") -> str:
    return f"""
        SELECT asset_id, selector, source_type, severity, fix_scope, findings, severity_rank, cvss_score,
            CASE WHEN NOT from_id THEN vulnerability_id END, cve, name,
            CASE WHEN NOT from_passport THEN passport_id END,
            CASE WHEN cardinality(objects)<>1 THEN objects END,
            CASE WHEN cardinality(components)<>1 THEN components END, containers, images,
            native_passports, CASE WHEN NOT same THEN direct_passports END,
            CASE WHEN cves IS DISTINCT FROM ARRAY[upper(trim(cve))] THEN cves END,
            CASE WHEN cardinality(objects)=1 THEN objects[1] END,
            CASE WHEN cardinality(components)=1 THEN components[1] END,
            same, from_id, from_passport
        FROM (
            SELECT a.*, direct_passports IS NOT DISTINCT FROM native_passports AS same,
                ('id:' || vulnerability_id) IS NOT DISTINCT FROM selector AS from_id,
                ('id:' || passport_id) IS NOT DISTINCT FROM selector AS from_passport
            FROM ({_PART_AGGREGATE.format(restriction=restriction)}) a
        ) encoded
    """


PARTS = parts_sql()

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
        ) p JOIN (SELECT selector FROM dashboard_keys WHERE metric_changed) k USING (selector)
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
        SELECT part.*, k.detail_changed
        FROM (SELECT * FROM dashboard_keys WHERE NOT count_only) k CROSS JOIN LATERAL (
            SELECT * FROM vulnerability_dashboard_parts WHERE selector=k.selector OFFSET 0
        ) part
    ), selected AS MATERIALIZED (
        SELECT p.asset_id, selector, source_type, severity, fix_scope, severity_rank, cvss_score,
            CASE WHEN id_from_selector THEN substr(selector,4) ELSE vulnerability_id END AS vulnerability_id,
            CASE WHEN passport_from_selector THEN substr(selector,4) ELSE passport_id END AS passport_id,
            cve, name, c.last_seen, detail_changed, coalesce(objects, ARRAY[single_object]) AS objects,
            CASE WHEN detail_changed THEN coalesce(components, ARRAY[single_component]) END AS components,
            CASE WHEN detail_changed THEN containers END AS containers,
            CASE WHEN detail_changed THEN images END AS images,
            CASE WHEN detail_changed THEN native_passports END AS native_passports,
            CASE WHEN detail_changed THEN
                CASE WHEN same_direct THEN native_passports ELSE direct_passports END END AS direct_passports,
            CASE WHEN detail_changed THEN coalesce(cves,
                CASE WHEN nullif(trim(cve),'') IS NOT NULL THEN ARRAY[upper(trim(cve))] END) END AS cves
        FROM parts p JOIN asset_cards c USING (asset_id)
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
            array_agg(DISTINCT source_type) FILTER (WHERE detail_changed) AS sources,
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
    SELECT m.*, k.metric_changed, k.detail_changed, CASE m.severity_rank WHEN 1 THEN 'critical' WHEN 2 THEN 'high'
        WHEN 3 THEN 'medium' WHEN 4 THEN 'low' ELSE 'unknown' END AS severity,
        COALESCE(w.affected_hosts,r.affected_hosts) AS affected_hosts,
        COALESCE(w.findings,r.findings) AS findings
    FROM expanded m JOIN dashboard_keys k USING (selector) LEFT JOIN dashboard_weights w USING (selector,origin,scope)
    LEFT JOIN LATERAL (
        SELECT affected_hosts,findings FROM vulnerability_dashboard_rows
        WHERE (selector,origin,scope)=(m.selector,m.origin,m.scope) AND w.selector IS NULL OFFSET 0
    ) r ON true
    UNION ALL
    -- Same buckets, objects, extrema and details. A repeated finding changes
    -- only multiplicity, even when the selector occurs on thousands of hosts.
    SELECT r.selector,r.origin,r.scope,r.vulnerability_id,r.cve,r.name,r.severity_rank,
           r.cvss_score,r.last_seen,r.passport_id,r.affected_objects,
           NULL,NULL,NULL,NULL,NULL,NULL,NULL,true,false,r.severity,r.affected_hosts,
           coalesce(w.findings,r.findings)
    FROM dashboard_keys k JOIN vulnerability_dashboard_rows r USING (selector)
    LEFT JOIN dashboard_weights w USING (selector,origin,scope)
    WHERE k.count_only
"""


HOST_FINDING_DELTA = f"""
    WITH net AS (
        SELECT p.asset_id, origin, scope, sum(p.change)::bigint AS change
        FROM (
            SELECT asset_id,source_type,fix_scope,severity,n.findings-o.findings AS change
            FROM dashboard_old_parts o JOIN dashboard_new_parts n
            USING (asset_id,selector,source_type,severity,fix_scope)
            WHERE n.findings<>o.findings
        ) p {_EXPAND}
        GROUP BY p.asset_id,origin,scope HAVING sum(p.change)<>0
    )
    UPDATE vulnerability_dashboard_population_hosts h
    SET finding_count=h.finding_count+net.change FROM net
    WHERE (h.asset_id,h.origin,h.scope)=(net.asset_id,net.origin,net.scope)
"""


def stage(conn: Any, assets: list[str], expanded: list[str], hints: list[str] | None) -> bool:
    """Stage old/new contributions and report whether host membership or extrema changed."""
    # Both sides must cover the same selector set, including deleted keys.
    restriction = "WHERE selector=ANY(%s)" if hints is not None else ""
    args = [hints] if hints is not None else []
    conn.execute("""
        CREATE TEMP TABLE dashboard_old_parts ON COMMIT DROP AS
        SELECT * FROM vulnerability_dashboard_parts WHERE asset_id=ANY(%s)
    """ + (" AND selector=ANY(%s)" if args else ""), [assets, *args])
    names = ", ".join((PART_KEYS + " " + PART_FIELDS).split())
    conn.execute(f"CREATE TEMP TABLE dashboard_new_parts ({names}) ON COMMIT DROP AS "
                 + parts_sql(restriction), args)
    conn.execute("ANALYZE dashboard_new_parts")
    conn.execute("ANALYZE dashboard_old_parts")
    # Source/severity/fix moves affect detail membership even when values match.
    # CVE encoding falls back to the scalar CVE, so compare both representations.
    details = ("components single_component containers images native_passports "
               "direct_passports same_direct cves cve").split()
    metrics = ("findings severity_rank cvss_score vulnerability_id cve name passport_id "
               "objects single_object id_from_selector passport_from_selector").split()

    def changed(fields: list[str]) -> str:
        old = ",".join("o." + field for field in fields)
        new = ",".join("n." + field for field in fields)
        return f"o.asset_id IS NULL OR n.asset_id IS NULL OR ({old}) IS DISTINCT FROM ({new})"

    conn.execute(f"""
        CREATE TEMP TABLE dashboard_keys ON COMMIT DROP AS
        SELECT selector, bool_or({changed(details)}) AS detail_changed,
               bool_or({changed(metrics)} OR o.asset_id=ANY(%s)) AS metric_changed,
               bool_or({changed(["severity_rank", "cvss_score"])}) AS rebuild_hosts,
               NOT bool_or({changed([f for f in PART_FIELDS.split() if f != "findings"])}
                           OR o.asset_id=ANY(%s)) AS count_only
        FROM dashboard_old_parts o FULL JOIN dashboard_new_parts n
        USING (asset_id,selector,source_type,severity,fix_scope)
        WHERE o.* IS DISTINCT FROM n.* OR o.asset_id=ANY(%s)
        GROUP BY selector
    """, (expanded, expanded, expanded))
    conn.execute("ANALYZE dashboard_keys")
    conn.execute(DELTA)
    conn.execute("""
        CREATE TEMP TABLE dashboard_previous ON COMMIT DROP AS
        SELECT r.origin, r.scope, r.severity_rank, d.cves FROM dashboard_keys k
        JOIN vulnerability_dashboard_rows r USING (selector)
        LEFT JOIN vulnerability_dashboard_details d
          ON k.detail_changed AND (d.selector,d.origin,d.scope)=(r.selector,r.origin,r.scope)
    """)
    return conn.execute("SELECT 1 FROM dashboard_keys WHERE rebuild_hosts LIMIT 1").fetchone() is not None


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
