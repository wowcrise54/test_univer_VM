from __future__ import annotations

from app.repositories.search_patterns import contains_literal

import builtins
import os
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any, Literal

from ..persistence import connection, schema
from ..persistence.codecs import decimal_to_number, json_loads

VulnerabilitySource = Literal["os", "software", "docker", "wazuh", "circl"]
VULNERABILITY_SEVERITIES = ("critical", "high", "medium", "low", "unknown")
VULNERABILITY_TRENDS_SCOPE = "all_asset_cards"
VULNERABILITY_TRENDS_RETENTION_DAYS = 90
_RETENTION_ADVISORY_LOCK_KEY = 530_951_729_318_346


def _normalized_severity(expression: str) -> str:
    return (
        "CASE "
        f"WHEN LOWER(TRIM(COALESCE({expression}, ''))) IN ('critical', 'high', 'medium', 'low') "
        f"THEN LOWER(TRIM({expression})) ELSE 'unknown' END"
    )


def _severity_rank(expression: str) -> str:
    normalized = _normalized_severity(expression)
    return (
        f"CASE {normalized} WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END"
    )


# The selector is stored on each finding (migration 0036, filled by a trigger
# from vulnerability_selector()); every query here aliases the findings table as
# ``finding``. The reference expression below is the formula the SQL function
# implements and is only used to prove the two stay identical.
VULNERABILITY_SELECTOR_SQL = "finding.selector"

VULNERABILITY_SELECTOR_REFERENCE_SQL = """
CASE
    WHEN NULLIF(TRIM(finding.vulnerability_id), '') IS NOT NULL
        THEN 'id:' || TRIM(finding.vulnerability_id)
            || CASE WHEN vulnerability_group.source_type = 'docker'
                THEN '|source:docker' ELSE '' END
    WHEN NULLIF(TRIM(finding.cve_name), '') IS NOT NULL
        THEN 'cve:' || UPPER(TRIM(finding.cve_name))
            || CASE WHEN vulnerability_group.source_type = 'docker'
                THEN '|source:docker' ELSE '' END
    WHEN NULLIF(TRIM(finding.name), '') IS NOT NULL
        THEN 'name:' || LOWER(REGEXP_REPLACE(TRIM(finding.name), '\\s+', ' ', 'g'))
            || '|source:' || vulnerability_group.source_type
            || '|object:' || LOWER(REGEXP_REPLACE(TRIM(COALESCE(vulnerability_group.name, '')), '\\s+', ' ', 'g'))
    ELSE 'instance:' || TRIM(finding.vulnerability_instance_id)
END
""".strip()


CAPTURE_SNAPSHOT_SQL = f"""
WITH findings AS (
    SELECT
        {VULNERABILITY_SELECTOR_SQL} AS selector,
        finding.asset_id,
        finding.cve_name AS cve,
        {_normalized_severity("finding.severity")} AS severity,
        {_severity_rank("finding.severity")} AS severity_rank
    FROM asset_card_vulnerabilities AS finding
    JOIN asset_card_vulnerability_groups AS vulnerability_group
        ON vulnerability_group.id = finding.group_id
    JOIN asset_cards AS card
        ON card.asset_id = finding.asset_id
    WHERE COALESCE(
        NULLIF(TRIM(finding.vulnerability_id), ''),
        NULLIF(TRIM(finding.cve_name), ''),
        NULLIF(TRIM(finding.name), ''),
        NULLIF(TRIM(finding.vulnerability_instance_id), '')
    ) IS NOT NULL
    UNION ALL
    SELECT selector, asset_id, cve_name, {_normalized_severity("severity")}, {_severity_rank("severity")}
    FROM local_cti_analytics_findings
),
coverage AS (
    SELECT
        COUNT(DISTINCT card.asset_id) AS cards_total,
        (SELECT COUNT(DISTINCT asset_id) FROM findings) AS cards_with_findings,
        COUNT(DISTINCT vulnerability_group.id)
            FILTER (WHERE vulnerability_group.truncated) AS truncated_groups,
        MIN(card.last_seen) AS oldest_at,
        MAX(card.last_seen) AS freshest_at
    FROM asset_cards AS card
    LEFT JOIN asset_card_vulnerability_groups AS vulnerability_group
        ON vulnerability_group.asset_id = card.asset_id
),
vulnerability_rollup AS (
    SELECT selector, MIN(severity_rank) AS severity_rank
    FROM findings
    GROUP BY selector
),
totals AS (
    SELECT
        COUNT(DISTINCT asset_id) AS affected_hosts,
        COUNT(*) AS findings,
        COUNT(DISTINCT selector) AS unique_vulnerabilities,
        COUNT(DISTINCT UPPER(TRIM(cve)))
            FILTER (WHERE NULLIF(TRIM(cve), '') IS NOT NULL) AS unique_cves,
        COUNT(DISTINCT asset_id) FILTER (WHERE severity_rank <= 2) AS high_risk_hosts,
        (SELECT COUNT(*) FROM vulnerability_rollup WHERE severity_rank = 5)
            AS unrated_vulnerabilities
    FROM findings
),
severity_names(severity, severity_rank) AS (
    VALUES ('critical', 1), ('high', 2), ('medium', 3), ('low', 4), ('unknown', 5)
),
severity_rollup AS (
    SELECT
        severity,
        COUNT(*) AS findings,
        COUNT(DISTINCT asset_id) AS affected_hosts,
        COUNT(DISTINCT selector) AS unique_vulnerabilities
    FROM findings
    GROUP BY severity
),
inserted_snapshot AS (
    INSERT INTO vulnerability_aggregate_snapshots (
        scope, trigger_kind, trigger_id, captured_at,
        hosts_total, affected_hosts, findings, unique_vulnerabilities,
        unique_cves, high_risk_hosts, unrated_vulnerabilities,
        coverage_cards_total, coverage_cards_with_findings,
        coverage_truncated_groups, coverage_complete,
        coverage_oldest_at, coverage_freshest_at
    )
    SELECT
        %s, %s, %s, %s,
        coverage.cards_total, totals.affected_hosts, totals.findings,
        totals.unique_vulnerabilities, totals.unique_cves,
        totals.high_risk_hosts, totals.unrated_vulnerabilities,
        coverage.cards_total, coverage.cards_with_findings,
        coverage.truncated_groups, coverage.truncated_groups = 0,
        coverage.oldest_at, coverage.freshest_at
    FROM coverage CROSS JOIN totals
    ON CONFLICT (trigger_kind, trigger_id) DO NOTHING
    RETURNING *
),
inserted_severity AS (
    INSERT INTO vulnerability_aggregate_snapshot_severity (
        snapshot_id, severity, findings, affected_hosts, unique_vulnerabilities
    )
    SELECT
        inserted_snapshot.id,
        severity_names.severity,
        COALESCE(severity_rollup.findings, 0),
        COALESCE(severity_rollup.affected_hosts, 0),
        COALESCE(severity_rollup.unique_vulnerabilities, 0)
    FROM inserted_snapshot
    CROSS JOIN severity_names
    LEFT JOIN severity_rollup USING (severity)
    ON CONFLICT (snapshot_id, severity) DO NOTHING
    RETURNING snapshot_id
)
SELECT inserted_snapshot.*,
       (SELECT COUNT(*) FROM inserted_severity) AS inserted_severity_count
FROM inserted_snapshot
"""


SNAPSHOT_SELECT_COLUMNS = """
snapshot.id,
snapshot.scope,
snapshot.trigger_kind,
snapshot.trigger_id,
snapshot.captured_at,
snapshot.hosts_total,
snapshot.affected_hosts,
snapshot.findings,
snapshot.unique_vulnerabilities,
snapshot.unique_cves,
snapshot.high_risk_hosts,
snapshot.unrated_vulnerabilities,
snapshot.coverage_cards_total,
snapshot.coverage_cards_with_findings,
snapshot.coverage_truncated_groups,
snapshot.coverage_complete,
snapshot.coverage_oldest_at,
snapshot.coverage_freshest_at,
severity.severity,
severity.findings AS severity_findings,
severity.affected_hosts AS severity_affected_hosts,
severity.unique_vulnerabilities AS severity_unique_vulnerabilities
""".strip()


def _page_bounds(limit: int, offset: int, *, maximum: int = 500) -> tuple[int, int]:
    return max(1, min(int(limit), maximum)), max(0, int(offset))


def _sort_sql(
    sort_by: str | None,
    sort_dir: str | None,
    allowed: dict[str, str],
    *,
    default: str,
    default_direction: str,
) -> tuple[str, str]:
    key = sort_by or default
    if key not in allowed:
        raise ValueError(f"Unsupported sort column: {key}")
    direction = (sort_dir or default_direction).lower()
    if direction not in {"asc", "desc"}:
        raise ValueError("sort_dir must be 'asc' or 'desc'")
    return allowed[key], direction.upper()


_PASSPORT_FIX_KEYS = (
    "howToFix",
    "solution",
    "recommendation",
    "remediation",
    "fixDescription",
)


def _passport_fix_sql(passport_alias: str) -> str:
    parts: list[str] = []
    for key in _PASSPORT_FIX_KEYS:
        parts.append(
            "NULLIF(CASE "
            f"WHEN jsonb_typeof({passport_alias}.raw_detail_json::jsonb -> '{key}') = 'string' "
            f"THEN {passport_alias}.raw_detail_json::jsonb ->> '{key}' "
            "END, '')"
        )
        parts.append(
            f"NULLIF({passport_alias}.raw_detail_json::jsonb #>> '{{{key},text}}', '')"
        )
        parts.append(
            f"NULLIF({passport_alias}.raw_detail_json::jsonb #>> '{{{key},description}}', '')"
        )
    return "COALESCE(\n    " + ",\n    ".join(parts) + "\n)"


def _has_fix_exists_sql(fix_text: str | None = None, *, wazuh: bool = False) -> tuple[str, list[Any]]:
    text_filter = ""
    params: list[Any] = []
    if fix_text:
        text_filter = f"\n      AND {_passport_fix_sql('fix_passport')} ILIKE %s"
        params.append(contains_literal(fix_text.strip()))
    lookup = (
        "FROM vulnerability_passports AS fix_passport WHERE fix_passport.internal_id = finding.passport_id"
        if wazuh else
        "FROM asset_card_vulnerability_passports AS fix_link "
        "JOIN vulnerability_passports AS fix_passport ON fix_passport.internal_id = fix_link.passport_internal_id "
        "WHERE fix_link.asset_vulnerability_id = finding.id"
    )
    return (
        f"EXISTS (SELECT 1 {lookup}\n"
        f"      AND {_passport_fix_sql('fix_passport')} IS NOT NULL{text_filter}\n"
        ")"
    ), params


def _fix_lookup(selector_filter: str, cti_ids: str = "", *, dashboard: bool = False) -> str:
    # Each passport can be linked to thousands of findings. Deduplicate IDs
    # before fetching the detail document and evaluating its JSON fields.
    extra = ""
    if cti_ids:
        extra = f"""
            UNION
            SELECT 'id:' || internal_id, internal_id
            FROM vulnerability_passports WHERE {cti_ids}
        """
    native = f"""
            SELECT DISTINCT finding.selector, fix_link.passport_internal_id
            FROM asset_card_vulnerabilities AS finding
            JOIN asset_card_vulnerability_groups AS vulnerability_group
                ON vulnerability_group.id = finding.group_id
            JOIN asset_card_vulnerability_passports AS fix_link
                ON fix_link.asset_vulnerability_id = finding.id
            WHERE {_VALID_FINDING_SQL} AND finding.selector IN ({selector_filter})
    """
    if dashboard:
        # Fixes are selector-wide, including for source/severity-filtered lists.
        native = f"""
            SELECT selector, unnest(native_passports) AS passport_internal_id
            FROM vulnerability_dashboard_details
            WHERE origin = '' AND scope = '' AND selector IN ({selector_filter})
        """
    return f"""
        WITH candidates AS (
            {native}
            {extra}
        ), documents AS MATERIALIZED (
            SELECT candidates.selector, passport.raw_detail_json::jsonb AS raw_detail_json
            FROM candidates
            JOIN vulnerability_passports AS passport ON passport.internal_id = candidates.passport_internal_id
        )
        SELECT selector, MAX({_passport_fix_sql("documents")}) AS how_to_fix
        FROM documents GROUP BY selector
    """


def _fix_rollup_cte() -> str:
    lookup = _fix_lookup(
        "SELECT DISTINCT selector FROM filtered_findings",
        "internal_id IN (SELECT DISTINCT passport_id FROM filtered_findings)",
    )
    return f", fix_rollup AS ({lookup})"


def _fix_text_query(selectors: list[Any], *, dashboard: bool = False) -> tuple[str, list[Any]]:
    """Bounded follow-up lookup: fix text only for the selected selectors."""
    unique_selectors = [value for value in dict.fromkeys(selectors) if value]
    if not unique_selectors:
        return "", []
    cti_ids = [
        selector.removeprefix("id:")
        for selector in unique_selectors
        if isinstance(selector, str) and selector.startswith(("id:wazuh-cti:", "id:circl:"))
    ]
    placeholders = ", ".join(["%s"] * len(unique_selectors))
    query = _fix_lookup(placeholders, "internal_id = ANY(%s)" if cti_ids else "", dashboard=dashboard)
    return query, unique_selectors + ([cti_ids] if cti_ids else [])


def _attach_fix_text(
    rows: list[dict[str, Any]],
    fix_map: dict[Any, Any] | None,
) -> list[dict[str, Any]]:
    for row in rows:
        how_to_fix = (fix_map or {}).get(row.get("selector"))
        row["how_to_fix"] = (how_to_fix or "").strip() or None
        row["has_fix"] = bool((how_to_fix or "").strip())
    return rows


HAS_FIX_FILTER_VALUES = {"yes", "no", "any"}
SUMMARY_FINDINGS_TABLE = "vulnerability_summary_findings"


def _dashboard_origin(source: VulnerabilitySource | None, has_fix: str | None, fix_q: str | None) -> str | None:
    """Return a stored population, or None when findings must be filtered."""
    fix = (has_fix or "any").strip().lower()
    if fix == "any":
        return source or ""
    if source or fix_q:
        return None
    return f"fix:{fix}"


# Rank narrow rows before collecting component arrays or sorting host metadata.
# All hosts tied at the cutoff must participate in the final tie breakers.
_DASHBOARD_TOTALS = """
    , selectors AS (
        SELECT selector, MIN(severity_rank) AS severity_rank,
               COUNT(DISTINCT asset_id) AS hosts, COUNT(*) AS hits
        FROM filtered_findings GROUP BY selector
    ), hosts AS (
        SELECT asset_id, MIN(severity_rank) AS severity_rank, COUNT(*) AS hits
        FROM filtered_findings GROUP BY asset_id
    ), cves AS (
        SELECT upper(trim(cve)) FROM filtered_findings
        WHERE NULLIF(trim(cve), '') IS NOT NULL GROUP BY 1
    )
    SELECT COUNT(*) AS affected_hosts, COALESCE(SUM(hits), 0) AS findings,
           COUNT(*) FILTER (WHERE severity_rank <= 2) AS high_risk_hosts,
           (SELECT COUNT(*) FROM cves) AS unique_cves,
           (SELECT COUNT(selector) FROM selectors) AS unique_vulnerabilities,
           (SELECT COUNT(*) FROM selectors WHERE severity_rank = 5) AS unrated_vulnerabilities,
           ARRAY(SELECT selector FROM selectors
                 ORDER BY hosts DESC, hits DESC, selector ASC LIMIT 8) AS top_selectors,
           ARRAY(SELECT asset_id FROM hosts
                 ORDER BY hits DESC FETCH FIRST 8 ROWS WITH TIES) AS top_assets
    FROM hosts
"""

# For one asset, count packages without expanding the CTI arrays. Only the
# eight selectors in the top list need individual package names and group IDs.
_ASSET_TOTALS = """
    , buckets AS (
        SELECT selector, severity, severity_rank, SUM(weight) AS hits
        FROM filtered_findings GROUP BY selector, severity, severity_rank
    ), selectors AS (
        SELECT selector, MIN(severity_rank) AS severity_rank, SUM(hits) AS hits
        FROM buckets GROUP BY selector
    ), levels AS (
        SELECT severity, severity_rank, COUNT(*) AS unique_vulnerabilities,
               1 AS affected_hosts, SUM(hits) AS findings
        FROM buckets GROUP BY severity, severity_rank
    ), cves AS (
        SELECT upper(trim(cve)) FROM filtered_findings
        WHERE NULLIF(trim(cve), '') IS NOT NULL GROUP BY 1
    ), host AS (
        SELECT asset_id, MAX(cvss_score) AS cvss_score, ARRAY_AGG(DISTINCT source_type ORDER BY source_type) AS sources
        FROM filtered_findings GROUP BY asset_id
    ), card AS (
        SELECT h.*, c.display_name, c.hostname, c.fqdn, c.ip_address, c.os_name,
               c.os_version, c.asset_type, c.last_seen,
               (SELECT severity FROM levels ORDER BY severity_rank LIMIT 1) AS severity
        FROM host h JOIN asset_cards c USING (asset_id)
    )
    SELECT (COUNT(*) > 0)::int AS affected_hosts, SUM(hits) AS findings,
           (MIN(severity_rank) <= 2)::int AS high_risk_hosts,
           (SELECT COUNT(*) FROM cves) AS unique_cves, COUNT(*) AS unique_vulnerabilities,
           COUNT(*) FILTER (WHERE severity_rank <= 2) AS high_risk_vulnerabilities,
           COUNT(*) FILTER (WHERE severity_rank = 5) AS unrated_vulnerabilities,
           ARRAY(SELECT selector FROM selectors ORDER BY hits DESC, selector LIMIT 8) AS top_selectors,
           (SELECT jsonb_agg(levels ORDER BY severity_rank) FROM levels) AS by_severity,
           (SELECT to_jsonb(card) FROM card) AS top_host
    FROM selectors
"""

# Recheck passport availability, the current inventory timestamp and native
# duplicates on every live read. Expand package arrays only for selected keys.
_DASHBOARD_CTI = """
    SELECT p.*, 'id:' || p.passport_id AS selector
    FROM vulnerability_dashboard_current_cti p {passport_filter}
"""

_CTI_PAGE_DETAILS = """
    SELECT m.selector, m.asset_id, m.passport_id, m.cve_name, m.severity,
           COALESCE(NULLIF(m.name, ''), m.cve_name) AS name,
           CASE WHEN m.score ~ '^[0-9]+([.][0-9]+)?$' THEN m.score::numeric END AS cvss_score,
           package.object_name, package.group_id, NULL::text AS updated_at,
           CASE WHEN starts_with(m.passport_id, 'circl:') THEN 'circl' ELSE 'wazuh' END AS source_type
    FROM dashboard_cti m JOIN selected s ON s.selector = m.selector
    CROSS JOIN LATERAL unnest(m.group_ids, m.object_names) AS package(group_id, object_name)
"""

# The incremental builder already checked freshness and native suppression.
# Fetch package arrays only for CTI entries among the eight selected keys.
_PRIMARY_CTI_DETAILS = """
    SELECT s.selector, i.asset_id, i.passport_id, i.cve_name, v.severity,
           COALESCE(NULLIF(v.name, ''), i.cve_name) AS name,
           k.cvss_score, package.object_name, package.group_id, NULL::text AS updated_at, k.source_type
    FROM selected s
    CROSS JOIN LATERAL (
        SELECT * FROM vulnerability_dashboard_compact WHERE selector = s.selector OFFSET 0
    ) k
    CROSS JOIN LATERAL (
        SELECT * FROM vulnerability_dashboard_inventory
        WHERE asset_id = k.asset_id AND passport_id = substr(k.selector, 4) AND cve_name = k.cve_name LIMIT 1
    ) i
    JOIN vulnerability_passports v ON v.internal_id = i.passport_id
    CROSS JOIN LATERAL unnest(i.group_ids, i.object_names) AS package(group_id, object_name)
"""

_SELECTOR_AGGREGATE = """
SELECT
    selector,
    MAX(NULLIF(vulnerability_id, '')) AS vulnerability_id,
    MAX(NULLIF(cve, '')) AS cve,
    MAX(NULLIF(name, '')) AS name,
    CASE MIN(severity_rank)
        WHEN 1 THEN 'critical' WHEN 2 THEN 'high' WHEN 3 THEN 'medium'
        WHEN 4 THEN 'low' ELSE 'unknown' END AS severity,
    MIN(severity_rank) AS severity_rank,
    MAX(cvss_score) AS cvss_score,
    COUNT(DISTINCT asset_id) AS affected_hosts,
    COUNT(*) AS findings,
    COUNT(DISTINCT group_id) AS affected_objects,
    ARRAY_AGG(DISTINCT object_name ORDER BY object_name)
        FILTER (WHERE NULLIF(object_name, '') IS NOT NULL)
        AS components,
    ARRAY_AGG(DISTINCT source_type ORDER BY source_type) AS sources,
    ARRAY_AGG(DISTINCT container_name ORDER BY container_name)
        FILTER (WHERE NULLIF(container_name, '') IS NOT NULL)
        AS docker_containers,
    ARRAY_AGG(DISTINCT image_name ORDER BY image_name)
        FILTER (WHERE NULLIF(image_name, '') IS NOT NULL)
        AS docker_images,
    MAX(last_seen) AS last_seen
"""
_SUMMARY_TOP_SELECT = _SELECTOR_AGGREGATE + ", '[]'::jsonb AS passports"


_DOCKER_JOIN = "LEFT JOIN vulnerability_docker_fields docker ON docker.finding_id=finding.id"
_DOCKER_COLUMNS = """
    coalesce(docker.container_name, vulnerability_group.docker_container_name) AS container_name,
    coalesce(docker.image_name, vulnerability_group.docker_image_name, docker.image_fallback) AS image_name
"""
# Migrations 0057 and 0059 build the independent reference view before
# normalized fields exist. Keep that view based on the original documents.
_RAW_DOCKER_COLUMNS = """
    CASE
        WHEN vulnerability_group.source_type = 'docker' THEN COALESCE(
            NULLIF(finding.vulnerability_json::jsonb ->> 'container_name', ''),
            NULLIF(finding.vulnerability_json::jsonb #>> '{docker_container,container_name}', ''),
            NULLIF(vulnerability_group.group_json::jsonb ->> 'container_name', ''),
            NULLIF(vulnerability_group.name, '')
        )
        ELSE NULL
    END AS container_name,
    CASE
        WHEN vulnerability_group.source_type = 'docker' THEN COALESCE(
            NULLIF(finding.vulnerability_json::jsonb #>> '{docker_image,image_name}', ''),
            NULLIF(vulnerability_group.group_json::jsonb ->> 'image_name', ''),
            NULLIF(finding.vulnerability_json::jsonb ->> 'image_id', ''),
            NULLIF(finding.vulnerability_json::jsonb #>> '{docker_image,image_key}', '')
        )
        ELSE NULL
    END AS image_name
"""


def _filtered_findings_cte(
    *,
    q: str | None = None,
    host_q: str | None = None,
    os: str | None = None,
    asset_type: str | None = None,
    asset_id: str | None = None,
    severity: str | None = None,
    source: VulnerabilitySource | None = None,
    has_fix: str | None = None,
    fix_q: str | None = None,
    selector: str | None = None,
    include_details: bool = True,
    dashboard_page: bool = False,
    primary_build: bool = False,
    raw_docker: bool = False,
    dashboard_build: bool = False,
    dashboard_edits: list[str] | None = None,
    compact_asset: bool = False,
) -> tuple[str, list[Any]]:
    native_filters = [
        "COALESCE(NULLIF(TRIM(finding.vulnerability_id), ''), "
        "NULLIF(TRIM(finding.cve_name), ''), NULLIF(TRIM(finding.name), ''), "
        "NULLIF(TRIM(finding.vulnerability_instance_id), '')) IS NOT NULL"
    ]
    if dashboard_page:
        native_filters.append("finding.selector IN (SELECT selector FROM selected)")
    filters: list[str] = []
    params: list[Any] = []
    native_params: list[Any] = []
    wazuh_filters: list[str] = []
    wazuh_params: list[Any] = []
    if dashboard_edits:
        native_filters.append("finding.asset_id = ANY(%s)")
        native_params.append(dashboard_edits)
        wazuh_filters.append("finding.asset_id = ANY(%s)")
        wazuh_params.append(dashboard_edits)
    if q:
        like = contains_literal(q.strip())
        # One UNION branch per searched column: an OR that spans finding and
        # group columns cannot use any index, while each branch can use its own
        # trigram index (migration 0035). Matches exactly the same findings.
        native_filters.append(
            "finding.id IN ("
            "SELECT id FROM asset_card_vulnerabilities WHERE vulnerability_id ILIKE %s "
            "UNION SELECT id FROM asset_card_vulnerabilities WHERE cve_name ILIKE %s "
            "UNION SELECT id FROM asset_card_vulnerabilities WHERE name ILIKE %s "
            "UNION SELECT matched.id FROM asset_card_vulnerability_groups AS matched_group "
            "JOIN asset_card_vulnerabilities AS matched ON matched.group_id = matched_group.id "
            "WHERE matched_group.name ILIKE %s)"
        )
        native_params.extend([like, like, like, like])
        wazuh_filters.append(
            "(finding.passport_id ILIKE %s OR finding.cve_name ILIKE %s "
            "OR finding.name ILIKE %s OR finding.object_name ILIKE %s)"
        )
        wazuh_params.extend([like, like, like, like])
    if host_q:
        like = contains_literal(host_q.strip())
        filters.append(
            "(card.asset_id ILIKE %s OR card.display_name ILIKE %s OR card.hostname ILIKE %s "
            "OR card.fqdn ILIKE %s OR card.ip_address ILIKE %s)"
        )
        params.extend([like, like, like, like, like])
    if os:
        like = contains_literal(os.strip())
        filters.append("(card.os_name ILIKE %s OR card.os_version ILIKE %s)")
        params.extend([like, like])
    if asset_type:
        filters.append("card.asset_type ILIKE %s")
        params.append(contains_literal(asset_type.strip()))
    if asset_id:
        filters.append("card.asset_id = %s")
        params.append(asset_id.strip())
    if severity:
        normalized = severity.strip().lower()
        normalized = normalized if normalized in {"critical", "high", "medium", "low"} else "unknown"
        filters.append(f"{_normalized_severity('finding.severity')} = %s")
        params.append(normalized)
    if source in ("wazuh", "circl"):
        wazuh_filters.append("finding.source_type = %s")
        wazuh_params.append(source)
    elif source:
        native_filters.append("vulnerability_group.source_type = %s")
        native_params.append(source)
    if has_fix:
        normalized = has_fix.strip().lower()
        if normalized not in HAS_FIX_FILTER_VALUES:
            raise ValueError(f"Unsupported has_fix filter: {has_fix}")
        if normalized in {"yes", "no"}:
            prefix = "NOT " if normalized == "no" else ""
            sql, fix_params = _has_fix_exists_sql(fix_q)
            native_filters.append(prefix + sql)
            native_params.extend(fix_params)
            sql, fix_params = _has_fix_exists_sql(fix_q, wazuh=True)
            wazuh_filters.append(prefix + sql)
            wazuh_params.extend(fix_params)
    if selector:
        filters.append(f"({VULNERABILITY_SELECTOR_SQL}) = %s")
        params.append(selector)
        # CTI selectors are exactly 'id:' || passport.internal_id. Filter the
        # indexed key too, before expanding unrelated passports in the view.
        if selector.startswith("id:"):
            wazuh_filters.append("finding.passport_id = %s")
            wazuh_params.append(selector[3:])
        else:
            wazuh_filters.append("FALSE")

    detail_columns = f""",
                finding.id AS finding_id,
                NULL::text AS passport_id,
                finding.vulnerability_id,
                finding.vulnerability_instance_id,
                finding.cve_name AS cve,
                finding.name,
                {_normalized_severity("finding.severity")} AS severity,
                {_severity_rank("finding.severity")} AS severity_rank,
                finding.cvss_score,
                finding.updated_at,
                vulnerability_group.id::text AS group_id,
                vulnerability_group.source_type,
                vulnerability_group.collection_id,
                vulnerability_group.name AS object_name,
                vulnerability_group.truncated,
                {_RAW_DOCKER_COLUMNS if raw_docker else _DOCKER_COLUMNS},
                card.asset_id,
                card.display_name,
                card.hostname,
                card.fqdn,
                card.ip_address,
                card.os_name,
                card.os_version,
                card.asset_type,
                card.last_seen
    """ if include_details else ""
    if compact_asset:
        detail_columns = f""", finding.cve_name, {_normalized_severity("finding.severity")},
            {_severity_rank("finding.severity")}, finding.cvss_score, vulnerability_group.source_type,
            card.asset_id, 1"""
    branches = []
    query_params: list[Any] = []
    if source not in ("wazuh", "circl"):
        where = " AND ".join([*native_filters, *filters])
        branches.append(f"""
            SELECT
                {VULNERABILITY_SELECTOR_SQL} AS selector
                {detail_columns}
            FROM asset_card_vulnerabilities AS finding
            JOIN asset_card_vulnerability_groups AS vulnerability_group
                ON vulnerability_group.id = finding.group_id
            {_DOCKER_JOIN if not raw_docker else ""}
            JOIN asset_cards AS card
                ON card.asset_id = finding.asset_id
            WHERE {where}
        """)
        query_params.extend([*native_params, *params])
    if source in (None, "wazuh", "circl"):
        cti_selector = "finding.selector"
        cti_source = "local_cti_analytics_findings"
        if dashboard_page:
            cti_source = "(" + (_PRIMARY_CTI_DETAILS if primary_build else _CTI_PAGE_DETAILS) + ")"
        elif dashboard_build:
            cti_source = "vulnerability_dashboard_matches"
        where = " AND ".join([*wazuh_filters, *filters]) or "TRUE"
        wazuh_details = f""",
                NULL::bigint, finding.passport_id, finding.passport_id, NULL::text,
                finding.cve_name, finding.name,
                {_normalized_severity("finding.severity")}, {_severity_rank("finding.severity")},
                finding.cvss_score, finding.updated_at, finding.group_id, finding.source_type,
                NULL::text, finding.object_name, FALSE, NULL::text, NULL::text,
                card.asset_id, card.display_name, card.hostname, card.fqdn, card.ip_address,
                card.os_name, card.os_version, card.asset_type, card.last_seen
        """ if include_details else ""
        if compact_asset:
            cti_selector = "'id:' || finding.passport_id"
            cti_source = "vulnerability_dashboard_cti"
            wazuh_details = f""", finding.cve_name, {_normalized_severity("finding.severity")}, {_severity_rank("finding.severity")},
                finding.cvss_score, finding.source_type, card.asset_id, cardinality(finding.group_ids)"""
        branches.append(f"""
            SELECT {cti_selector} {wazuh_details}
            FROM {cti_source} AS finding
            JOIN asset_cards AS card ON card.asset_id = finding.asset_id
            WHERE {where}
        """)
        query_params.extend([*wazuh_params, *params])
    columns = (
        "selector, finding_id, passport_id, vulnerability_id, vulnerability_instance_id, cve, name, "
        "severity, severity_rank, cvss_score, updated_at, group_id, source_type, collection_id, "
        "object_name, truncated, container_name, image_name, asset_id, display_name, hostname, fqdn, "
        "ip_address, os_name, os_version, asset_type, last_seen"
        if include_details else "selector"
    )
    if compact_asset:
        columns = "selector, cve, severity, severity_rank, cvss_score, source_type, asset_id, weight"
    return f"WITH filtered_findings ({columns}) AS ({' UNION ALL '.join(branches)})", query_params


def cti_host_sql() -> str:
    host_counts = ", ".join(
        f"COALESCE(SUM(findings) FILTER (WHERE rank = {i}), 0) AS findings_{label}"
        for i, label in enumerate(VULNERABILITY_SEVERITIES, 1)
    )
    return f"""
        SELECT asset_id, SUM(findings) AS findings, COUNT(DISTINCT selector) AS unique_vulnerabilities,
               COUNT(DISTINCT selector) FILTER (WHERE rank <= 2) AS high_risk_vulnerabilities,
               MIN(rank) AS severity_rank, MAX(cvss_score) AS cvss_score,
               ARRAY_AGG(DISTINCT source_type) AS sources, {host_counts}
        FROM compact GROUP BY asset_id
    """


CTI_SELECTOR_SQL = """
    SELECT selector, MIN(rank) AS severity_rank, ARRAY[MIN(rank)]::smallint[] AS severity_ranks,
           COUNT(DISTINCT asset_id) AS affected_hosts, SUM(findings) AS findings,
           ARRAY_AGG(DISTINCT cve_name) AS cves
    FROM compact GROUP BY selector
"""


def _combined_summary_sql(*, incremental: bool = False, raw_docker: bool = False) -> str:
    """Merge the native rollups and current CTI, counting shared keys once."""
    details, _ = _filtered_findings_cte(dashboard_page=True, primary_build=incremental, raw_docker=raw_docker)
    merged_counts = ", ".join(
        f"SUM(findings_{label}) AS findings_{label}" for label in VULNERABILITY_SEVERITIES
    )
    severity_rows = " UNION ALL ".join(
        f"""SELECT '{label}' AS severity, {i} AS severity_rank,
                   SUM(findings_{label}) AS findings,
                   COUNT(*) FILTER (WHERE findings_{label} > 0) AS affected_hosts,
                   (SELECT COUNT(*) FROM selectors WHERE {i} = ANY(severity_ranks)) AS unique_vulnerabilities
            FROM hosts HAVING SUM(findings_{label}) > 0"""
        for i, label in enumerate(VULNERABILITY_SEVERITIES, 1)
    )
    inputs = f"""
        dashboard_cti AS MATERIALIZED (
            {_DASHBOARD_CTI.format(passport_filter="")}
        ), compact AS MATERIALIZED (
            SELECT selector, asset_id, cve_name, findings, {_severity_rank("severity")} AS rank,
                   CASE WHEN score ~ '^[0-9]+([.][0-9]+)?$' THEN score::numeric END AS cvss_score,
                   CASE WHEN starts_with(passport_id, 'circl:') THEN 'circl' ELSE 'wazuh' END AS source_type
            FROM dashboard_cti
        ), cti_selectors AS ({CTI_SELECTOR_SQL})
    """
    hosts = cti_host_sql()
    if incremental:
        inputs = """
            compact AS NOT MATERIALIZED (SELECT * FROM vulnerability_dashboard_compact),
            cti_selectors AS NOT MATERIALIZED (SELECT * FROM vulnerability_dashboard_selectors)
        """
        hosts = "SELECT * FROM vulnerability_dashboard_hosts"
    return f"""
        WITH {inputs}, shared_keys AS MATERIALIZED (
            -- Resolve overlaps before touching any per-host rows. Otherwise
            -- PostgreSQL may probe native findings for every CTI asset.
            SELECT ct.selector, ct.severity_rank FROM cti_selectors ct
            JOIN vulnerability_rollup USING (selector)
        ), shared AS MATERIALIZED (
            SELECT k.selector, native.asset_id, k.severity_rank <= 2 AND native.high_risk AS both_high
            FROM shared_keys k
            CROSS JOIN LATERAL (
                SELECT finding.asset_id, bool_or({_severity_rank("finding.severity")} <= 2) AS high_risk
                FROM asset_card_vulnerabilities finding
                WHERE finding.selector = k.selector AND {_VALID_FINDING_SQL}
                GROUP BY finding.asset_id
            ) native
            WHERE EXISTS (SELECT FROM compact m WHERE m.selector = k.selector AND m.asset_id = native.asset_id)
        ), selectors AS (
            SELECT selector, least(n.severity_rank, ct.severity_rank) AS severity_rank,
                   n.severity_ranks || ct.severity_ranks AS severity_ranks,
                   coalesce(n.affected_hosts, 0) + coalesce(ct.affected_hosts, 0) - coalesce(s.duplicates, 0)
                       AS affected_hosts,
                   coalesce(n.findings, 0) + coalesce(ct.findings, 0) AS findings
            FROM vulnerability_rollup n FULL JOIN cti_selectors ct USING (selector)
            LEFT JOIN (SELECT selector, count(*) AS duplicates FROM shared GROUP BY selector) s USING (selector)
        ), selected AS (
            SELECT selector FROM selectors ORDER BY affected_hosts DESC, findings DESC, selector LIMIT 8
        ), host_parts AS (
            SELECT asset_id, findings, unique_vulnerabilities, high_risk_vulnerabilities,
                   severity_rank, cvss_score, sources, findings_critical, findings_high,
                   findings_medium, findings_low, findings_unknown
            FROM vulnerability_host_rollup
            UNION ALL
            {hosts}
        ), host_totals AS (
            SELECT asset_id, SUM(findings) AS finding_count, SUM(unique_vulnerabilities) AS unique_vulnerabilities,
                   SUM(high_risk_vulnerabilities) AS high_risk_vulnerabilities, MIN(severity_rank) AS severity_rank,
                   MAX(cvss_score) AS cvss_score, {merged_counts}
            FROM host_parts GROUP BY asset_id
        ), hosts AS (
            SELECT h.asset_id, h.finding_count, h.severity_rank, h.cvss_score,
                   h.unique_vulnerabilities - coalesce(s.duplicates, 0) AS unique_vulnerabilities,
                   h.high_risk_vulnerabilities - coalesce(s.high_duplicates, 0) AS high_risk_vulnerabilities,
                   h.findings_critical, h.findings_high, h.findings_medium, h.findings_low, h.findings_unknown
            FROM host_totals h LEFT JOIN (
                SELECT asset_id, count(*) AS duplicates, count(*) FILTER (WHERE both_high) AS high_duplicates
                FROM shared GROUP BY asset_id
            ) s USING (asset_id)
        ), top_hosts AS (
            SELECT h.*, c.display_name, c.hostname, c.fqdn, c.ip_address, c.os_name, c.os_version,
                   c.asset_type, c.last_seen,
                   CASE h.severity_rank WHEN 1 THEN 'critical' WHEN 2 THEN 'high'
                       WHEN 3 THEN 'medium' WHEN 4 THEN 'low' ELSE 'unknown' END AS severity,
                   ARRAY(SELECT DISTINCT src FROM host_parts hp, unnest(hp.sources) src
                         WHERE hp.asset_id = h.asset_id ORDER BY src) AS sources
            FROM hosts h JOIN asset_cards c USING (asset_id)
            ORDER BY finding_count DESC, high_risk_vulnerabilities DESC, unique_vulnerabilities DESC, h.asset_id
            LIMIT 8
        ), top_vulns AS (
            {details}
            {_SUMMARY_TOP_SELECT}
            FROM filtered_findings GROUP BY selector
            ORDER BY affected_hosts DESC, findings DESC, selector
        ), cves AS (
            SELECT unnest(cves) FROM vulnerability_rollup
            UNION SELECT unnest(cves) FROM cti_selectors
        ), severities AS ({severity_rows})
        SELECT COUNT(*) AS affected_hosts, SUM(finding_count) AS findings,
               COUNT(*) FILTER (WHERE severity_rank <= 2) AS high_risk_hosts,
               (SELECT COUNT(*) FROM selectors) AS unique_vulnerabilities,
               (SELECT COUNT(*) FROM selectors WHERE severity_rank = 5) AS unrated_vulnerabilities,
               (SELECT COUNT(*) FROM cves) AS unique_cves,
               (SELECT jsonb_agg(s ORDER BY severity_rank) FROM severities s) AS by_severity,
               (SELECT jsonb_agg(h ORDER BY finding_count DESC, high_risk_vulnerabilities DESC,
                        unique_vulnerabilities DESC, asset_id) FROM top_hosts h) AS top_hosts,
               (SELECT jsonb_agg(v ORDER BY affected_hosts DESC, findings DESC, selector)
                FROM top_vulns v) AS top_vulnerabilities
        FROM hosts
    """


def dashboard_primary_source_sql(*, incremental: bool = False) -> str:
    """The first screen is a complete summary, independent of the filtered pages."""
    return f"""
        WITH summary AS ({_combined_summary_sql(incremental=incremental, raw_docker=True)}), coverage AS (
            SELECT COUNT(*) AS cards_total, MIN(last_seen) AS oldest_at, MAX(last_seen) AS freshest_at,
                   (SELECT COUNT(*) FROM asset_card_vulnerability_groups JOIN asset_cards USING (asset_id)
                    WHERE truncated) AS truncated_groups
            FROM asset_cards
        )
        SELECT c.cards_total AS hosts_total, s.affected_hosts, s.high_risk_hosts,
               coalesce(s.findings, 0)::bigint AS findings, c.truncated_groups = 0 AS complete,
               jsonb_build_object(
                   'coverage', to_jsonb(c) || jsonb_build_object('cards_with_findings', s.affected_hosts),
                   'totals', to_jsonb(s) - 'by_severity' - 'top_hosts' - 'top_vulnerabilities',
                   'by_severity', s.by_severity, 'top_hosts', s.top_hosts,
                   'top_vulnerabilities', s.top_vulnerabilities
               ) AS payload
        FROM summary s CROSS JOIN coverage c
    """


def _decode_vulnerability(row: dict[str, Any]) -> dict[str, Any]:
    cvss_score = decimal_to_number(row.get("cvss_score"))
    passports = list(row.get("passports") or [])
    short_description = next(
        (
            str(passport.get("short_description")).strip()
            for passport in passports
            if isinstance(passport, dict) and passport.get("short_description")
        ),
        None,
    )
    return {
        "selector": row.get("selector"),
        "vulnerability_id": row.get("vulnerability_id"),
        "cve": row.get("cve"),
        "name": row.get("name"),
        "severity": row.get("severity") or "unknown",
        "cvss_score": cvss_score,
        "max_cvss": cvss_score,
        "affected_hosts": int(row.get("affected_hosts") or 0),
        "findings": int(row.get("findings") or 0),
        "affected_objects": int(row.get("affected_objects") or 0),
        "components": list(row.get("components") or []),
        "sources": list(row.get("sources") or []),
        "docker_containers": list(row.get("docker_containers") or []),
        "docker_images": list(row.get("docker_images") or []),
        "passports": passports,
        "short_description": short_description,
        "how_to_fix": (row.get("how_to_fix") or "").strip() or None,
        "has_fix": bool((row.get("how_to_fix") or "").strip()),
        "last_seen": row.get("last_seen"),
    }


def _decode_trending_passport(row: dict[str, Any]) -> dict[str, Any]:
    cves = json_loads(row.get("cves_json"), [])
    cves = cves if isinstance(cves, list) else []
    cve = None
    for item in cves:
        if isinstance(item, str) and item.strip():
            cve = item.strip()
            break
        if isinstance(item, dict):
            cve = next(
                (
                    str(item.get(key)).strip()
                    for key in ("display_name", "displayName", "cve", "name", "value", "id")
                    if item.get(key)
                ),
                None,
            )
            if cve:
                break
    external_id = row.get("external_id")
    if not cve and str(external_id or "").upper().startswith("CVE-"):
        cve = str(external_id)

    score = decimal_to_number(row.get("score_numeric"))
    if score is None:
        score = row.get("score")
    severity = str(row.get("severity") or "").strip().lower()
    if severity not in {"critical", "high", "medium", "low"}:
        numeric_score = decimal_to_number(row.get("score_numeric"))
        if numeric_score is None:
            severity = "unknown"
        elif numeric_score >= 9:
            severity = "critical"
        elif numeric_score >= 7:
            severity = "high"
        elif numeric_score >= 4:
            severity = "medium"
        else:
            severity = "low"

    vendors = json_loads(row.get("vendors_json"), [])
    components = json_loads(row.get("affected_components_json"), [])
    sources = list(row.get("sources") or [])
    contexts = []
    if "docker" in sources:
        contexts.append("docker")
    if any(source in {"os", "software"} for source in sources):
        contexts.append("software_os")
    return {
        "internal_id": row.get("internal_id"),
        "external_id": external_id,
        "cve": cve,
        "name": row.get("name"),
        "severity": severity,
        "score": score,
        "description": row.get("description"),
        "issue_time": row.get("issue_time"),
        "is_trend_since": row.get("is_trend_since"),
        "vendors": vendors if isinstance(vendors, list) else [],
        "affected_components": components if isinstance(components, list) else [],
        "affected_hosts": int(row.get("affected_hosts") or 0),
        "affected_hosts_total": int(row.get("affected_hosts_total") or 0),
        "docker_affected_hosts": int(row.get("docker_affected_hosts") or 0),
        "software_os_affected_hosts": int(row.get("software_os_affected_hosts") or 0),
        "findings": int(row.get("findings") or 0),
        "findings_total": int(row.get("findings_total") or 0),
        "docker_findings": int(row.get("docker_findings") or 0),
        "software_os_findings": int(row.get("software_os_findings") or 0),
        "sources": sources,
        "contexts": contexts,
        "docker_containers": list(row.get("docker_containers") or []),
        "docker_images": list(row.get("docker_images") or []),
        "synced_at": row.get("synced_at"),
    }


def _decode_host(row: dict[str, Any]) -> dict[str, Any]:
    cvss_score = decimal_to_number(row.get("cvss_score"))
    remediation = None
    if row.get("remediation_case_id"):
        remediation = {
            "case_id": row.get("remediation_case_id"),
            "version": int(row.get("remediation_version") or 0),
            "status": row.get("remediation_status"),
            "assignee": row.get("remediation_assignee"),
            "due_at": row.get("remediation_due_at"),
            "resolved_at": row.get("remediation_resolved_at"),
            "overdue": bool(row.get("remediation_overdue")),
        }
    return {
        "asset_id": row.get("asset_id"),
        "display_name": row.get("display_name"),
        "hostname": row.get("hostname"),
        "fqdn": row.get("fqdn"),
        "ip_address": row.get("ip_address"),
        "os_name": row.get("os_name"),
        "os_version": row.get("os_version"),
        "asset_type": row.get("asset_type"),
        "severity": row.get("severity") or "unknown",
        "cvss_score": cvss_score,
        "max_cvss": cvss_score,
        "finding_count": int(row.get("finding_count") or 0),
        "unique_vulnerabilities": int(row.get("unique_vulnerabilities") or 0),
        "high_risk_vulnerabilities": int(row.get("high_risk_vulnerabilities") or 0),
        "objects": list(row.get("objects") or []),
        "sources": list(row.get("sources") or []),
        "docker_containers": list(row.get("docker_containers") or []),
        "docker_images": list(row.get("docker_images") or []),
        "last_seen": row.get("last_seen"),
        "remediation": remediation,
    }


def _decode_snapshot_rows(rows: list[Any]) -> list[dict[str, Any]]:
    snapshots: dict[int, dict[str, Any]] = {}
    for raw_row in rows:
        row = dict(raw_row)
        snapshot_id = int(row["id"])
        snapshot = snapshots.get(snapshot_id)
        if snapshot is None:
            snapshot = {
                "id": snapshot_id,
                "scope": row.get("scope") or VULNERABILITY_TRENDS_SCOPE,
                "trigger_kind": row.get("trigger_kind"),
                "trigger_id": row.get("trigger_id"),
                "captured_at": row.get("captured_at"),
                "totals": {
                    "hosts_total": int(row.get("hosts_total") or 0),
                    "affected_hosts": int(row.get("affected_hosts") or 0),
                    "findings": int(row.get("findings") or 0),
                    "unique_vulnerabilities": int(row.get("unique_vulnerabilities") or 0),
                    "unique_cves": int(row.get("unique_cves") or 0),
                    "high_risk_hosts": int(row.get("high_risk_hosts") or 0),
                    "unrated_vulnerabilities": int(row.get("unrated_vulnerabilities") or 0),
                },
                "by_severity": {
                    severity: {
                        "findings": 0,
                        "affected_hosts": 0,
                        "unique_vulnerabilities": 0,
                    }
                    for severity in VULNERABILITY_SEVERITIES
                },
                "coverage": {
                    "cards_total": int(row.get("coverage_cards_total") or 0),
                    "cards_with_findings": int(row.get("coverage_cards_with_findings") or 0),
                    "truncated_groups": int(row.get("coverage_truncated_groups") or 0),
                    "complete": bool(row.get("coverage_complete")),
                    "oldest_at": row.get("coverage_oldest_at"),
                    "freshest_at": row.get("coverage_freshest_at"),
                },
            }
            snapshots[snapshot_id] = snapshot

        severity = row.get("severity")
        if severity in VULNERABILITY_SEVERITIES:
            snapshot["by_severity"][severity] = {
                "findings": int(row.get("severity_findings") or 0),
                "affected_hosts": int(row.get("severity_affected_hosts") or 0),
                "unique_vulnerabilities": int(row.get("severity_unique_vulnerabilities") or 0),
            }
    return list(snapshots.values())


_VALID_FINDING_SQL = """COALESCE(
    NULLIF(TRIM(finding.vulnerability_id), ''),
    NULLIF(TRIM(finding.cve_name), ''),
    NULLIF(TRIM(finding.name), ''),
    NULLIF(TRIM(finding.vulnerability_instance_id), '')
) IS NOT NULL"""

# Shared by the live aggregate and the rollup fast path: both provide ``paged``
# (one row per selector of the page) and ``filtered_findings`` (selector,
# finding_id of the findings behind those selectors).
_PAGE_LINKS = """, page_links AS (
                SELECT paged.selector,
                       COALESCE(f.passport_id, link.passport_internal_id) AS passport_id,
                       MIN(CASE link.match_method WHEN 'vulner_id' THEN 0 ELSE 1 END) AS match_priority
                FROM paged
                JOIN filtered_findings AS f ON f.selector = paged.selector
                LEFT JOIN asset_card_vulnerability_passports AS link
                    ON link.asset_vulnerability_id = f.finding_id
                GROUP BY paged.selector, COALESCE(f.passport_id, link.passport_internal_id)
            )"""
_PASSPORT_DETAILS = """, mapped_passports AS (
                SELECT
                    page_links.selector,
                    passport.internal_id,
                    passport.external_id,
                    passport.name,
                    passport.severity,
                    passport.score,
                    passport.issue_time,
                    passport.package_id,
                    passport.package_version,
                    COALESCE(NULLIF(passport.cves_json, ''), '[]')::jsonb AS cves,
                    COALESCE(
                        NULLIF(CASE
                            WHEN jsonb_typeof(passport.raw_detail_json::jsonb -> 'description') = 'string'
                            THEN passport.raw_detail_json::jsonb ->> 'description'
                        END, ''),
                        NULLIF(passport.raw_detail_json::jsonb #>> '{description,text}', ''),
                        NULLIF(passport.raw_detail_json::jsonb #>> '{description,description}', ''),
                        NULLIF(CASE
                            WHEN jsonb_typeof(passport.raw_detail_json::jsonb -> 'vulnerabilityDescription') = 'string'
                            THEN passport.raw_detail_json::jsonb ->> 'vulnerabilityDescription'
                        END, ''),
                        NULLIF(passport.raw_detail_json::jsonb #>> '{vulnerabilityDescription,text}', ''),
                        NULLIF(passport.raw_detail_json::jsonb #>> '{details,description}', ''),
                        NULLIF(CASE
                            WHEN jsonb_typeof(passport.raw_detail_json::jsonb -> 'localizedDescription') = 'string'
                            THEN passport.raw_detail_json::jsonb ->> 'localizedDescription'
                        END, ''),
                        NULLIF(passport.raw_detail_json::jsonb #>> '{localizedDescription,text}', '')
                    ) AS short_description,
                    passport.raw_detail_json IS NOT NULL AS has_detail,
                    page_links.match_priority
                FROM page_links
                JOIN vulnerability_passports AS passport
                    ON passport.internal_id = page_links.passport_id
            ), passport_rollup AS (
                SELECT
                    selector,
                    JSONB_AGG(
                        JSONB_BUILD_OBJECT(
                            'internal_id', internal_id,
                            'external_id', external_id,
                            'name', name,
                            'severity', severity,
                            'score', score,
                            'issue_time', issue_time,
                            'package_id', package_id,
                            'package_version', package_version,
                            'cves', cves,
                            'short_description', short_description,
                            'has_detail', has_detail
                        ) ORDER BY match_priority, internal_id
                    ) AS passports
                FROM mapped_passports
                GROUP BY selector
            )
"""

_PASSPORT_PAGE_CTES = _PAGE_LINKS + _PASSPORT_DETAILS

# The unfiltered list is served from the exact, trigger-maintained rollup table
# (migration 0037). The switch exists to fall back to the live aggregate.
ROLLUP_ENABLED = os.getenv("MPVM_VULNERABILITY_ROLLUP_ENABLED", "true").strip().lower() not in {"0", "false", "no", "off"}
# Sorts that need data the rollup does not hold go through the live aggregate.
_ROLLUP_SORTS = {None, "", "affected_hosts", "findings", "severity", "cvss_score", "max_cvss", "name", "cve"}


def _dashboard_snapshot(
    conn: Any, severity: str | None, origin: str | None = None, *, allow_primary: bool = False,
) -> dict[str, Any] | None:
    # Keep the validity check, page, passports and fixes in the same snapshot.
    conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
    scope = (severity or "").strip().lower()
    if severity and scope not in VULNERABILITY_SEVERITIES:
        scope = "unknown"
    row = conn.execute("""
        SELECT payload FROM vulnerability_dashboard_summary
        WHERE origin = %s AND scope = %s AND NOT EXISTS (SELECT FROM vulnerability_dashboard_edits)
        AND NOT EXISTS (
            SELECT FROM vulnerability_dashboard_dirty WHERE NOT fixes_only OR %s
        )
    """, (origin or "", scope, (origin or "").startswith("fix:"))).fetchone()
    if not row and allow_primary and not origin and not scope:
        row = conn.execute("""
            SELECT payload FROM vulnerability_dashboard_primary
            WHERE NOT EXISTS (SELECT FROM vulnerability_dashboard_changes)
        """).fetchone()
    return row["payload"] if row else None


def _with_dashboard_matches(
    cte: str, params: list[Any], *, q: str | None = None,
) -> tuple[str, list[Any]]:
    """Narrow CTI candidates before unnesting. Keep all original per-finding predicates."""
    if "local_cti_analytics_findings" not in cte:
        return cte, params
    predicates = []
    prefix: list[Any] = []
    if q and "\\" not in q:
        predicates.append("search_text ILIKE %s")
        prefix.append(contains_literal(q.strip()))
    where = " AND ".join(predicates) or "TRUE"
    return f"""
        WITH local_cti_analytics_findings AS NOT MATERIALIZED (
            SELECT * FROM vulnerability_dashboard_matches WHERE {where}
        ), {cte.lstrip().removeprefix("WITH ")}
    """, [*prefix, *params]


def _has_current_wazuh_matches(conn: Any) -> bool:
    row = conn.execute("""
        SELECT EXISTS (
            SELECT 1
            FROM wazuh_asset_assessments AS assessment
            JOIN asset_cards AS card
              ON card.asset_id = assessment.asset_id AND card.last_seen = assessment.inventory_at
            WHERE jsonb_array_length(assessment.result->'matches') > 0
        ) AS present
    """).fetchone()
    return bool(row and row["present"])


class VulnerabilityAnalyticsRepository:
    """Analytics over the latest asset cards and their retained aggregates."""

    def dashboard_primary(self) -> dict[str, Any] | None:
        """Read the small committed first screen, never a partial build."""
        if not ROLLUP_ENABLED:
            return None
        schema.init_db()
        with connection.connect() as conn:
            row = conn.execute("""
                SELECT hosts_total, affected_hosts, high_risk_hosts, findings, complete, built_at
                FROM vulnerability_dashboard_primary p
                WHERE p.findings > 0 AND EXISTS (SELECT FROM vulnerability_dashboard_changes)
                  AND (EXISTS (SELECT FROM vulnerability_dashboard_dirty WHERE NOT fixes_only)
                       OR EXISTS (SELECT FROM vulnerability_dashboard_edits))
            """).fetchone()
            if not row:
                return None
        return {
            "details_pending": True,
            "totals": {name: int(row[name]) for name in (
                "hosts_total", "affected_hosts", "high_risk_hosts", "findings",
            )},
            "coverage": {"complete": row["complete"]},
            "snapshot": {"generated_at": row["built_at"].isoformat(), "stale": True},
        }

    def finding(self, asset_id: str, finding_id: int) -> dict[str, Any] | None:
        with connection.connect() as conn:
            return conn.execute(
                """SELECT f.id::text AS finding_id, f.name, f.cve_name AS cve, f.vulnerability_id,
                          f.severity, f.cvss_score, f.updated_at AS last_seen, 1 AS finding_count,
                          c.asset_id, c.display_name, c.hostname, c.ip_address, c.fqdn, c.os_name, c.os_version,
                          array_remove(ARRAY[g.name], NULL) AS objects, ARRAY[g.source_type] AS sources
                   FROM asset_card_vulnerabilities f
                   JOIN asset_cards c ON c.asset_id=f.asset_id
                   JOIN asset_card_vulnerability_groups g ON g.id=f.group_id AND g.asset_id=f.asset_id
                   WHERE f.asset_id=%s AND f.id=%s""",
                (asset_id, finding_id),
            ).fetchone()

    def cvss(self, cve: str) -> dict[str, Any]:
        with connection.connect() as conn:
            row = conn.execute(
                """
                SELECT MAX(cvss_score) AS score FROM asset_card_vulnerabilities
                WHERE upper(trim(cve_name)) = %s AND cvss_score BETWEEN 0 AND 10
                """,
                (cve,),
            ).fetchone()
            if row and row["score"] is not None:
                return {"cve": cve, "cvss_score": decimal_to_number(row["score"]), "source": "asset_cards"}

            row = conn.execute(
                """
                WITH ids AS (
                    SELECT passport_internal_id FROM vulnerability_passport_cves WHERE cve_name = %s
                    UNION SELECT internal_id FROM vulnerability_passports WHERE external_id = %s
                    UNION SELECT %s::text
                )
                SELECT MAX(CASE WHEN score ~ '^(10([.]0+)?|[0-9]([.][0-9]+)?)$'
                                THEN score::numeric END) AS score
                FROM ids JOIN vulnerability_passports ON internal_id = passport_internal_id
                """,
                (cve, cve, "wazuh-cti:" + cve),
            ).fetchone()
            score = decimal_to_number(row["score"]) if row else None
            return {"cve": cve, "cvss_score": score, "source": "passport" if score is not None else None}

    def cvss_batch(self, cves: list[str]) -> dict[str, dict[str, Any]]:
        """Resolve all exact IDs in one snapshot, consulting passports only for missing scores."""
        with connection.connect() as conn:
            rows = conn.execute("""
                WITH requested AS (SELECT unnest(%s::text[]) AS cve),
                cards AS (
                    SELECT upper(trim(cve_name)) AS cve, max(cvss_score) AS score
                    FROM asset_card_vulnerabilities
                    WHERE upper(trim(cve_name)) = ANY(%s::text[]) AND cvss_score BETWEEN 0 AND 10
                    GROUP BY 1
                ), missing AS (
                    SELECT cve FROM requested LEFT JOIN cards USING (cve) WHERE score IS NULL
                ), ids AS (
                    SELECT cve, passport_internal_id AS id FROM missing
                    JOIN vulnerability_passport_cves ON cve_name = cve
                    UNION ALL SELECT cve, internal_id FROM missing JOIN vulnerability_passports ON external_id = cve
                    UNION ALL SELECT cve, 'wazuh-cti:' || cve FROM missing
                ), passports AS (
                    SELECT cve, max(CASE WHEN score ~ '^(10([.]0+)?|[0-9]([.][0-9]+)?)$'
                                         THEN score::numeric END) AS score
                    FROM ids JOIN vulnerability_passports p ON p.internal_id = ids.id GROUP BY cve
                )
                SELECT cve, coalesce(cards.score, passports.score) AS cvss_score,
                       CASE WHEN cards.score IS NOT NULL THEN 'asset_cards'
                            WHEN passports.score IS NOT NULL THEN 'passport' END AS source
                FROM requested LEFT JOIN cards USING (cve) LEFT JOIN passports USING (cve)
            """, (cves, cves)).fetchall()
        return {r["cve"]: {**r, "cvss_score": decimal_to_number(r["cvss_score"])} for r in rows}

    def cvss_hosts(
        self, *, cvss_min: float, cvss_max: float, limit: int, offset: int, **filters: Any,
    ) -> dict[str, Any]:
        # Filter individual findings before grouping. A higher score outside the
        # range on the same host must not hide an in-range finding.
        cte, params = _filtered_findings_cte(**filters, raw_docker=True)
        with connection.connect() as conn:
            if ROLLUP_ENABLED and _dashboard_snapshot(conn, None, filters.get("source")):
                cte, params = _with_dashboard_matches(cte, params)
            row = conn.execute(cte + """
                , matched AS (
                    SELECT asset_id, max(cvss_score) AS cvss_score, count(*) AS finding_count,
                           count(DISTINCT selector) AS unique_vulnerabilities,
                           array_agg(DISTINCT source_type ORDER BY source_type) AS sources
                    FROM filtered_findings WHERE cvss_score BETWEEN %s AND %s GROUP BY asset_id
                ), page AS (
                    SELECT * FROM matched ORDER BY cvss_score DESC, asset_id LIMIT %s OFFSET %s
                ), enriched AS (
                    SELECT page.*, c.display_name, c.hostname, c.ip_address, c.fqdn, c.last_seen,
                           c.os_name, c.os_version, c.asset_type
                    FROM page JOIN asset_cards c USING (asset_id)
                )
                SELECT (SELECT count(*) FROM matched) AS total,
                       jsonb_agg(enriched ORDER BY cvss_score DESC, asset_id) AS rows FROM enriched
            """, [*params, cvss_min, cvss_max, limit, offset]).fetchone()
        assert row is not None
        return {"rows": row["rows"] or [], "total": row["total"], "limit": limit, "offset": offset}

    def cvss_metrics(
        self, *, version: str | None, tokens: list[str], cve: str | None, limit: int, offset: int,
    ) -> dict[str, Any]:
        # Match all requested tokens on the same metric. A passport can contain
        # several versions and scores, so never substitute its overall maximum.
        with connection.connect() as conn:
            row = conn.execute("""
                WITH docs AS (
                    SELECT internal_id, external_id, name,
                           CASE WHEN raw_detail_json LIKE '%%"cvss%%' AND pg_input_is_valid(raw_detail_json, 'jsonb')
                                THEN raw_detail_json::jsonb
                                WHEN pg_input_is_valid(metrics_json, 'jsonb') THEN metrics_json::jsonb END AS doc
                    FROM vulnerability_passports p
                    WHERE (raw_detail_json LIKE '%%"cvss%%' OR metrics_json LIKE '%%"cvss%%')
                      AND (%s::text IS NULL OR external_id = %s OR internal_id IN (
                          SELECT passport_internal_id FROM vulnerability_passport_cves WHERE cve_name = %s
                      ) OR internal_id IN ('wazuh-cti:' || %s, 'circl:' || %s))
                    -- Stream parsed documents once without spooling the full catalog.
                    OFFSET 0
                ), metrics AS (
                    SELECT internal_id, external_id, name, ord,
                           nullif(trim(metric->>'version'), '') AS declared,
                           upper(trim(coalesce(metric->>'vectorString', metric->>'vector',
                               CASE WHEN jsonb_typeof(metric) = 'string' THEN metric #>> '{}' END))) AS vector,
                           coalesce(metric->>'baseScore', metric->>'score') AS score
                    FROM docs CROSS JOIN LATERAL jsonb_array_elements(
                        CASE WHEN jsonb_typeof(doc->'cvss') = 'array' THEN doc->'cvss'
                             ELSE jsonb_build_array(doc->'cvss') END
                        || CASE WHEN doc ?| ARRAY['cvssVersion', 'cvssVector', 'cvss3Vector']
                           THEN jsonb_build_array(jsonb_build_object(
                            'version', doc->>'cvssVersion', 'vector', coalesce(doc->>'cvssVector', doc->>'cvss3Vector'),
                            'score', coalesce(doc->>'cvss3Score', doc->>'score')))
                           ELSE '[]'::jsonb END
                    ) WITH ORDINALITY AS m(metric, ord)
                ), normalized AS (
                    SELECT *, coalesce(substring(vector FROM '^CVSS:([234][.][01])/'), declared) AS version
                    FROM metrics
                ), matched AS (
                    SELECT internal_id AS passport_id, external_id, name, ord, version, vector,
                           CASE WHEN score ~ '^(10([.]0+)?|[0-9]([.][0-9]+)?)$' THEN score::numeric END AS cvss_score
                    FROM normalized WHERE (version IS NOT NULL OR nullif(vector, '') IS NOT NULL)
                      AND (%s::text IS NULL OR version = %s)
                      AND coalesce(string_to_array(vector, '/'), '{}'::text[]) @> %s::text[]
                ), page AS (
                    SELECT * FROM matched ORDER BY passport_id, ord LIMIT %s OFFSET %s
                ), enriched AS (
                    SELECT page.*, ARRAY(SELECT cve_name FROM vulnerability_passport_cves
                                         WHERE passport_internal_id = page.passport_id ORDER BY cve_name) AS cves
                    FROM page
                )
                SELECT (SELECT count(*) FROM matched) AS total,
                       jsonb_agg(to_jsonb(enriched) - 'ord' ORDER BY passport_id, ord) AS rows FROM enriched
            """, (cve, cve, cve, cve, cve, version, version, tokens, limit, offset)).fetchone()
        assert row is not None
        return {"rows": row["rows"] or [], "total": row["total"], "limit": limit, "offset": offset}

    def capture_snapshot(
        self,
        *,
        trigger_kind: str,
        trigger_id: str,
        captured_at: datetime | None = None,
        scope: str = VULNERABILITY_TRENDS_SCOPE,
        retention_days: int = VULNERABILITY_TRENDS_RETENTION_DAYS,
    ) -> dict[str, Any]:
        clean_kind = trigger_kind.strip()
        clean_id = trigger_id.strip()
        clean_scope = scope.strip()
        if not clean_kind or not clean_id:
            raise ValueError("trigger_kind and trigger_id must not be empty")
        if not clean_scope:
            raise ValueError("scope must not be empty")
        if retention_days < 1:
            raise ValueError("retention_days must be positive")

        capture_time = captured_at or datetime.now(UTC)
        if capture_time.tzinfo is None:
            capture_time = capture_time.replace(tzinfo=UTC)
        else:
            capture_time = capture_time.astimezone(UTC)

        schema.init_db()
        with connection.connect() as conn:
            inserted = conn.execute(
                CAPTURE_SNAPSHOT_SQL,
                (clean_scope, clean_kind, clean_id, capture_time),
            ).fetchone()
            created = inserted is not None
            if inserted is not None:
                self._prune_retained_snapshots(
                    conn,
                    snapshot_id=int(inserted["id"]),
                    captured_at=capture_time,
                    retention_days=retention_days,
                    scope=clean_scope,
                )
            snapshot = self._snapshot_by_trigger(conn, clean_kind, clean_id)

        if snapshot is None:
            raise RuntimeError("Snapshot insert did not return or persist a row")
        return {"created": created, "snapshot": snapshot}

    def ensure_baseline(
        self,
        *,
        captured_at: datetime | None = None,
        trigger_id: str = "vulnerability-trends-v1",
    ) -> dict[str, Any]:
        # ON CONFLICT alone still computes the full inventory before discovering
        # the existing baseline. The unique key also guards concurrent first runs.
        schema.init_db()
        with connection.connect() as conn:
            existing = self._snapshot_by_trigger(conn, "baseline", trigger_id.strip())
        if existing is not None:
            return {"created": False, "snapshot": existing}
        return self.capture_snapshot(
            trigger_kind="baseline",
            trigger_id=trigger_id,
            captured_at=captured_at,
        )

    def trend_snapshots(
        self,
        *,
        from_at: datetime,
        to_at: datetime,
        scope: str = VULNERABILITY_TRENDS_SCOPE,
    ) -> list[dict[str, Any]]:
        schema.init_db()
        with connection.connect() as conn:
            rows = conn.execute(
                f"""
                WITH range_snapshots AS (
                    SELECT source.*
                    FROM vulnerability_aggregate_snapshots AS source
                    WHERE source.scope = %s
                      AND source.captured_at >= %s
                      AND source.captured_at <= %s
                ),
                predecessor AS (
                    SELECT source.*
                    FROM vulnerability_aggregate_snapshots AS source
                    WHERE source.scope = %s
                      AND source.captured_at < %s
                    ORDER BY source.captured_at DESC, source.id DESC
                    LIMIT 1
                ),
                selected_snapshots AS (
                    SELECT * FROM range_snapshots
                    UNION ALL
                    SELECT * FROM predecessor
                )
                SELECT {SNAPSHOT_SELECT_COLUMNS}
                FROM selected_snapshots AS snapshot
                LEFT JOIN vulnerability_aggregate_snapshot_severity AS severity
                    ON severity.snapshot_id = snapshot.id
                ORDER BY
                    snapshot.captured_at ASC,
                    snapshot.id ASC,
                    CASE severity.severity
                        WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3
                        WHEN 'low' THEN 4 ELSE 5
                    END
                """,
                (scope, from_at, to_at, scope, from_at),
            ).fetchall()
        return _decode_snapshot_rows(rows)

    def _snapshot_by_trigger(
        self,
        conn: Any,
        trigger_kind: str,
        trigger_id: str,
    ) -> dict[str, Any] | None:
        rows = conn.execute(
            f"""
            SELECT {SNAPSHOT_SELECT_COLUMNS}
            FROM vulnerability_aggregate_snapshots AS snapshot
            LEFT JOIN vulnerability_aggregate_snapshot_severity AS severity
                ON severity.snapshot_id = snapshot.id
            WHERE snapshot.trigger_kind = %s AND snapshot.trigger_id = %s
            ORDER BY CASE severity.severity
                WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3
                WHEN 'low' THEN 4 ELSE 5
            END
            """,
            (trigger_kind, trigger_id),
        ).fetchall()
        decoded = _decode_snapshot_rows(rows)
        return decoded[0] if decoded else None

    def _prune_retained_snapshots(
        self,
        conn: Any,
        *,
        snapshot_id: int,
        captured_at: datetime,
        retention_days: int,
        scope: str,
    ) -> None:
        lock_row = conn.execute(
            "SELECT pg_try_advisory_xact_lock(%s) AS acquired",
            (_RETENTION_ADVISORY_LOCK_KEY,),
        ).fetchone()
        if not lock_row or not bool(lock_row.get("acquired")):
            return
        due_row = conn.execute(
            """
            SELECT NOT EXISTS (
                SELECT 1
                FROM vulnerability_aggregate_snapshots
                WHERE scope = %s
                  AND id <> %s
                  AND captured_at >= date_trunc('day', %s::timestamptz)
                  AND captured_at < date_trunc('day', %s::timestamptz) + INTERVAL '1 day'
            ) AS due
            """,
            (scope, snapshot_id, captured_at, captured_at),
        ).fetchone()
        if due_row and bool(due_row.get("due")):
            conn.execute(
                """
                DELETE FROM vulnerability_aggregate_snapshots
                WHERE scope = %s
                  AND captured_at < %s::timestamptz - make_interval(days => %s)
                """,
                (scope, captured_at, retention_days),
            )

    def summary(
        self,
        *,
        q: str | None = None,
        host_q: str | None = None,
        os: str | None = None,
        asset_type: str | None = None,
        asset_id: str | None = None,
        severity: str | None = None,
        source: VulnerabilitySource | None = None,
        has_fix: str | None = None,
        fix_q: str | None = None,
    ) -> dict[str, Any]:
        schema.init_db()
        origin = _dashboard_origin(source, has_fix, fix_q)
        scoped = origin is not None and not any((q, host_q, os, asset_type, asset_id))
        dashboard_summary = scoped and not severity and not origin
        use_rollup = ROLLUP_ENABLED and dashboard_summary
        cte, params = _filtered_findings_cte(
            q=q,
            host_q=host_q,
            os=os,
            asset_type=asset_type,
            asset_id=asset_id,
            severity=severity,
            source=source,
            has_fix=has_fix,
            fix_q=fix_q,
        )
        findings_cte = f"WITH filtered_findings AS (SELECT * FROM {SUMMARY_FINDINGS_TABLE})"
        with connection.connect() as conn:
            current = _dashboard_snapshot(
                conn, severity, origin, allow_primary=dashboard_summary,
            ) if ROLLUP_ENABLED else None
            snapshot = current if scoped else None
            if current and not snapshot:
                cte, params = _with_dashboard_matches(cte, params, q=q)
            # Per-card EXISTS stops at the first finding instead of joining every finding row.
            coverage_row = current["coverage"] if current else dict(
                conn.execute(
                    """
                    SELECT
                        COUNT(*) AS cards_total,
                        COUNT(*) FILTER (WHERE EXISTS (
                            SELECT 1
                            FROM asset_card_vulnerability_groups AS vulnerability_group
                            JOIN asset_card_vulnerabilities AS finding
                                ON finding.group_id = vulnerability_group.id
                            WHERE vulnerability_group.asset_id = card.asset_id
                              AND COALESCE(
                                NULLIF(TRIM(finding.vulnerability_id), ''),
                                NULLIF(TRIM(finding.cve_name), ''),
                                NULLIF(TRIM(finding.name), ''),
                                NULLIF(TRIM(finding.vulnerability_instance_id), '')
                              ) IS NOT NULL
                        ) OR EXISTS (
                            -- Coverage only needs the first current, non-duplicate CTI match.
                            SELECT 1 FROM wazuh_asset_assessments assessment
                            CROSS JOIN LATERAL jsonb_array_elements(assessment.result->'matches') AS match
                            JOIN vulnerability_passports p ON p.internal_id = match->>'passport_id'
                            WHERE assessment.asset_id = card.asset_id
                              AND assessment.inventory_at = card.last_seen
                              AND NULLIF(trim(match->>'cve'), '') IS NOT NULL
                              AND NOT EXISTS (
                                  SELECT 1 FROM asset_card_vulnerabilities existing
                                  WHERE existing.asset_id = assessment.asset_id
                                    AND upper(trim(existing.cve_name)) = upper(trim(match->>'cve'))
                              )
                        )) AS cards_with_findings,
                        (
                            SELECT COUNT(*)
                            FROM asset_card_vulnerability_groups AS vulnerability_group
                            JOIN asset_cards AS owner ON owner.asset_id = vulnerability_group.asset_id
                            WHERE vulnerability_group.truncated
                        ) AS truncated_groups,
                        MIN(card.last_seen) AS oldest_at,
                        MAX(card.last_seen) AS freshest_at
                    FROM asset_cards AS card
                    """
                ).fetchone()
                or {}
            )
            has_cti = not snapshot and use_rollup and _has_current_wazuh_matches(conn)
            combined = conn.execute(_combined_summary_sql()).fetchone() if has_cti else None
            if snapshot and "top_vulnerabilities" in snapshot:
                totals_row = snapshot["totals"]
                severity_rows = snapshot["by_severity"] or []
                top_host_rows = snapshot["top_hosts"] or []
                top_vulnerability_rows = snapshot["top_vulnerabilities"] or []
                fix_map = self._top_fix_map(conn, top_vulnerability_rows)
            elif snapshot:
                totals_row = snapshot["totals"]
                severity_rows = snapshot["by_severity"] or []
                top_host_rows = snapshot["top_hosts"] or []
                # The page index can stop after the eighth host count. Retain all
                # peers there so findings and selector resolve ties exactly.
                top_vulnerability_rows = conn.execute("""
                    WITH leaders AS MATERIALIZED (
                        SELECT * FROM (
                            SELECT * FROM vulnerability_dashboard_rows WHERE origin = %s AND scope = %s
                            ORDER BY affected_hosts DESC NULLS LAST FETCH FIRST 8 ROWS WITH TIES
                        ) candidates
                        ORDER BY affected_hosts DESC, findings DESC, selector LIMIT 8
                    )
                    SELECT * FROM leaders JOIN vulnerability_dashboard_details USING (selector,origin,scope)
                    ORDER BY affected_hosts DESC, findings DESC, selector LIMIT 8
                """, (origin, totals_row["scope"])).fetchall()
                fix_map = self._top_fix_map(conn, top_vulnerability_rows, dashboard=True)
            elif current and asset_id and not q:
                # All filters except q apply uniformly to every package in the
                # same CTI group. q may match a single package name.
                compact, compact_params = _filtered_findings_cte(
                    asset_id=asset_id, host_q=host_q, os=os, asset_type=asset_type,
                    severity=severity, source=source, has_fix=has_fix, fix_q=fix_q, compact_asset=True,
                )
                totals_row = dict(conn.execute(compact + _ASSET_TOTALS, compact_params).fetchone() or {})
                severity_rows = totals_row["by_severity"] or []
                host = totals_row["top_host"]
                top_host_rows = []
                if host:
                    top_host_rows.append({
                        **host,
                        "finding_count": totals_row["findings"],
                        "unique_vulnerabilities": totals_row["unique_vulnerabilities"],
                        "high_risk_vulnerabilities": totals_row["high_risk_vulnerabilities"],
                    })
                top_vulnerability_rows = conn.execute(
                    cte + _SUMMARY_TOP_SELECT + """
                    FROM filtered_findings WHERE selector = ANY(%s)
                    GROUP BY selector ORDER BY findings DESC, selector
                    """, [*params, totals_row["top_selectors"]],
                ).fetchall()
                fix_map = self._top_fix_map(conn, top_vulnerability_rows, dashboard=True)
            elif combined is not None:
                totals_row = dict(combined)
                severity_rows = totals_row.pop("by_severity") or []
                top_vulnerability_rows = totals_row.pop("top_vulnerabilities") or []
                top_host_rows = totals_row.pop("top_hosts") or []
                fix_map = self._top_fix_map(conn, top_vulnerability_rows)
            elif use_rollup and not has_cti:
                (
                    totals_row,
                    severity_rows,
                    top_vulnerability_rows,
                    top_host_rows,
                ) = self._rollup_summary_rows(conn)
                fix_map = self._top_fix_map(conn, top_vulnerability_rows)
            else:
                # The filtered join is the expensive part: run it once and aggregate the snapshot.
                conn.execute(
                    f"CREATE TEMP TABLE {SUMMARY_FINDINGS_TABLE} ON COMMIT DROP AS "
                    + cte
                    + """ SELECT selector,vulnerability_id,cve,name,severity,severity_rank,cvss_score,
                                 group_id,source_type,object_name,container_name,image_name,asset_id,
                                 display_name,hostname,fqdn,ip_address,os_name,os_version,asset_type,last_seen
                          FROM filtered_findings""",
                    params,
                )
                rank_first = dashboard_summary or current is not None
                totals_row = dict(
                    conn.execute(
                        findings_cte
                        + (_DASHBOARD_TOTALS if rank_first else """
                        , vulnerability_rollup AS (
                            SELECT selector, MIN(severity_rank) AS severity_rank
                            FROM filtered_findings
                            GROUP BY selector
                        )
                        SELECT
                            COUNT(DISTINCT asset_id) AS affected_hosts,
                            COUNT(*) AS findings,
                            (SELECT COUNT(selector) FROM vulnerability_rollup) AS unique_vulnerabilities,
                            COUNT(DISTINCT UPPER(TRIM(cve)))
                                FILTER (WHERE NULLIF(TRIM(cve), '') IS NOT NULL) AS unique_cves,
                            COUNT(DISTINCT asset_id) FILTER (WHERE severity_rank <= 2) AS high_risk_hosts,
                            (SELECT COUNT(*) FROM vulnerability_rollup WHERE severity_rank = 5)
                                AS unrated_vulnerabilities
                        FROM filtered_findings
                        """),
                    ).fetchone()
                    or {}
                )
                severity_rows = conn.execute(
                    findings_cte
                    + """
                    SELECT
                        severity,
                        MIN(severity_rank) AS severity_rank,
                        COUNT(*) AS findings,
                        COUNT(DISTINCT asset_id) AS affected_hosts,
                        COUNT(DISTINCT selector) AS unique_vulnerabilities
                    FROM filtered_findings
                    GROUP BY severity
                    ORDER BY severity_rank
                    """,
                ).fetchall()
                top_filter = "WHERE selector = ANY(%s)" if rank_first else ""
                top_vulnerability_rows = conn.execute(
                    findings_cte
                    + f"""
                    SELECT
                        aggregated.selector,
                        aggregated.vulnerability_id,
                        aggregated.cve,
                        aggregated.name,
                        aggregated.severity,
                        aggregated.severity_rank,
                        aggregated.cvss_score,
                        aggregated.affected_hosts,
                        aggregated.findings,
                        aggregated.affected_objects,
                        aggregated.components,
                        aggregated.sources,
                        aggregated.docker_containers,
                        aggregated.docker_images,
                        aggregated.passports,
                        aggregated.last_seen
                    FROM (
                        {_SUMMARY_TOP_SELECT}
                        FROM filtered_findings
                        {top_filter}
                        GROUP BY selector
                        ORDER BY affected_hosts DESC, findings DESC, selector ASC
                        LIMIT 8
                    ) AS aggregated
                    ORDER BY aggregated.affected_hosts DESC, aggregated.findings DESC,
                        aggregated.selector ASC
                    """,
                    [totals_row["top_selectors"]] if rank_first else [],
                ).fetchall()
                fix_map = self._top_fix_map(conn, top_vulnerability_rows, dashboard=current is not None)
                host_filter = "WHERE asset_id = ANY(%s)" if rank_first else ""
                top_host_rows = conn.execute(
                    findings_cte
                    + f"""
                    SELECT
                        asset_id,
                        MAX(display_name) AS display_name,
                        MAX(hostname) AS hostname,
                        MAX(fqdn) AS fqdn,
                        MAX(ip_address) AS ip_address,
                        MAX(os_name) AS os_name,
                        MAX(os_version) AS os_version,
                        MAX(asset_type) AS asset_type,
                        CASE MIN(severity_rank)
                            WHEN 1 THEN 'critical' WHEN 2 THEN 'high' WHEN 3 THEN 'medium'
                            WHEN 4 THEN 'low' ELSE 'unknown' END AS severity,
                        MAX(cvss_score) AS cvss_score,
                        COUNT(*) AS finding_count,
                        COUNT(DISTINCT selector) AS unique_vulnerabilities,
                        COUNT(DISTINCT selector) FILTER (WHERE severity_rank <= 2)
                            AS high_risk_vulnerabilities,
                        ARRAY_AGG(DISTINCT source_type ORDER BY source_type) AS sources,
                        MAX(last_seen) AS last_seen
                    FROM filtered_findings
                    {host_filter}
                    GROUP BY asset_id
                    ORDER BY finding_count DESC, high_risk_vulnerabilities DESC,
                        unique_vulnerabilities DESC, asset_id
                    LIMIT 8
                    """,
                    [totals_row["top_assets"]] if rank_first else [],
                ).fetchall()

            if snapshot and top_host_rows:
                # Host labels do not affect ranking. Keep them current without
                # invalidating all filtered populations on a rename.
                cards = conn.execute("""
                    SELECT asset_id, display_name, hostname, fqdn, ip_address, os_name, os_version, asset_type
                    FROM asset_cards WHERE asset_id = ANY(%s)
                """, ([host["asset_id"] for host in top_host_rows],)).fetchall()
                labels = {card["asset_id"]: card for card in cards}
                top_host_rows = [{**host, **labels[host["asset_id"]]} for host in top_host_rows]
        coverage = {
            "cards_total": int(coverage_row.get("cards_total") or 0),
            "cards_with_findings": int(coverage_row.get("cards_with_findings") or 0),
            "truncated_groups": int(coverage_row.get("truncated_groups") or 0),
            "complete": int(coverage_row.get("truncated_groups") or 0) == 0,
            "scope": "all_asset_cards",
            "oldest_at": coverage_row.get("oldest_at"),
            "freshest_at": coverage_row.get("freshest_at"),
        }
        totals = {
            "hosts_total": coverage["cards_total"],
            "affected_hosts": int(totals_row.get("affected_hosts") or 0),
            "findings": int(totals_row.get("findings") or 0),
            "unique_vulnerabilities": int(totals_row.get("unique_vulnerabilities") or 0),
            "unique_cves": int(totals_row.get("unique_cves") or 0),
            "high_risk_hosts": int(totals_row.get("high_risk_hosts") or 0),
            "unrated_vulnerabilities": int(totals_row.get("unrated_vulnerabilities") or 0),
        }
        return {
            "source": {
                "kind": "asset_cards",
                "label": "Сохранённые карточки активов PostgreSQL",
                "as_of": coverage["freshest_at"],
                "historical": False,
            },
            "filters": {
                "q": q or "",
                "host_q": host_q or "",
                "os": os or "",
                "asset_type": asset_type or "",
                "asset_id": asset_id or "",
                "severity": severity or "",
                "source": source or "",
                "has_fix": has_fix or "",
                "fix_q": fix_q or "",
            },
            "totals": totals,
            "by_severity": [
                {
                    "severity": row.get("severity") or "unknown",
                    "findings": int(row.get("findings") or 0),
                    "affected_hosts": int(row.get("affected_hosts") or 0),
                    "unique_vulnerabilities": int(row.get("unique_vulnerabilities") or 0),
                }
                for row in severity_rows
            ],
            "coverage": coverage,
            "top_vulnerabilities": [
                _decode_vulnerability(dict(row))
                for row in _attach_fix_text(top_vulnerability_rows, fix_map)
            ],
            "top_hosts": [_decode_host(dict(row)) for row in top_host_rows],
        }

    def trending(self, *, limit: int = 20, context: str = "all") -> dict[str, Any]:
        limit = min(100, max(1, int(limit)))
        if context not in {"all", "docker", "host"}:
            raise ValueError("Unsupported trending vulnerability context.")
        context_filter = {
            "all": "",
            "docker": "WHERE COALESCE(host_counts.docker_affected_hosts, 0) > 0",
            "host": "WHERE COALESCE(host_counts.software_os_affected_hosts, 0) > 0",
        }[context]
        affected_hosts_expression = {
            "all": "COALESCE(host_counts.affected_hosts_total, 0)",
            "docker": "COALESCE(host_counts.docker_affected_hosts, 0)",
            "host": "COALESCE(host_counts.software_os_affected_hosts, 0)",
        }[context]
        findings_expression = {
            "all": "COALESCE(host_counts.findings_total, 0)",
            "docker": "COALESCE(host_counts.docker_findings, 0)",
            "host": "COALESCE(host_counts.software_os_findings, 0)",
        }[context]
        schema.init_db()
        with connection.connect() as conn:
            rows = conn.execute(
                f"""
                WITH trend_passports AS (
                    SELECT
                        passport.internal_id,
                        passport.external_id,
                        passport.name,
                        passport.severity,
                        passport.score,
                        passport.issue_time,
                        passport.cves_json,
                        trend.description,
                        trend.is_trend_since,
                        trend.vendors_json,
                        trend.affected_components_json,
                        trend.synced_at,
                        CASE
                            WHEN REPLACE(COALESCE(passport.score, ''), ',', '.')
                                ~ '^[0-9]+([.][0-9]+)?$'
                            THEN REPLACE(passport.score, ',', '.')::numeric
                            ELSE NULL
                        END AS score_numeric
                    FROM vulnerability_passport_trends AS trend
                    JOIN vulnerability_passports AS passport
                        ON passport.internal_id = trend.passport_internal_id
                ), trend_findings AS (
                    SELECT
                        link.passport_internal_id,
                        finding.asset_id,
                        vulnerability_group.source_type,
                        {_DOCKER_COLUMNS}
                    FROM trend_passports
                    JOIN asset_card_vulnerability_passports AS link
                        ON link.passport_internal_id = trend_passports.internal_id
                    JOIN asset_card_vulnerabilities AS finding
                        ON finding.id = link.asset_vulnerability_id
                    JOIN asset_card_vulnerability_groups AS vulnerability_group
                        ON vulnerability_group.id = finding.group_id
                    {_DOCKER_JOIN}
                ), host_counts AS (
                    SELECT
                        passport_internal_id,
                        COUNT(DISTINCT asset_id) AS affected_hosts_total,
                        COUNT(DISTINCT asset_id) FILTER (WHERE source_type = 'docker')
                            AS docker_affected_hosts,
                        COUNT(DISTINCT asset_id) FILTER (WHERE source_type IN ('os', 'software'))
                            AS software_os_affected_hosts,
                        COUNT(*) AS findings_total,
                        COUNT(*) FILTER (WHERE source_type = 'docker') AS docker_findings,
                        COUNT(*) FILTER (WHERE source_type IN ('os', 'software'))
                            AS software_os_findings,
                        ARRAY_AGG(DISTINCT source_type ORDER BY source_type) AS sources,
                        ARRAY_AGG(DISTINCT container_name ORDER BY container_name)
                            FILTER (WHERE NULLIF(container_name, '') IS NOT NULL)
                            AS docker_containers,
                        ARRAY_AGG(DISTINCT image_name ORDER BY image_name)
                            FILTER (WHERE NULLIF(image_name, '') IS NOT NULL)
                            AS docker_images
                    FROM trend_findings
                    GROUP BY passport_internal_id
                ), filtered_trends AS (
                    SELECT
                        trend_passports.*,
                        {affected_hosts_expression} AS affected_hosts,
                        COALESCE(host_counts.affected_hosts_total, 0) AS affected_hosts_total,
                        COALESCE(host_counts.docker_affected_hosts, 0) AS docker_affected_hosts,
                        COALESCE(host_counts.software_os_affected_hosts, 0)
                            AS software_os_affected_hosts,
                        {findings_expression} AS findings,
                        COALESCE(host_counts.findings_total, 0) AS findings_total,
                        COALESCE(host_counts.docker_findings, 0) AS docker_findings,
                        COALESCE(host_counts.software_os_findings, 0) AS software_os_findings,
                        COALESCE(host_counts.sources, ARRAY[]::text[]) AS sources,
                        COALESCE(host_counts.docker_containers, ARRAY[]::text[])
                            AS docker_containers,
                        COALESCE(host_counts.docker_images, ARRAY[]::text[]) AS docker_images
                    FROM trend_passports
                    LEFT JOIN host_counts
                        ON host_counts.passport_internal_id = trend_passports.internal_id
                    {context_filter}
                )
                SELECT
                    filtered_trends.*,
                    COUNT(*) OVER() AS trend_total
                FROM filtered_trends
                ORDER BY
                    filtered_trends.affected_hosts DESC,
                    filtered_trends.is_trend_since DESC NULLS LAST,
                    filtered_trends.issue_time DESC NULLS LAST,
                    filtered_trends.internal_id ASC
                LIMIT %s
                """,
                (limit,),
            ).fetchall()
        decoded = [_decode_trending_passport(dict(row)) for row in rows]
        return {
            "total": int(rows[0].get("trend_total") or 0) if rows else 0,
            "limit": limit,
            "context": context,
            "rows": decoded,
            "synced_at": decoded[0].get("synced_at") if decoded else None,
        }

    def list(
        self,
        *,
        q: str | None = None,
        host_q: str | None = None,
        os: str | None = None,
        asset_type: str | None = None,
        asset_id: str | None = None,
        severity: str | None = None,
        source: VulnerabilitySource | None = None,
        has_fix: str | None = None,
        fix_q: str | None = None,
        limit: int = 50,
        offset: int = 0,
        sort_by: str | None = None,
        sort_dir: str | None = None,
        cvss_min: float | None = None,
        cvss_max: float | None = None,
        include_total: bool = True,
    ) -> dict[str, Any]:
        limit, offset = _page_bounds(limit, offset)
        bounds = []
        if cvss_min is not None or cvss_max is not None:
            low = 0.0 if cvss_min is None else cvss_min
            high = 10.0 if cvss_max is None else cvss_max
            if not 0 <= low <= high <= 10:
                raise ValueError("Expected 0 <= cvss_min <= cvss_max <= 10")
            bounds = [low, high]
        score_filter = "WHERE cvss_score BETWEEN %s AND %s" if bounds else ""
        expression, direction = _sort_sql(
            sort_by,
            sort_dir,
            {
                "affected_hosts": "affected_hosts",
                "findings": "findings",
                "severity": "severity_rank",
                "cvss_score": "cvss_score",
                "max_cvss": "cvss_score",
                "name": "LOWER(COALESCE(name, cve, selector))",
                "cve": "LOWER(COALESCE(cve, ''))",
                "how_to_fix": "CASE WHEN COALESCE(how_to_fix, '') = '' "
                "THEN 1 ELSE 0 END, LEFT(how_to_fix, 80)",
                "has_fix": "CASE WHEN COALESCE(how_to_fix, '') = '' "
                "THEN 1 ELSE 0 END",
                "last_seen": "last_seen",
            },
            default="affected_hosts",
            default_direction="desc",
        )
        sort_by_fix_columns = sort_by in {"how_to_fix", "has_fix"}
        schema.init_db()
        origin = _dashboard_origin(source, has_fix, fix_q)
        scoped = origin is not None and not any((q, host_q, os, asset_type, asset_id))
        use_rollup = (
            ROLLUP_ENABLED
            and scoped and not severity and not origin
            and sort_by in _ROLLUP_SORTS
        )
        dashboard_page = (
            ROLLUP_ENABLED and expression == "affected_hosts"
            and scoped and not origin
            and (not severity or severity.strip().lower() == "critical")
            and not bounds
        )
        cte, params = _filtered_findings_cte(
            dashboard_page=dashboard_page,
            q=q,
            host_q=host_q,
            os=os,
            asset_type=asset_type,
            asset_id=asset_id,
            severity=severity,
            source=source,
            has_fix=has_fix,
            fix_q=fix_q,
        )
        # Both the aggregate and the passport lookup read this CTE. Keep the
        # materialized rows free of unused host metadata and instance details.
        projected = f"""
            {cte}
            SELECT selector, finding_id, passport_id, vulnerability_id, cve, name, severity_rank,
                   cvss_score, asset_id, group_id, object_name, source_type, container_name, image_name, last_seen
            FROM filtered_findings
        """
        cte = f"WITH filtered_findings AS ({projected})"
        # With one asset all matching selectors have exactly one affected host.
        # Select the keys first so only this page needs component arrays and JSON.
        asset_page = bool(asset_id) and expression == "affected_hosts" and not bounds
        if asset_page:
            count = ", COUNT(*) OVER () AS selector_total" if include_total else ""
            cte = f"""
                WITH matching AS NOT MATERIALIZED ({projected}),
                selected AS (
                    SELECT selector {count} FROM matching
                    GROUP BY selector ORDER BY selector LIMIT %s OFFSET %s
                ), filtered_findings AS (
                    SELECT m.* FROM matching m JOIN selected USING (selector)
                )
            """
            params = [*params, limit, offset]
        if dashboard_page:
            critical = "WHERE lower(trim(p.severity)) = 'critical'" if severity else ""
            native_critical = "AND lower(trim(finding.severity)) = 'critical'" if severity else ""
            count = ", COUNT(selector) OVER () AS selector_total" if include_total else ""
            # Rank narrow keys first. Only the selected page needs Docker JSON,
            # component arrays and passport links. Keep both reads in one snapshot.
            cte = f"""
                WITH dashboard_cti AS MATERIALIZED (
                    {_DASHBOARD_CTI.format(passport_filter=critical)}
                ), selected AS (
                    SELECT selector, COUNT(DISTINCT asset_id) AS affected_hosts {count}
                    FROM (
                        SELECT finding.selector, finding.asset_id
                        FROM asset_card_vulnerabilities finding
                        JOIN asset_card_vulnerability_groups g ON g.id = finding.group_id
                        JOIN asset_cards c ON c.asset_id = finding.asset_id
                        WHERE {_VALID_FINDING_SQL} {native_critical}
                        UNION ALL
                        SELECT selector, asset_id FROM dashboard_cti
                    ) keys
                    GROUP BY selector
                    ORDER BY affected_hosts {direction} NULLS LAST, selector ASC
                    LIMIT %s OFFSET %s
                ), filtered_findings AS (
                    {cte} SELECT * FROM filtered_findings
                )
            """
            params = [limit, offset, *params]
        if sort_by_fix_columns:
            cte = f"{cte}{_fix_rollup_cte()}"
        aggregate = ", aggregated AS (" + _SELECTOR_AGGREGATE + """
                FROM filtered_findings
                GROUP BY selector
            ), fix_joined AS (
                SELECT
                    aggregated.*
                {fix_select}
                FROM aggregated
                {fix_join}
            ), paged AS (
                SELECT fix_joined.*{page_count}
                FROM fix_joined
                {score_filter}
                ORDER BY {expression} {direction} NULLS LAST, fix_joined.selector ASC
                {pagination}
            )
        """ + _PASSPORT_PAGE_CTES
        with connection.connect() as conn:
            total = 0
            current = _dashboard_snapshot(conn, severity, origin) if ROLLUP_ENABLED else None
            snapshot = current if scoped and not sort_by_fix_columns else None
            if current and not snapshot:
                cte, params = _with_dashboard_matches(cte, params, q=q)
            if snapshot:
                scope = snapshot["totals"]["scope"]
                if include_total:
                    total = int(snapshot["totals"]["unique_vulnerabilities"] or 0)
                    if bounds:
                        count_row = conn.execute("""
                            SELECT COUNT(*) AS count FROM vulnerability_dashboard_rows
                            WHERE origin = %s AND scope = %s AND cvss_score BETWEEN %s AND %s
                        """, [origin, scope, *bounds]).fetchone()
                        total = int((count_row or {})["count"])
                rows = self._dashboard_page(
                    conn, origin or "", scope, expression, direction, bounds, limit, offset,
                )
            elif use_rollup and not _has_current_wazuh_matches(conn):
                total, rows = self._rollup_page(
                    conn,
                    score_filter=score_filter,
                    bounds=bounds,
                    expression=expression,
                    direction=direction,
                    limit=limit,
                    offset=offset,
                    include_total=include_total,
                )
            else:
                if sort_by_fix_columns:
                    aggregate_sql = aggregate.replace(
                        "{fix_select}", ", fix_rollup.how_to_fix"
                    ).replace(
                        "{fix_join}",
                        "LEFT JOIN fix_rollup\n"
                        "                    ON fix_rollup.selector = aggregated.selector",
                    )
                else:
                    aggregate_sql = aggregate.replace(
                        "{fix_select}", ""
                    ).replace("{fix_join}", "")
                # Count the grouped selectors before LIMIT, sharing the CTI expansion and filters.
                page_count = ", COUNT(selector) OVER () AS selector_total" if include_total else ""
                preselected = dashboard_page or asset_page
                if preselected and include_total:
                    page_count = ", (SELECT selector_total FROM selected LIMIT 1) AS selector_total"
                aggregate_sql = aggregate_sql.replace("{score_filter}", score_filter).replace(
                    "{pagination}", "" if preselected else "LIMIT %s OFFSET %s"
                )
                aggregate_sql = aggregate_sql.replace("{page_count}", page_count)
                rows = conn.execute(
                    cte
                    + aggregate_sql.replace("{expression}", expression).replace("{direction}", direction)
                    + f"""
                    SELECT page.*
                    FROM (
                        SELECT
                            aggregated.*,
                            COALESCE(passport_rollup.passports, '[]'::jsonb) AS passports
                        FROM paged AS aggregated
                        LEFT JOIN passport_rollup
                            ON passport_rollup.selector = aggregated.selector
                    ) AS page
                    ORDER BY {expression} {direction} NULLS LAST, page.selector ASC
                    """,
                    params if preselected else [*params, *bounds, limit, offset],
                ).fetchall()
                if include_total and rows:
                    total = int(rows[0]["selector_total"])
                elif include_total and offset:
                    # Past the last page there is no row carrying the window count.
                    count_cte, count_params = _filtered_findings_cte(
                        q=q,
                        host_q=host_q,
                        os=os,
                        asset_type=asset_type,
                        asset_id=asset_id,
                        severity=severity,
                        source=source,
                        has_fix=has_fix,
                        fix_q=fix_q,
                        include_details=bool(bounds),
                    )
                    count_sql = "SELECT COUNT(DISTINCT selector) AS count FROM filtered_findings"
                    if bounds:
                        count_sql = """
                            SELECT COUNT(*) AS count FROM (
                                SELECT selector FROM filtered_findings GROUP BY selector
                                HAVING MAX(cvss_score) BETWEEN %s AND %s
                            ) AS matching
                        """
                    if current:
                        count_cte, count_params = _with_dashboard_matches(
                            count_cte, count_params, q=q,
                        )
                    count_row = conn.execute(count_cte + count_sql, [*count_params, *bounds]).fetchone()
                    total = int((count_row or {}).get("count") or 0)
            decoded_rows = [_decode_vulnerability(dict(row)) for row in rows]
            fix_map: dict[Any, Any] = {}
            if not sort_by_fix_columns:
                page_selectors = [row["selector"] for row in decoded_rows if row.get("selector")]
                if page_selectors:
                    fix_sql, fix_params = _fix_text_query(page_selectors, dashboard=current is not None)
                    fix_rows = conn.execute(fix_sql, fix_params).fetchall()
                    fix_map = {row["selector"]: row.get("how_to_fix") for row in fix_rows}
                decoded_rows = _attach_fix_text(decoded_rows, fix_map)
            return {
                "total": total,
                "rows": decoded_rows,
                "limit": limit,
                "offset": offset,
            }

    @staticmethod
    def _dashboard_page(
        conn: Any, origin: str, scope: str, expression: str, direction: str,
        bounds: builtins.list[float], limit: int, offset: int,
    ) -> Sequence[dict[str, Any]]:
        score = "AND cvss_score BETWEEN %s AND %s" if bounds else ""
        return conn.execute(f"""
            WITH ranked AS MATERIALIZED (
                SELECT * FROM vulnerability_dashboard_rows
                WHERE origin = %s AND scope = %s {score}
                ORDER BY {expression} {direction} NULLS LAST, selector
                LIMIT %s OFFSET %s
            ), paged AS MATERIALIZED (
                SELECT * FROM ranked JOIN vulnerability_dashboard_details USING (selector,origin,scope)
            ), page_links AS (
                SELECT DISTINCT p.selector, link.passport_id,
                       CASE WHEN link.passport_id = ANY(p.direct_passports) THEN 0 ELSE 1 END AS match_priority
                FROM paged p
                CROSS JOIN LATERAL unnest(array_append(p.native_passports, p.passport_id)) link(passport_id)
                WHERE link.passport_id IS NOT NULL
            )
            {_PASSPORT_DETAILS}
            SELECT paged.*, COALESCE(passport_rollup.passports, '[]'::jsonb) AS passports
            FROM paged LEFT JOIN passport_rollup USING (selector)
            ORDER BY {expression} {direction} NULLS LAST, paged.selector
        """, [origin, scope, *bounds, limit, offset]).fetchall()

    @staticmethod
    def _top_fix_map(conn: Any, top_vulnerability_rows: Any, *, dashboard: bool = False) -> dict[Any, Any]:
        """Fix text for the few selectors shown in the top list (bounded follow-up lookup)."""
        top_selectors = [row["selector"] for row in top_vulnerability_rows if row.get("selector")]
        if not top_selectors:
            return {}
        fix_sql, fix_params = _fix_text_query(top_selectors, dashboard=dashboard)
        fix_rows = conn.execute(fix_sql, fix_params).fetchall()
        return {row["selector"]: row.get("how_to_fix") for row in fix_rows}

    def _rollup_summary_rows(
        self, conn: Any
    ) -> tuple[dict[str, Any], builtins.list[dict[str, Any]], builtins.list[dict[str, Any]], builtins.list[dict[str, Any]]]:
        """Unfiltered summary pieces, read from the exact selector and host rollups."""
        totals_row = dict(
            conn.execute(
                """
                SELECT
                    (SELECT COUNT(*) FROM vulnerability_host_rollup) AS affected_hosts,
                    (SELECT COALESCE(SUM(findings), 0) FROM vulnerability_host_rollup) AS findings,
                    (SELECT COUNT(*) FROM vulnerability_rollup) AS unique_vulnerabilities,
                    (SELECT COUNT(*) FROM (SELECT cve_name FROM vulnerability_rollup, UNNEST(cves) AS cve_name GROUP BY cve_name) AS distinct_cves) AS unique_cves,
                    (SELECT COUNT(*) FROM vulnerability_host_rollup WHERE severity_rank <= 2) AS high_risk_hosts,
                    (SELECT COUNT(*) FROM vulnerability_rollup WHERE severity_rank = 5)
                        AS unrated_vulnerabilities
                """
            ).fetchone()
            or {}
        )
        by_host = dict(
            conn.execute(
                """
                SELECT
                    COALESCE(SUM(findings_critical), 0) AS findings_1,
                    COUNT(*) FILTER (WHERE findings_critical > 0) AS hosts_1,
                    COALESCE(SUM(findings_high), 0) AS findings_2,
                    COUNT(*) FILTER (WHERE findings_high > 0) AS hosts_2,
                    COALESCE(SUM(findings_medium), 0) AS findings_3,
                    COUNT(*) FILTER (WHERE findings_medium > 0) AS hosts_3,
                    COALESCE(SUM(findings_low), 0) AS findings_4,
                    COUNT(*) FILTER (WHERE findings_low > 0) AS hosts_4,
                    COALESCE(SUM(findings_unknown), 0) AS findings_5,
                    COUNT(*) FILTER (WHERE findings_unknown > 0) AS hosts_5
                FROM vulnerability_host_rollup
                """
            ).fetchone()
            or {}
        )
        by_selector = dict(
            conn.execute(
                """
                SELECT
                    COUNT(*) FILTER (WHERE 1 = ANY(severity_ranks)) AS vulns_1,
                    COUNT(*) FILTER (WHERE 2 = ANY(severity_ranks)) AS vulns_2,
                    COUNT(*) FILTER (WHERE 3 = ANY(severity_ranks)) AS vulns_3,
                    COUNT(*) FILTER (WHERE 4 = ANY(severity_ranks)) AS vulns_4,
                    COUNT(*) FILTER (WHERE 5 = ANY(severity_ranks)) AS vulns_5
                FROM vulnerability_rollup
                """
            ).fetchone()
            or {}
        )
        severity_rows = [
            {
                "severity": label,
                "severity_rank": rank,
                "findings": int(by_host.get(f"findings_{rank}") or 0),
                "affected_hosts": int(by_host.get(f"hosts_{rank}") or 0),
                "unique_vulnerabilities": int(by_selector.get(f"vulns_{rank}") or 0),
            }
            for rank, label in enumerate(VULNERABILITY_SEVERITIES, start=1)
            if int(by_host.get(f"findings_{rank}") or 0) > 0
        ]
        top_vulnerability_rows = conn.execute(
            f"""
            SELECT
                top.*,
                '[]'::jsonb AS passports,
                (
                    SELECT MAX(card.last_seen)
                    FROM asset_card_vulnerabilities AS finding
                    JOIN asset_cards AS card ON card.asset_id = finding.asset_id
                    WHERE finding.selector = top.selector AND {_VALID_FINDING_SQL}
                ) AS last_seen
            FROM (
                SELECT
                    rollup.selector,
                    rollup.vulnerability_id,
                    rollup.cve,
                    rollup.name,
                    CASE rollup.severity_rank
                        WHEN 1 THEN 'critical' WHEN 2 THEN 'high' WHEN 3 THEN 'medium'
                        WHEN 4 THEN 'low' ELSE 'unknown' END AS severity,
                    rollup.severity_rank,
                    rollup.cvss_score,
                    rollup.affected_hosts,
                    rollup.findings,
                    rollup.affected_objects,
                    rollup.components,
                    rollup.sources,
                    rollup.docker_containers,
                    rollup.docker_images
                FROM vulnerability_rollup AS rollup
                ORDER BY rollup.affected_hosts DESC, rollup.findings DESC, rollup.selector ASC
                LIMIT 8
            ) AS top
            ORDER BY top.affected_hosts DESC, top.findings DESC, top.selector ASC
            """
        ).fetchall()
        top_host_rows = conn.execute(
            """
            SELECT
                top.asset_id,
                card.display_name,
                card.hostname,
                card.fqdn,
                card.ip_address,
                card.os_name,
                card.os_version,
                card.asset_type,
                CASE top.severity_rank
                    WHEN 1 THEN 'critical' WHEN 2 THEN 'high' WHEN 3 THEN 'medium'
                    WHEN 4 THEN 'low' ELSE 'unknown' END AS severity,
                top.cvss_score,
                top.findings AS finding_count,
                top.unique_vulnerabilities,
                top.high_risk_vulnerabilities,
                top.sources,
                card.last_seen
            FROM (
                SELECT * FROM vulnerability_host_rollup
                ORDER BY findings DESC, high_risk_vulnerabilities DESC, unique_vulnerabilities DESC, asset_id
                LIMIT 8
            ) AS top
            JOIN asset_cards AS card ON card.asset_id = top.asset_id
            ORDER BY top.findings DESC, top.high_risk_vulnerabilities DESC,
                top.unique_vulnerabilities DESC, top.asset_id
            """
        ).fetchall()
        return totals_row, severity_rows, list(top_vulnerability_rows), list(top_host_rows)

    def _rollup_page(
        self,
        conn: Any,
        *,
        score_filter: str,
        bounds: builtins.list[float],
        expression: str,
        direction: str,
        limit: int,
        offset: int,
        include_total: bool,
    ) -> tuple[int, Sequence[dict[str, Any]]]:
        """One page of the unfiltered list, read from the exact rollup table."""
        total = 0
        if include_total:
            count_row = conn.execute("SELECT COUNT(*) AS count FROM vulnerability_rollup " + score_filter, bounds).fetchone()
            total = int((count_row or {}).get("count") or 0)
        rows = conn.execute(
            f"""
            WITH paged AS (
                SELECT
                    page_rows.*,
                    -- Host-level and changes on its own, so it is read live, and only for
                    -- the page: computing it before LIMIT/OFFSET would cover every skipped row.
                    (
                        SELECT MAX(card.last_seen)
                        FROM asset_card_vulnerabilities AS finding
                        JOIN asset_cards AS card ON card.asset_id = finding.asset_id
                        WHERE finding.selector = page_rows.selector AND {_VALID_FINDING_SQL}
                    ) AS last_seen
                FROM (
                    SELECT
                        rollup.selector,
                        rollup.vulnerability_id,
                        rollup.cve,
                        rollup.name,
                        CASE rollup.severity_rank
                            WHEN 1 THEN 'critical' WHEN 2 THEN 'high' WHEN 3 THEN 'medium'
                            WHEN 4 THEN 'low' ELSE 'unknown' END AS severity,
                        rollup.severity_rank,
                        rollup.cvss_score,
                        rollup.affected_hosts,
                        rollup.findings,
                        rollup.affected_objects,
                        rollup.components,
                        rollup.sources,
                        rollup.docker_containers,
                        rollup.docker_images
                    FROM vulnerability_rollup AS rollup
                    {score_filter}
                    ORDER BY {expression} {direction} NULLS LAST, rollup.selector ASC
                    LIMIT %s OFFSET %s
                ) AS page_rows
            ), filtered_findings AS (
                SELECT finding.selector AS selector, finding.id AS finding_id, NULL::text AS passport_id
                FROM asset_card_vulnerabilities AS finding
                WHERE finding.selector IN (SELECT selector FROM paged) AND {_VALID_FINDING_SQL}
            )
            {_PASSPORT_PAGE_CTES}
            SELECT page.*
            FROM (
                SELECT
                    aggregated.*,
                    COALESCE(passport_rollup.passports, '[]'::jsonb) AS passports
                FROM paged AS aggregated
                LEFT JOIN passport_rollup
                    ON passport_rollup.selector = aggregated.selector
            ) AS page
            ORDER BY {expression} {direction} NULLS LAST, page.selector ASC
            """,
            [*bounds, limit, offset],
        ).fetchall()
        return total, rows

    def hosts(
        self,
        *,
        selector: str,
        asset_id: str | None = None,
        host_q: str | None = None,
        os: str | None = None,
        asset_type: str | None = None,
        severity: str | None = None,
        source: VulnerabilitySource | None = None,
        limit: int = 50,
        offset: int = 0,
        sort_by: str | None = None,
        sort_dir: str | None = None,
    ) -> dict[str, Any]:
        limit, offset = _page_bounds(limit, offset)
        expression, direction = _sort_sql(
            sort_by,
            sort_dir,
            {
                "severity": "severity_rank",
                "findings": "finding_count",
                "finding_count": "finding_count",
                "display_name": "LOWER(COALESCE(display_name, fqdn, hostname, ip_address, asset_id))",
                "ip_address": "ip_address",
                "os_name": "LOWER(COALESCE(os_name, ''))",
                "cvss_score": "cvss_score",
                "max_cvss": "cvss_score",
                "last_seen": "last_seen",
            },
            default="severity",
            default_direction="asc",
        )
        schema.init_db()
        cte, params = _filtered_findings_cte(
            host_q=host_q,
            os=os,
            asset_type=asset_type,
            severity=severity,
            source=source,
            selector=selector,
            asset_id=asset_id,
        )
        aggregate = """
            , aggregated_hosts AS (
                SELECT
                    asset_id,
                    MAX(display_name) AS display_name,
                    MAX(hostname) AS hostname,
                    MAX(fqdn) AS fqdn,
                    MAX(ip_address) AS ip_address,
                    MAX(os_name) AS os_name,
                    MAX(os_version) AS os_version,
                    MAX(asset_type) AS asset_type,
                    CASE MIN(severity_rank)
                        WHEN 1 THEN 'critical' WHEN 2 THEN 'high' WHEN 3 THEN 'medium'
                        WHEN 4 THEN 'low' ELSE 'unknown' END AS severity,
                    MIN(severity_rank) AS severity_rank,
                    MAX(cvss_score) AS cvss_score,
                    COUNT(*) AS finding_count,
                    COUNT(DISTINCT selector) AS unique_vulnerabilities,
                    COUNT(DISTINCT selector) FILTER (WHERE severity_rank <= 2)
                        AS high_risk_vulnerabilities,
                    ARRAY_AGG(DISTINCT object_name ORDER BY object_name)
                        FILTER (WHERE NULLIF(object_name, '') IS NOT NULL) AS objects,
                    ARRAY_AGG(DISTINCT source_type ORDER BY source_type) AS sources,
                    ARRAY_AGG(DISTINCT container_name ORDER BY container_name)
                        FILTER (WHERE NULLIF(container_name, '') IS NOT NULL)
                        AS docker_containers,
                    ARRAY_AGG(DISTINCT image_name ORDER BY image_name)
                        FILTER (WHERE NULLIF(image_name, '') IS NOT NULL)
                        AS docker_images,
                    MAX(last_seen) AS last_seen
                FROM filtered_findings
                GROUP BY asset_id
            ), paged_hosts AS (
                SELECT aggregated_hosts.*
                FROM aggregated_hosts
                ORDER BY {expression} {direction} NULLS LAST, asset_id ASC
                LIMIT %s OFFSET %s
            )
        """
        with connection.connect() as conn:
            current = _dashboard_snapshot(conn, severity, source) if ROLLUP_ENABLED else None
            if current:
                cte, params = _with_dashboard_matches(cte, params)
            selection_row = conn.execute(
                cte
                + """
                SELECT
                    selection.selector,
                    selection.vulnerability_id,
                    selection.cve,
                    selection.name,
                    selection.severity,
                    selection.cvss_score,
                    selection.affected_hosts,
                    selection.findings,
                    selection.affected_objects,
                    selection.sources,
                    selection.docker_containers,
                    selection.docker_images,
                    selection.last_seen
                FROM (
                    SELECT
                        selector,
                        MAX(NULLIF(vulnerability_id, '')) AS vulnerability_id,
                        MAX(NULLIF(cve, '')) AS cve,
                        MAX(NULLIF(name, '')) AS name,
                        CASE MIN(severity_rank)
                            WHEN 1 THEN 'critical' WHEN 2 THEN 'high' WHEN 3 THEN 'medium'
                            WHEN 4 THEN 'low' ELSE 'unknown' END AS severity,
                        MAX(cvss_score) AS cvss_score,
                        COUNT(DISTINCT asset_id) AS affected_hosts,
                        COUNT(*) AS findings,
                        COUNT(DISTINCT group_id) AS affected_objects,
                        ARRAY_AGG(DISTINCT source_type ORDER BY source_type) AS sources,
                        ARRAY_AGG(DISTINCT container_name ORDER BY container_name)
                            FILTER (WHERE NULLIF(container_name, '') IS NOT NULL)
                            AS docker_containers,
                        ARRAY_AGG(DISTINCT image_name ORDER BY image_name)
                            FILTER (WHERE NULLIF(image_name, '') IS NOT NULL)
                            AS docker_images,
                        MAX(last_seen) AS last_seen
                    FROM filtered_findings
                    GROUP BY selector
                ) AS selection
                """,
                params,
            ).fetchone()
            fix_map: dict[Any, Any] = {}
            if selection_row is not None and selection_row.get("selector"):
                fix_sql, fix_params = _fix_text_query([selection_row["selector"]], dashboard=current is not None)
                if fix_sql:
                    fix_rows = conn.execute(fix_sql, fix_params).fetchall()
                    fix_map = {row["selector"]: row.get("how_to_fix") for row in fix_rows}
            # The selection already counts distinct assets for this exact selector.
            if selector:
                total = int((selection_row or {}).get("affected_hosts") or 0)
            else:
                count_row = conn.execute(
                    cte + "SELECT COUNT(DISTINCT asset_id) AS count FROM filtered_findings", params
                ).fetchone()
                total = int((count_row or {}).get("count") or 0)
            rows = conn.execute(
                cte
                + aggregate.replace("{expression}", expression).replace("{direction}", direction)
                + f"""
                SELECT host_page.*
                FROM (
                SELECT
                    aggregated_hosts.*,
                    remediation.case_id AS remediation_case_id,
                    remediation.version AS remediation_version,
                    remediation.status AS remediation_status,
                    remediation.assignee AS remediation_assignee,
                    remediation.due_at AS remediation_due_at,
                    remediation.resolved_at AS remediation_resolved_at,
                    (
                        remediation.status IN ('open', 'in_progress')
                        AND remediation.due_at < NOW()
                    ) AS remediation_overdue
                FROM paged_hosts AS aggregated_hosts
                LEFT JOIN remediation_cases AS remediation
                    ON remediation.asset_id = aggregated_hosts.asset_id
                   AND remediation.vulnerability_key = %s
                ) AS host_page
                ORDER BY {expression} {direction} NULLS LAST, asset_id ASC
                """,
                [*params, limit, offset, selector],
            ).fetchall()
        selection = None
        if selection_row:
            selection = _decode_vulnerability(dict(selection_row))
            how_to_fix = (fix_map.get(selection_row.get("selector")) or "").strip() or None
            selection["how_to_fix"] = how_to_fix
            selection["has_fix"] = bool(how_to_fix)
        return {
            "selection": selection,
            "total": total,
            "rows": [_decode_host(dict(row)) for row in rows],
            "limit": limit,
            "offset": offset,
        }
