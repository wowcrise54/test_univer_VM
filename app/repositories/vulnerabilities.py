from __future__ import annotations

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
        params.append(f"%{fix_text.strip()}%")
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


def _fix_lookup(selector_filter: str, cti_ids: str = "") -> str:
    # Each passport can be linked to thousands of findings. Deduplicate IDs
    # before fetching the detail document and evaluating its JSON fields.
    extra = ""
    if cti_ids:
        extra = f"""
            UNION
            SELECT 'id:' || internal_id, internal_id
            FROM vulnerability_passports WHERE {cti_ids}
        """
    return f"""
        WITH candidates AS (
            SELECT DISTINCT finding.selector, fix_link.passport_internal_id
            FROM asset_card_vulnerabilities AS finding
            JOIN asset_card_vulnerability_groups AS vulnerability_group
                ON vulnerability_group.id = finding.group_id
            JOIN asset_card_vulnerability_passports AS fix_link
                ON fix_link.asset_vulnerability_id = finding.id
            WHERE {_VALID_FINDING_SQL} AND finding.selector IN ({selector_filter})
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


def _fix_text_query(selectors: list[Any]) -> tuple[str, list[Any]]:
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
    query = _fix_lookup(placeholders, "internal_id = ANY(%s)" if cti_ids else "")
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

# Equivalent to local_cti_analytics_findings for the unfiltered dashboard.
# Each assessment owns one asset. Deduplicate its package keys locally before
# adding passport text, so DISTINCT never sorts the entire expanded inventory.
_DASHBOARD_CTI = """
    WITH matches AS MATERIALIZED (
        SELECT a.asset_id, m.*
        FROM wazuh_asset_assessments a
        JOIN asset_cards c ON c.asset_id = a.asset_id AND c.last_seen = a.inventory_at
        CROSS JOIN LATERAL (
            SELECT DISTINCT item->>'passport_id' AS passport_id, upper(trim(item->>'cve')) AS cve,
                            item->>'package' AS package, item->>'version' AS version
            FROM jsonb_array_elements(a.result->'matches') item
            WHERE NULLIF(trim(item->>'cve'), '') IS NOT NULL
        ) m
    ), passports AS MATERIALIZED (
        SELECT p.internal_id, p.severity, p.score
        FROM (SELECT DISTINCT passport_id FROM matches) ids
        JOIN vulnerability_passports p ON p.internal_id = ids.passport_id
        {passport_filter}
    )
    SELECT m.asset_id, 'id:' || m.passport_id AS selector, m.passport_id,
           m.cve AS cve_name, m.package, m.version, m.severity, m.score
    FROM (
        -- Keep the passport join before the anti-join. PostgreSQL estimates
        -- just one surviving match and otherwise rescans passports per row.
        SELECT matches.*, p.severity, p.score
        FROM matches JOIN passports p ON p.internal_id = matches.passport_id
        OFFSET 0
    ) m
    WHERE NOT EXISTS (
        SELECT 1 FROM asset_card_vulnerabilities existing
        WHERE existing.asset_id = m.asset_id AND upper(trim(existing.cve_name)) = m.cve
    )
"""

_CTI_PAGE_DETAILS = """
    SELECT m.*, COALESCE(NULLIF(p.name, ''), m.cve_name) AS name,
           CASE WHEN m.score ~ '^[0-9]+([.][0-9]+)?$' THEN m.score::numeric END AS cvss_score,
           concat_ws(' ', m.package, m.version) AS object_name,
           jsonb_build_array(m.asset_id, m.package, m.version)::text AS group_id,
           NULL::text AS updated_at,
           CASE WHEN starts_with(m.passport_id, 'circl:') THEN 'circl' ELSE 'wazuh' END AS source_type
    FROM dashboard_cti m JOIN selected s ON s.selector = m.selector
    JOIN vulnerability_passports p ON p.internal_id = m.passport_id
"""

_SUMMARY_TOP_SELECT = """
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
    '[]'::jsonb AS passports,
    MAX(last_seen) AS last_seen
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
    if q:
        like = f"%{q.strip()}%"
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
        like = f"%{host_q.strip()}%"
        filters.append(
            "(card.asset_id ILIKE %s OR card.display_name ILIKE %s OR card.hostname ILIKE %s "
            "OR card.fqdn ILIKE %s OR card.ip_address ILIKE %s)"
        )
        params.extend([like, like, like, like, like])
    if os:
        like = f"%{os.strip()}%"
        filters.append("(card.os_name ILIKE %s OR card.os_version ILIKE %s)")
        params.extend([like, like])
    if asset_type:
        filters.append("card.asset_type ILIKE %s")
        params.append(f"%{asset_type.strip()}%")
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
                CASE
                    WHEN vulnerability_group.source_type = 'docker' THEN COALESCE(
                        NULLIF(finding.vulnerability_json::jsonb ->> 'container_name', ''),
                        NULLIF(finding.vulnerability_json::jsonb #>> '{{docker_container,container_name}}', ''),
                        NULLIF(vulnerability_group.group_json::jsonb ->> 'container_name', ''),
                        NULLIF(vulnerability_group.name, '')
                    )
                    ELSE NULL
                END AS container_name,
                CASE
                    WHEN vulnerability_group.source_type = 'docker' THEN COALESCE(
                        NULLIF(finding.vulnerability_json::jsonb #>> '{{docker_image,image_name}}', ''),
                        NULLIF(vulnerability_group.group_json::jsonb ->> 'image_name', ''),
                        NULLIF(finding.vulnerability_json::jsonb ->> 'image_id', ''),
                        NULLIF(finding.vulnerability_json::jsonb #>> '{{docker_image,image_key}}', '')
                    )
                    ELSE NULL
                END AS image_name,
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
            JOIN asset_cards AS card
                ON card.asset_id = finding.asset_id
            WHERE {where}
        """)
        query_params.extend([*native_params, *params])
    if source in (None, "wazuh", "circl"):
        cti_source = "local_cti_analytics_findings"
        if dashboard_page:
            cti_source = "(" + _CTI_PAGE_DETAILS + ")"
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
        branches.append(f"""
            SELECT finding.selector {wazuh_details}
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
    return f"WITH filtered_findings ({columns}) AS ({' UNION ALL '.join(branches)})", query_params


def _combined_summary_sql() -> str:
    """Merge disjoint native and CTI selectors in one statement snapshot.

    A shared selector can also share hosts. Signal that case to the caller
    instead of adding potentially overlapping counts.
    """
    details, _ = _filtered_findings_cte(dashboard_page=True)
    host_counts = ", ".join(
        f"COUNT(*) FILTER (WHERE rank = {i}) AS findings_{label}"
        for i, label in enumerate(VULNERABILITY_SEVERITIES, 1)
    )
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
    return f"""
        WITH dashboard_cti AS MATERIALIZED (
            {_DASHBOARD_CTI.format(passport_filter="")}
        ), compact AS MATERIALIZED (
            SELECT selector, asset_id, cve_name, {_severity_rank("severity")} AS rank,
                   CASE WHEN score ~ '^[0-9]+([.][0-9]+)?$' THEN score::numeric END AS cvss_score,
                   CASE WHEN starts_with(passport_id, 'circl:') THEN 'circl' ELSE 'wazuh' END AS source_type
            FROM dashboard_cti
        ), cti_selectors AS (
            SELECT selector, MIN(rank) AS severity_rank, ARRAY[MIN(rank)]::smallint[] AS severity_ranks,
                   COUNT(DISTINCT asset_id) AS affected_hosts, COUNT(*) AS findings
            FROM compact GROUP BY selector
        ), selectors AS (
            SELECT selector, severity_rank, severity_ranks, affected_hosts, findings FROM vulnerability_rollup
            UNION ALL SELECT * FROM cti_selectors
        ), selected AS (
            SELECT selector FROM selectors ORDER BY affected_hosts DESC, findings DESC, selector LIMIT 8
        ), host_parts AS (
            SELECT asset_id, findings, unique_vulnerabilities, high_risk_vulnerabilities,
                   severity_rank, cvss_score, sources, findings_critical, findings_high,
                   findings_medium, findings_low, findings_unknown
            FROM vulnerability_host_rollup
            UNION ALL
            SELECT asset_id, COUNT(*), COUNT(DISTINCT selector),
                   COUNT(DISTINCT selector) FILTER (WHERE rank <= 2), MIN(rank), MAX(cvss_score),
                   ARRAY_AGG(DISTINCT source_type), {host_counts}
            FROM compact GROUP BY asset_id
        ), hosts AS (
            SELECT asset_id, SUM(findings) AS finding_count, SUM(unique_vulnerabilities) AS unique_vulnerabilities,
                   SUM(high_risk_vulnerabilities) AS high_risk_vulnerabilities, MIN(severity_rank) AS severity_rank,
                   MAX(cvss_score) AS cvss_score, {merged_counts}
            FROM host_parts GROUP BY asset_id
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
            UNION SELECT cve_name FROM compact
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
        HAVING NOT EXISTS (SELECT 1 FROM cti_selectors JOIN vulnerability_rollup USING (selector))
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
_PASSPORT_PAGE_CTES = """, page_links AS (
                SELECT paged.selector,
                       COALESCE(f.passport_id, link.passport_internal_id) AS passport_id,
                       MIN(CASE link.match_method WHEN 'vulner_id' THEN 0 ELSE 1 END) AS match_priority
                FROM paged
                JOIN filtered_findings AS f ON f.selector = paged.selector
                LEFT JOIN asset_card_vulnerability_passports AS link
                    ON link.asset_vulnerability_id = f.finding_id
                GROUP BY paged.selector, COALESCE(f.passport_id, link.passport_internal_id)
            ), mapped_passports AS (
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

# The unfiltered list is served from the exact, trigger-maintained rollup table
# (migration 0037). The switch exists to fall back to the live aggregate.
ROLLUP_ENABLED = os.getenv("MPVM_VULNERABILITY_ROLLUP_ENABLED", "true").strip().lower() not in {"0", "false", "no", "off"}
# Sorts that need data the rollup does not hold go through the live aggregate.
_ROLLUP_SORTS = {None, "", "affected_hosts", "findings", "severity", "cvss_score", "max_cvss", "name", "cve"}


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
        dashboard_summary = not any(
            (q, host_q, os, asset_type, asset_id, severity, source, has_fix, fix_q)
        )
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
            # Per-card EXISTS stops at the first finding instead of joining every finding row.
            coverage_row = dict(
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
            has_cti = use_rollup and _has_current_wazuh_matches(conn)
            combined = conn.execute(_combined_summary_sql()).fetchone() if has_cti else None
            if combined is not None:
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
                totals_row = dict(
                    conn.execute(
                        findings_cte
                        + (_DASHBOARD_TOTALS if dashboard_summary else """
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
                top_filter = "WHERE selector = ANY(%s)" if dashboard_summary else ""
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
                    [totals_row["top_selectors"]] if dashboard_summary else [],
                ).fetchall()
                fix_map = self._top_fix_map(conn, top_vulnerability_rows)
                host_filter = "WHERE asset_id = ANY(%s)" if dashboard_summary else ""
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
                    [totals_row["top_assets"]] if dashboard_summary else [],
                ).fetchall()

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
                        CASE
                            WHEN vulnerability_group.source_type = 'docker' THEN COALESCE(
                                NULLIF(finding.vulnerability_json::jsonb ->> 'container_name', ''),
                                NULLIF(finding.vulnerability_json::jsonb -> 'docker_container' ->> 'container_name', ''),
                                NULLIF(vulnerability_group.group_json::jsonb ->> 'container_name', ''),
                                NULLIF(vulnerability_group.name, '')
                            )
                            ELSE NULL
                        END AS container_name,
                        CASE
                            WHEN vulnerability_group.source_type = 'docker' THEN COALESCE(
                                NULLIF(finding.vulnerability_json::jsonb -> 'docker_image' ->> 'image_name', ''),
                                NULLIF(vulnerability_group.group_json::jsonb ->> 'image_name', ''),
                                NULLIF(finding.vulnerability_json::jsonb ->> 'image_id', ''),
                                NULLIF(finding.vulnerability_json::jsonb -> 'docker_image' ->> 'image_key', '')
                            )
                            ELSE NULL
                        END AS image_name
                    FROM trend_passports
                    JOIN asset_card_vulnerability_passports AS link
                        ON link.passport_internal_id = trend_passports.internal_id
                    JOIN asset_card_vulnerabilities AS finding
                        ON finding.id = link.asset_vulnerability_id
                    JOIN asset_card_vulnerability_groups AS vulnerability_group
                        ON vulnerability_group.id = finding.group_id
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
        use_rollup = (
            ROLLUP_ENABLED
            and not any((q, host_q, os, asset_type, asset_id, severity, source, has_fix, fix_q))
            and sort_by in _ROLLUP_SORTS
        )
        dashboard_page = (
            expression == "affected_hosts"
            and not any((q, host_q, os, asset_type, asset_id, source, has_fix, fix_q))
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
        cte = f"""WITH filtered_findings AS (
            {cte}
            SELECT selector, finding_id, passport_id, vulnerability_id, cve, name, severity_rank,
                   cvss_score, asset_id, group_id, object_name, source_type, container_name, image_name, last_seen
            FROM filtered_findings
        )"""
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
        aggregate = """
            , aggregated AS (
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
            if use_rollup and not _has_current_wazuh_matches(conn):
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
                if dashboard_page and include_total:
                    page_count = ", (SELECT selector_total FROM selected LIMIT 1) AS selector_total"
                aggregate_sql = aggregate_sql.replace("{score_filter}", score_filter).replace(
                    "{pagination}", "" if dashboard_page else "LIMIT %s OFFSET %s"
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
                    params if dashboard_page else [*params, *bounds, limit, offset],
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
                    count_row = conn.execute(count_cte + count_sql, [*count_params, *bounds]).fetchone()
                    total = int((count_row or {}).get("count") or 0)
            decoded_rows = [_decode_vulnerability(dict(row)) for row in rows]
            fix_map: dict[Any, Any] = {}
            if not sort_by_fix_columns:
                page_selectors = [row["selector"] for row in decoded_rows if row.get("selector")]
                if page_selectors:
                    fix_sql, fix_params = _fix_text_query(page_selectors)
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
    def _top_fix_map(conn: Any, top_vulnerability_rows: Any) -> dict[Any, Any]:
        """Fix text for the few selectors shown in the top list (bounded follow-up lookup)."""
        top_selectors = [row["selector"] for row in top_vulnerability_rows if row.get("selector")]
        if not top_selectors:
            return {}
        fix_sql, fix_params = _fix_text_query(top_selectors)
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
                fix_sql, fix_params = _fix_text_query([selection_row["selector"]])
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
