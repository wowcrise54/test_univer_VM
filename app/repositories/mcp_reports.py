"""Read-only, paginated vulnerability report rows."""
from __future__ import annotations

from typing import Any

from ..persistence import connection
from .mcp_inventory import read_page
from .vulnerabilities import VulnerabilitySource, _filtered_findings_cte


def vulnerability_report(
    *, source: VulnerabilitySource | None = None, severity: str | None = None,
    asset_id: str | None = None, q: str | None = None,
    limit: int = 50, offset: int = 0,
) -> dict[str, Any]:
    cte, params = _filtered_findings_cte(q=q, source=source, severity=severity, asset_id=asset_id)
    statement = cte + """
        SELECT asset_id, display_name, ip_address, fqdn, os_name, os_version, last_seen,
               selector, cve, name, severity, cvss_score, source_type, object_name,
               container_name, image_name, truncated, updated_at, finding_id, passport_id
        FROM filtered_findings
    """
    with connection.connect() as conn:
        conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        conn.execute("SET LOCAL statement_timeout = '25s'")
        return read_page(conn, statement, params,
                         "asset_id, selector, source_type, object_name, finding_id, passport_id, cve, name", limit, offset)


def docker_report(
    *, asset_id: str | None = None, q: str | None = None, severity: str | None = None,
    container_id: str | None = None, container_name: str | None = None,
    image_name: str | None = None, package_name: str | None = None,
    group_by: str | None = None, limit: int = 50, offset: int = 0,
) -> dict[str, Any]:
    """Observed Docker findings only; never infer container identity from image names."""
    cte, params = _filtered_findings_cte(source="docker", severity=severity, asset_id=asset_id)
    statement = cte + """
        , resolved AS (
            SELECT f.*, 'docker'::text AS scope,
                COALESCE(NULLIF(v.vulnerability_json::jsonb->>'container_id', ''),
                    NULLIF(v.vulnerability_json::jsonb#>>'{docker_container,container_id}', ''),
                    NULLIF(g.group_json::jsonb->>'container_id', '')) AS container_id,
                COALESCE(NULLIF(v.vulnerability_json::jsonb->>'container_name', ''),
                    NULLIF(v.vulnerability_json::jsonb#>>'{docker_container,container_name}', ''),
                    NULLIF(g.group_json::jsonb->>'container_name', '')) AS actual_container_name,
                COALESCE(NULLIF(v.vulnerability_json::jsonb->>'image_id', ''),
                    NULLIF(v.vulnerability_json::jsonb#>>'{docker_image,image_key}', ''),
                    NULLIF(g.group_json::jsonb->>'image_id', ''),
                    NULLIF(g.group_json::jsonb->>'image_key', '')) AS image_id,
                NULLIF(v.vulnerability_json::jsonb->>'package_name', '') AS package_name,
                NULLIF(v.vulnerability_json::jsonb->>'package_version', '') AS package_version,
                NULLIF(v.vulnerability_json::jsonb->>'fixed_version', '') AS fixed_version,
                NULLIF(v.vulnerability_json::jsonb->>'how_to_fix', '') AS how_to_fix
            FROM filtered_findings f
            JOIN asset_card_vulnerabilities v ON v.id = f.finding_id
            JOIN asset_card_vulnerability_groups g ON g.id = v.group_id
        )
        SELECT * FROM resolved WHERE TRUE
    """
    for value, condition in (
        (container_id, "container_id = %s"),
        (container_name, "strpos(lower(actual_container_name), lower(%s)) > 0"),
        (image_name, "strpos(lower(image_name), lower(%s)) > 0"),
        (package_name, "strpos(lower(package_name), lower(%s)) > 0"),
        (q, "strpos(lower(concat_ws(' ', cve, name, vulnerability_id)), lower(%s)) > 0"),
    ):
        if value is not None:
            statement += " AND " + condition
            params.append(value)
    if group_by:
        fields = {
            "container": "asset_id, container_id, actual_container_name, image_id, image_name",
            "image": "image_id, image_name",
            "severity": "severity",
            "package": "package_name, package_version",
        }[group_by]
        if group_by == "container":
            statement += " AND (container_id IS NOT NULL OR actual_container_name IS NOT NULL)"
        statement = f"""SELECT {fields}, COUNT(*) AS findings,
            COUNT(DISTINCT selector) AS unique_vulnerabilities,
            COUNT(DISTINCT NULLIF(upper(cve), '')) AS distinct_cve_values,
            COUNT(DISTINCT asset_id) AS affected_assets,
            BOOL_OR(truncated) AS truncated
            FROM ({statement}) matching GROUP BY {fields}"""
        order = f"findings DESC, {fields}"
    else:
        order = "asset_id, finding_id"
    with connection.connect() as conn:
        conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        conn.execute("SET LOCAL statement_timeout = '25s'")
        result = read_page(conn, statement, params, order, limit, offset)
    result["note"] = ("Saved Docker vulnerability findings only, not a complete container or package inventory. "
                      "Missing container identity is unknown; truncated or absent data does not prove absence. "
                      "distinct_cve_values counts stored CVE strings, not parsed individual CVEs.")
    return result
