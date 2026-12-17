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
