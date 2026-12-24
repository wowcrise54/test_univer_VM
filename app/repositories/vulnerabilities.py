from __future__ import annotations

import os
from typing import (
    Any,
)

from ..persistence import (
    connection,
    schema,
)
from ..persistence.codecs import (
    decimal_to_number,
)
from .summary_revisions import revision
from .vulnerability_hosts import fetch_hosts
from .vulnerability_listing import fetch_listing
from .vulnerability_queries import (
    _ASSET_TOTALS,
    _CTI_PAGE_DETAILS,
    _DASHBOARD_CTI,
    _DASHBOARD_TOTALS,
    _DOCKER_COLUMNS,
    _DOCKER_JOIN,
    _PAGE_LINKS,
    _PASSPORT_DETAILS,
    _PASSPORT_FIX_KEYS,
    _PASSPORT_PAGE_CTES,
    _PRIMARY_CTI_DETAILS,
    _RAW_DOCKER_COLUMNS,
    _ROLLUP_SORTS,
    _SELECTOR_AGGREGATE,
    _SUMMARY_TOP_SELECT,
    _VALID_FINDING_SQL,
    CTI_SELECTOR_SQL,
    HAS_FIX_FILTER_VALUES,
    SUMMARY_FINDINGS_TABLE,
    VulnerabilitySource,
    _attach_fix_text,
    _combined_summary_sql,
    _dashboard_origin,
    _dashboard_snapshot,
    _filtered_findings_cte,
    _fix_lookup,
    _fix_rollup_cte,
    _fix_text_query,
    _has_current_wazuh_matches,
    _has_fix_exists_sql,
    _page_bounds,
    _passport_fix_sql,
    _sort_sql,
    _with_dashboard_matches,
    cti_host_sql,
    dashboard_primary_source_sql,
)
from .vulnerability_selectors import (
    VULNERABILITY_SELECTOR_REFERENCE_SQL,
    VULNERABILITY_SELECTOR_SQL,
    VULNERABILITY_SEVERITIES,
    _normalized_severity,
    _severity_rank,
)
from .vulnerability_snapshots import (
    CAPTURE_SNAPSHOT_SQL,
    SNAPSHOT_SELECT_COLUMNS,
    VULNERABILITY_TRENDS_RETENTION_DAYS,
    VULNERABILITY_TRENDS_SCOPE,
    VulnerabilitySnapshotRepository,
)
from .vulnerability_summary import fetch_summary
from .vulnerability_trending import fetch_trending

__all__ = [
    "CAPTURE_SNAPSHOT_SQL",
    "CTI_SELECTOR_SQL",
    "HAS_FIX_FILTER_VALUES",
    "ROLLUP_ENABLED",
    "SNAPSHOT_SELECT_COLUMNS",
    "SUMMARY_FINDINGS_TABLE",
    "VULNERABILITY_SELECTOR_REFERENCE_SQL",
    "VULNERABILITY_SELECTOR_SQL",
    "VULNERABILITY_SEVERITIES",
    "VULNERABILITY_TRENDS_RETENTION_DAYS",
    "VULNERABILITY_TRENDS_SCOPE",
    "VulnerabilityAnalyticsRepository",
    "VulnerabilitySource",
    "_ASSET_TOTALS",
    "_CTI_PAGE_DETAILS",
    "_DASHBOARD_CTI",
    "_DASHBOARD_TOTALS",
    "_DOCKER_COLUMNS",
    "_DOCKER_JOIN",
    "_PAGE_LINKS",
    "_PASSPORT_DETAILS",
    "_PASSPORT_FIX_KEYS",
    "_PASSPORT_PAGE_CTES",
    "_PRIMARY_CTI_DETAILS",
    "_RAW_DOCKER_COLUMNS",
    "_ROLLUP_SORTS",
    "_SELECTOR_AGGREGATE",
    "_SUMMARY_TOP_SELECT",
    "_VALID_FINDING_SQL",
    "_attach_fix_text",
    "_combined_summary_sql",
    "_dashboard_origin",
    "_dashboard_snapshot",
    "_filtered_findings_cte",
    "_fix_lookup",
    "_fix_rollup_cte",
    "_fix_text_query",
    "_has_current_wazuh_matches",
    "_has_fix_exists_sql",
    "_normalized_severity",
    "_page_bounds",
    "_passport_fix_sql",
    "_severity_rank",
    "_sort_sql",
    "_with_dashboard_matches",
    "cti_host_sql",
    "dashboard_primary_source_sql",
]

# The unfiltered list is served from the exact, trigger-maintained rollup table
# (migration 0037). The switch exists to fall back to the live aggregate.
ROLLUP_ENABLED = os.getenv("MPVM_VULNERABILITY_ROLLUP_ENABLED", "true").strip().lower() not in {"0", "false", "no", "off"}


class VulnerabilityAnalyticsRepository(VulnerabilitySnapshotRepository):
    """Analytics over the latest asset cards and their retained aggregates."""

    def snapshot_revision(self) -> int:
        return revision("findings")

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
        return fetch_summary(
            rollup_enabled=ROLLUP_ENABLED,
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

    def trending(self, *, limit: int = 20, context: str = "all") -> dict[str, Any]:
        return fetch_trending(
            limit=limit,
            context=context,
        )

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
        return fetch_listing(
            rollup_enabled=ROLLUP_ENABLED,
            q=q,
            host_q=host_q,
            os=os,
            asset_type=asset_type,
            asset_id=asset_id,
            severity=severity,
            source=source,
            has_fix=has_fix,
            fix_q=fix_q,
            limit=limit,
            offset=offset,
            sort_by=sort_by,
            sort_dir=sort_dir,
            cvss_min=cvss_min,
            cvss_max=cvss_max,
            include_total=include_total,
        )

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
        return fetch_hosts(
            rollup_enabled=ROLLUP_ENABLED,
            selector=selector,
            asset_id=asset_id,
            host_q=host_q,
            os=os,
            asset_type=asset_type,
            severity=severity,
            source=source,
            limit=limit,
            offset=offset,
            sort_by=sort_by,
            sort_dir=sort_dir,
        )
