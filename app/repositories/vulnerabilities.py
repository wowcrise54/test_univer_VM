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
