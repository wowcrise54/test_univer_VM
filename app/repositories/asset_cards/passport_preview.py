"""No migrations, side effects or dependency on the application lifespan."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import psycopg

from ...persistence import connection
from .passport_matching import matching_sql


def decision_sql(scope: str) -> str:
    """Compare by passport identity; improved evidence is not a relink."""
    return matching_sql(scope) + """
    , diagnostics AS MATERIALIZED (
        SELECT finding_id, bool_or(version_status='conflict') AS conflict,
               bool_or(version_status='unverified') AS unverified,
               bool_or(version_status IN ('confirmed','release','unknown')) AS applicable
        FROM assessed GROUP BY finding_id
    ), decisions AS (
        SELECT f.finding_id, f.asset_id, f.severity, f.source_type, f.os_family, f.canonical AS product,
               f.installed, f.cve_name, f.bdu, f.kb, l.passport_internal_id AS previous,
               l.match_method AS previous_method, w.internal_id AS proposed,
               w.match_method, w.match_confidence, w.version_status, w.inferred_cve,
               CASE WHEN l.passport_internal_id=w.internal_id THEN 'keep'
                    WHEN l.passport_internal_id IS NULL AND w.internal_id IS NULL THEN 'unmatched'
                    WHEN w.internal_id IS NULL THEN 'review'
                    WHEN l.passport_internal_id IS NULL THEN 'add'
                    ELSE 'replace' END AS action,
               CASE WHEN w.internal_id IS NOT NULL THEN w.match_method
                    WHEN d.applicable THEN 'ambiguous'
                    WHEN d.conflict THEN 'version_conflict'
                    WHEN d.unverified THEN 'version_unverified'
                    WHEN f.kb IS NOT NULL THEN 'kb_unresolved'
                    WHEN k.finding_id IS NOT NULL THEN 'incompatible'
                    ELSE 'no_candidate' END AS reason
        FROM finding_context f
        LEFT JOIN asset_card_vulnerability_passports l ON l.asset_vulnerability_id=f.finding_id
        LEFT JOIN winners w USING(finding_id)
        LEFT JOIN diagnostics d USING(finding_id)
        LEFT JOIN (SELECT DISTINCT finding_id FROM keys) k USING(finding_id)
    )
    """


def preview_batch(
    conn: psycopg.Connection[dict[str, Any]], after_id: int, limit: int,
) -> list[dict[str, Any]]:
    # Seek the next page by the primary key. Do not truncate a batch after
    # candidate ranking, which would repeatedly rank the rest of the table.
    end = conn.execute("""
        SELECT max(id) AS last_id FROM (
            SELECT id FROM asset_card_vulnerabilities WHERE id > %s ORDER BY id LIMIT %s
        ) page
    """, (after_id, limit)).fetchone()
    if not end or end["last_id"] is None:
        return []
    return conn.execute(
        decision_sql("finding.id > %s AND finding.id <= %s") + """
        SELECT d.*, old.package_id AS old_package, new.package_id AS new_package,
               old.external_id AS old_external, new.external_id AS new_external
        FROM decisions d
        LEFT JOIN LATERAL (
            SELECT package_id,external_id FROM vulnerability_passports WHERE internal_id=d.previous OFFSET 0
        ) old ON true
        LEFT JOIN LATERAL (
            SELECT package_id,external_id FROM vulnerability_passports WHERE internal_id=d.proposed OFFSET 0
        ) new ON true
        ORDER BY d.finding_id
        """, (after_id, end["last_id"]), prepare=False,
    ).fetchall()


def preview_batches(limit: int = 5000) -> Iterator[list[dict[str, Any]]]:
    if not 1 <= limit <= 10000:
        raise ValueError("Expected a batch size between 1 and 10000")
    with connection.connect() as conn:
        conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        conn.execute("SET LOCAL jit=off")
        after_id = 0
        while rows := preview_batch(conn, after_id, limit):
            yield rows
            after_id = rows[-1]["finding_id"]
