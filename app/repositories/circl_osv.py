"""Atomic publication of CIRCL advisory metadata."""

from datetime import datetime
from typing import Any

import psycopg
from psycopg.types.json import Jsonb

Connection = psycopg.Connection[dict[str, Any]]


def statuses(conn: Connection) -> list[dict[str, Any]]:
    return conn.execute("SELECT * FROM circl_osv_state ORDER BY source").fetchall()


def claim(conn: Connection, source: str) -> bool:
    row = conn.execute("SELECT pg_try_advisory_lock(hashtextextended(%s, 0)) AS ok", ("circl:" + source,)).fetchone()
    return bool(row and row["ok"])


def stage(conn: Connection) -> None:
    conn.execute("CREATE TEMP TABLE osv_stage (LIKE circl_osv_advisories INCLUDING DEFAULTS) ON COMMIT DROP")


def append(conn: Connection, rows: list[tuple]) -> None:
    with conn.cursor() as cursor, cursor.copy("COPY osv_stage (source, advisory_id, modified, cves, detail) FROM STDIN") as copy:
        for source, identifier, modified, cves, detail in rows:
            copy.write_row((source, identifier, modified, cves, Jsonb(detail)))


def publish(conn: Connection, source: str, snapshot: datetime, checkpoint: datetime, *, full: bool) -> None:
    if full:
        # PostgreSQL autovacuum cannot collect planner statistics on a temporary table.
        conn.execute("CREATE INDEX ON osv_stage (source, advisory_id, modified DESC)")
        conn.execute("ANALYZE osv_stage")
    conn.execute("""
        INSERT INTO circl_osv_advisories AS a
        SELECT DISTINCT ON (source, advisory_id) * FROM osv_stage
        ORDER BY source, advisory_id, modified DESC
        ON CONFLICT (source, advisory_id) DO UPDATE
        SET modified=excluded.modified, cves=excluded.cves, detail=excluded.detail
        WHERE a.modified <= excluded.modified
          AND (a.modified, a.cves, a.detail) IS DISTINCT FROM (excluded.modified, excluded.cves, excluded.detail)
    """)
    if full:
        conn.execute("""
            DELETE FROM circl_osv_advisories a WHERE a.source=%s AND a.modified <= %s
            AND NOT EXISTS (SELECT FROM osv_stage s WHERE s.advisory_id=a.advisory_id AND s.source=a.source)
        """, (source, snapshot))
    conn.execute("""
        INSERT INTO circl_osv_state (source,snapshot_at,synced_at,records,linked_records)
        SELECT %s,%s,%s,count(*),count(*) FILTER (WHERE cardinality(cves)>0)
        FROM circl_osv_advisories WHERE source=%s
        ON CONFLICT (source) DO UPDATE SET snapshot_at=excluded.snapshot_at, synced_at=excluded.synced_at,
            records=excluded.records, linked_records=excluded.linked_records
    """, (source, snapshot, checkpoint, source))


def metadata_counts(conn: Connection, passport_ids: list[str], sources: tuple[str, ...]) -> dict[str, int]:
    """Count bulletins already linked to the supplied passports, including legacy summaries."""
    if not passport_ids:
        return {"bulletins": 0, "with_affected": 0}
    counts = conn.execute("""
        SELECT count(*) AS bulletins,
               count(*) FILTER (WHERE jsonb_typeof(detail->'affected') = 'array'
                                AND detail->'affected' <> '[]'::jsonb) AS with_affected
        FROM circl_osv_advisories
        WHERE source = ANY(%s) AND cves && ARRAY(
            SELECT DISTINCT cve_name FROM vulnerability_passport_cves
            WHERE passport_internal_id = ANY(%s)
        )
    """, (list(sources), passport_ids)).fetchone()
    assert counts is not None
    return counts


def for_passport(conn: Connection, passport_id: str) -> list[dict[str, Any]]:
    return conn.execute("""
        WITH linked AS (
            SELECT ARRAY(SELECT DISTINCT cve_name FROM vulnerability_passport_cves
                         WHERE passport_internal_id=%s) AS ids
        )
        SELECT source, advisory_id, modified, detail,
               ARRAY(SELECT unnest(cves) INTERSECT SELECT unnest(linked.ids)) AS cves
        FROM circl_osv_advisories CROSS JOIN linked
        WHERE cves && linked.ids
        ORDER BY modified DESC, source, advisory_id
    """, (passport_id,)).fetchall()
