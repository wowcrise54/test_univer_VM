"""Atomic publication of CIRCL advisory metadata."""

from datetime import datetime
from typing import Any

import psycopg
from psycopg.types.json import Jsonb

from ..persistence import locks

Connection = psycopg.Connection[dict[str, Any]]
RULE_FAMILIES = {
    "osv_ubuntu": ["ubuntu"], "osv_almalinux": ["almalinux", "almalinux os"],
    "osv_rocky": ["rocky", "rocky linux", "rockylinux"], "csaf_microsoft": ["windows"],
    "pgdg": ["ubuntu", "debian"],
}


def invalidate(conn: Connection, sources: list[str]) -> None:
    families = sorted({family for source in sources for family in RULE_FAMILIES.get(source, [])})
    if families:
        locks._lock_vulnerability_passport_writes(conn)
        conn.execute("""
            DELETE FROM wazuh_asset_assessments a USING asset_cards c
            WHERE a.asset_id = c.asset_id AND (lower(trim(c.os_name)) = ANY(%s)
                OR (%s AND lower(trim(c.os_name)) ~ '^(microsoft )?windows( |$)'))
        """, (families, "windows" in families))


def statuses(conn: Connection) -> list[dict[str, Any]]:
    return conn.execute("SELECT * FROM circl_osv_state ORDER BY source").fetchall()


def claim(conn: Connection, source: str) -> bool:
    row = conn.execute("SELECT pg_try_advisory_lock(hashtextextended(%s, 0)) AS ok", ("circl:" + source,)).fetchone()
    return bool(row and row["ok"])


def stage(conn: Connection) -> None:
    conn.execute("""CREATE TEMP TABLE osv_stage (
        LIKE circl_osv_advisories INCLUDING DEFAULTS, rules jsonb, seq bigserial
    ) ON COMMIT DROP""")


def append(conn: Connection, rows: list[tuple]) -> None:
    with conn.cursor() as cursor, cursor.copy(
        "COPY osv_stage (source, advisory_id, modified, cves, detail, rules) FROM STDIN"
    ) as copy:
        for source, identifier, modified, cves, detail, rules in rows:
            copy.write_row((source, identifier, modified, cves, Jsonb(detail), Jsonb(rules)))


def _publish_rules(conn: Connection, source: str, removed: int) -> None:
    if source not in RULE_FAMILIES:
        return
    # Match the winning record from the metadata upsert, ignoring out-of-order deltas.
    conn.execute("""
        CREATE TEMP TABLE osv_accepted ON COMMIT DROP AS
        SELECT DISTINCT ON (s.source, s.advisory_id) s.source, s.advisory_id, s.cves[1] AS cve, s.rules,
               jsonb_array_length(s.rules) AS rule_count
        FROM osv_stage s JOIN circl_osv_advisories a USING (source, advisory_id, modified)
        ORDER BY s.source, s.advisory_id, s.seq DESC
    """)
    conn.execute("ANALYZE osv_accepted")
    deleted = conn.execute("""
        DELETE FROM circl_osv_rules r USING osv_accepted s
        WHERE (r.source, r.advisory_id) = (s.source, s.advisory_id)
          AND r.position > s.rule_count
    """).rowcount
    changed = conn.execute("""
        INSERT INTO circl_osv_rules AS r (source, advisory_id, position, cve, release, packages, versions)
        SELECT source, advisory_id, ordinal, COALESCE(item->>'cve', cve), item->>'release',
               ARRAY(SELECT jsonb_array_elements_text(item->'packages')), item->'versions'
        FROM osv_accepted CROSS JOIN LATERAL jsonb_array_elements(rules) WITH ORDINALITY AS t(item, ordinal)
        ON CONFLICT (source, advisory_id, position) DO UPDATE SET
            cve=excluded.cve, release=excluded.release, packages=excluded.packages, versions=excluded.versions
        WHERE (r.cve,r.release,r.packages,r.versions) IS DISTINCT FROM
              (excluded.cve,excluded.release,excluded.packages,excluded.versions)
    """).rowcount
    if changed or deleted or removed:
        # A pending GIN list is scanned once per installed package. Flush it
        # before waking the scheduler when the importing role owns the index.
        if changed:
            conn.execute("""
                SELECT gin_clean_pending_list(oid) FROM pg_class
                WHERE oid='circl_osv_packages_idx'::regclass AND pg_has_role(relowner, 'USAGE')
            """)
        invalidate(conn, [source])


def publish(conn: Connection, source: str, snapshot: datetime, checkpoint: datetime, *, full: bool) -> None:
    if full:
        # PostgreSQL autovacuum cannot collect planner statistics on a temporary table.
        conn.execute("CREATE INDEX ON osv_stage (source, advisory_id, modified DESC)")
        conn.execute("ANALYZE osv_stage")
    conn.execute("""
        INSERT INTO circl_osv_advisories AS a
        SELECT DISTINCT ON (source, advisory_id) source, advisory_id, modified, cves, detail FROM osv_stage
        ORDER BY source, advisory_id, modified DESC, seq DESC
        ON CONFLICT (source, advisory_id) DO UPDATE
        SET modified=excluded.modified, cves=excluded.cves, detail=excluded.detail
        WHERE a.modified <= excluded.modified
          AND (a.modified, a.cves, a.detail) IS DISTINCT FROM (excluded.modified, excluded.cves, excluded.detail)
    """)
    removed = 0
    if full:
        removed = conn.execute("""
            DELETE FROM circl_osv_advisories a WHERE a.source=%s AND a.modified <= %s
            AND NOT EXISTS (SELECT FROM osv_stage s WHERE s.advisory_id=a.advisory_id AND s.source=a.source)
        """, (source, snapshot)).rowcount
    _publish_rules(conn, source, removed)
    conn.execute("""
        INSERT INTO circl_osv_state (source,snapshot_at,synced_at,records,linked_records,rules_ready)
        SELECT %s,%s,%s,count(*),count(*) FILTER (WHERE cardinality(cves)>0),true
        FROM circl_osv_advisories WHERE source=%s
        ON CONFLICT (source) DO UPDATE SET snapshot_at=excluded.snapshot_at, synced_at=excluded.synced_at,
            records=excluded.records, linked_records=excluded.linked_records, rules_ready=true
    """, (source, snapshot, checkpoint, source))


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
