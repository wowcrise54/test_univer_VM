"""Persistent catalog used by CIRCL sync and local passports."""

from datetime import datetime
from typing import Any

import psycopg
from psycopg.types.json import Jsonb

from ..persistence import codecs, locks
from . import circl_osv


def missing_catalog_page(conn: psycopg.Connection[dict[str, Any]], after: str) -> list[dict[str, Any]]:
    return conn.execute(
        """
        WITH page AS MATERIALIZED (
            SELECT internal_id, raw_detail_json
            FROM vulnerability_passports
            WHERE internal_id > %s AND internal_id LIKE 'circl:CVE-%%'
              AND internal_id ~ '^circl:CVE-[0-9]{4}-[0-9]{4,}$'
              AND raw_detail_json IS NOT NULL
            ORDER BY internal_id LIMIT 2000
        )
        SELECT p.internal_id, CASE WHEN NOT EXISTS (
            SELECT 1 FROM circl_vulnerabilities c WHERE c.cve = substr(p.internal_id, 7)
        ) THEN p.raw_detail_json::jsonb END AS passport
        FROM page p ORDER BY p.internal_id
        """, (after,),
        prepare=False,
    ).fetchall()


def pending_canonical(conn: psycopg.Connection[dict[str, Any]]) -> list[tuple[str, datetime, dict[str, Any]]]:
    rows = conn.execute("""
        SELECT cve, source_updated_at, detail FROM circl_canonical_retry
        JOIN circl_vulnerabilities USING (cve)
        WHERE attempted_at < now() - interval '5 minutes'
        ORDER BY attempted_at, cve LIMIT 10
    """).fetchall()
    return [(row["cve"], row["source_updated_at"], row["detail"]) for row in rows]


def save_batch(
    conn: psycopg.Connection[dict[str, Any]],
    records: list[tuple[str, datetime, dict[str, Any]]],
    *,
    snapshot_rows: int | None = None,
    restore: bool = False,
    retry: set[str],
    rules: dict[str, dict[tuple[str, str, str], list[dict[str, Any]]]],
) -> None:
    if not records and snapshot_rows is None:
        return
    with conn.transaction(), conn.cursor() as cursor:
        # A newly published/rejected CVE can enable/disable an OSV-only match
        # even when there are no native CVE List rules to replace.
        affected_sources = cursor.execute("""
            SELECT DISTINCT r.source
            FROM unnest(%s::text[], %s::timestamptz[], %s::boolean[]) i(cve, updated, published)
            JOIN circl_osv_rules r ON r.cve = i.cve
            LEFT JOIN circl_vulnerabilities c ON c.cve = i.cve
            WHERE (c.cve IS NULL OR c.source_updated_at <= i.updated)
              AND COALESCE(c.detail->>'state' = 'PUBLISHED', false) <> i.published
        """, ([r[0] for r in records], [r[1] for r in records], [r[2]["state"] == "PUBLISHED" for r in records])).fetchall()
        sources = [row["source"] for row in affected_sources]
        previous_pg = {row["cve"]: row for row in cursor.execute("""
            SELECT cve, source_updated_at, detail FROM circl_vulnerabilities
            WHERE cve = ANY(%s) AND detail @> '{"affected":[{"product":"PostgreSQL"}]}'::jsonb
        """, ([r[0] for r in records],)).fetchall()}
        for cve, updated, detail in records:
            old = previous_pg.get(cve)
            if old and (old["source_updated_at"] > updated or old["detail"] == detail):
                continue
            if old or any(isinstance(item, dict) and item.get("product") == "PostgreSQL"
                          for item in detail.get("affected") or []):
                sources.append("pgdg")
                break
        circl_osv.invalidate(conn, sources)
        cursor.executemany(
            """
            INSERT INTO circl_vulnerabilities (cve, source_updated_at, detail)
            VALUES (%s, %s, %s)
            ON CONFLICT (cve) DO UPDATE
            SET source_updated_at = EXCLUDED.source_updated_at, detail = EXCLUDED.detail
            WHERE circl_vulnerabilities.source_updated_at < EXCLUDED.source_updated_at
               OR (circl_vulnerabilities.source_updated_at = EXCLUDED.source_updated_at
                   AND circl_vulnerabilities.detail IS DISTINCT FROM EXCLUDED.detail)
            """,
            [(cve, updated, Jsonb(detail)) for cve, updated, detail in records],
        )
        eligible = cursor.execute(
            """
            SELECT record.cve
            FROM unnest(%s::text[], %s::timestamptz[]) AS record(cve, updated)
            JOIN circl_vulnerabilities AS catalog
              ON catalog.cve = record.cve AND catalog.source_updated_at = record.updated
            """,
            ([record[0] for record in records], [record[1] for record in records]),
        ).fetchall()
        rules = {row["cve"]: rules[row["cve"]] for row in eligible}
        pending = retry.intersection(rules)
        if pending:
            cursor.execute("""
                INSERT INTO circl_canonical_retry (cve) SELECT unnest(%s::text[])
                ON CONFLICT (cve) DO UPDATE SET attempted_at = clock_timestamp()
            """, (sorted(pending),))
        cursor.execute("DELETE FROM circl_canonical_retry WHERE cve = ANY(%s)", (sorted(rules.keys() - pending),))
        changed = cursor.execute(
            """
            SELECT cve, vendor, release, package_name, rules
            FROM circl_package_rules WHERE cve = ANY(%s)
            """,
            (list(rules),),
        ).fetchall()
        previous: dict[str, dict[tuple[str, str, str], list[dict[str, Any]]]] = {}
        for row in changed:
            previous.setdefault(row["cve"], {})[row["vendor"], row["release"], row["package_name"]] = row["rules"]
        # A failed release lookup is not evidence that an existing rule was withdrawn.
        for cve in pending:
            for key, entries in previous.get(cve, {}).items():
                if key[0] == "canonical":
                    rules[cve].setdefault(key, entries)
        replacements = {cve: value for cve, value in rules.items() if previous.get(cve, {}) != value}
        if replacements:
            locks._lock_vulnerability_passport_writes(conn)
            cursor.execute("DELETE FROM circl_package_rules WHERE cve = ANY(%s)", (list(replacements),))
            cursor.executemany(
                """
                INSERT INTO circl_package_rules (cve, vendor, release, package_name, rules)
                VALUES (%s, %s, %s, %s, %s)
                """,
                [(cve, *key, Jsonb(value)) for cve, groups in replacements.items() for key, value in groups.items()],
            )
            package_names = sorted({
                key[2] for cve, replacement in replacements.items()
                for key in previous.get(cve, {}).keys() | replacement.keys()
            })
            cursor.execute(
                """
                DELETE FROM wazuh_asset_assessments AS assessment
                USING asset_cards AS card
                WHERE card.asset_id = assessment.asset_id
                  AND lower(trim(card.os_name)) IN ('ubuntu','debian','almalinux','almalinux os','centos',
                                                    'rocky','rocky linux','rockylinux')
                  AND EXISTS (
                      SELECT 1
                      FROM asset_card_collections AS collection
                      JOIN asset_card_collection_items AS item ON item.asset_id = collection.asset_id
                        AND item.collection_path = collection.path
                      WHERE collection.asset_id = card.asset_id AND collection.name = 'packages'
                        AND item.data_json::jsonb->>'name' = ANY(%s)
                  )
                """,
                (package_names,),
            )
        if snapshot_rows is not None:
            cursor.execute(
                "UPDATE circl_sync_state SET snapshot_rows = GREATEST(snapshot_rows, %s) WHERE source = 'cvelistv5'",
                (snapshot_rows,),
            )
        if not restore:
            save_passports(conn, list(rules))


def state(conn: psycopg.Connection[dict[str, Any]]) -> dict[str, Any]:
    row = conn.execute("SELECT * FROM circl_sync_state WHERE source = 'cvelistv5'").fetchone()
    if row is None:
        raise RuntimeError("CIRCL sync state is missing")
    return row


def complete_snapshot(conn: psycopg.Connection[dict[str, Any]], started: datetime) -> None:
    conn.execute(
        "UPDATE circl_sync_state SET snapshot_at = %s WHERE source = 'cvelistv5'",
        (started,),
    )


def complete_update(conn: psycopg.Connection[dict[str, Any]], started: datetime) -> None:
    conn.execute(
        "UPDATE circl_sync_state SET synced_at = %s WHERE source = 'cvelistv5'",
        (started,),
    )


def for_passport(conn: psycopg.Connection[dict[str, Any]], passport_id: str) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT catalog.detail
        FROM vulnerability_passport_cves AS links
        JOIN circl_vulnerabilities AS catalog ON catalog.cve = links.cve_name
        WHERE links.passport_internal_id = %s
        ORDER BY catalog.cve
        """,
        (passport_id,),
    ).fetchall()
    return [row["detail"] for row in rows]


def catalog_page(conn: psycopg.Connection[dict[str, Any]], after: str) -> list[tuple[str, datetime, dict[str, Any]]]:
    return [
        (row["cve"], row["source_updated_at"], row["detail"])
        for row in conn.execute(
            "SELECT cve, source_updated_at, detail FROM circl_vulnerabilities WHERE cve > %s ORDER BY cve LIMIT 500",
            (after,),
        ).fetchall()
    ]


def save_rule_cursor(conn: psycopg.Connection[dict[str, Any]], after: str | None) -> None:
    conn.execute("UPDATE circl_sync_state SET platform_rule_cursor = %s WHERE source = 'cvelistv5'", (after,))


def save_passports(conn: psycopg.Connection[dict[str, Any]], ids: list[str]) -> None:
    if not ids:
        return
    locks._lock_vulnerability_passport_writes(conn)
    now = codecs.now_utc()
    changed = conn.execute(
        """
        INSERT INTO vulnerability_passports
            (internal_id, name, cves_json, severity, score, issue_time,
             raw_detail_json, first_seen, last_seen, detail_updated_at)
        SELECT 'circl:' || cve, COALESCE(NULLIF(detail->>'title', ''), cve),
               jsonb_build_array(jsonb_build_object('display_name', cve,
                   'url', 'https://vulnerability.circl.lu/vuln/' || cve))::text,
               lower(metric.value->>'baseSeverity'), metric.value->>'baseScore',
               detail->>'published_at',
               jsonb_build_object('source', 'circl', 'name', COALESCE(NULLIF(detail->>'title', ''), cve),
                   'description', detail->>'description', 'score', metric.value->'baseScore',
                   'severityRating', lower(metric.value->>'baseSeverity'), 'issueTime', detail->>'published_at',
                   'howToFix', (SELECT string_agg(solution, E'\\n' ORDER BY position)
                                FROM jsonb_array_elements_text(detail->'solutions') WITH ORDINALITY AS fixes(solution, position)),
                   'status', detail->>'state',
                   'cwe', detail->'cwe', 'affected', detail->'affected', 'cvss', detail->'cvss',
                   'references', detail->'references', 'workarounds', detail->'workarounds',
                   'url', 'https://vulnerability.circl.lu/vuln/' || cve,
                   'updatedAt', detail->>'updated_at')::text, %s, %s, %s
        FROM circl_vulnerabilities
        LEFT JOIN LATERAL (
            SELECT value FROM jsonb_array_elements(detail->'cvss')
            WHERE jsonb_typeof(value->'baseScore') = 'number'
            ORDER BY (value->>'baseScore')::numeric DESC LIMIT 1
        ) AS metric ON TRUE
        WHERE cve = ANY(%s)
        ORDER BY cve
        ON CONFLICT (internal_id) DO UPDATE SET
            name = EXCLUDED.name, severity = EXCLUDED.severity, score = EXCLUDED.score,
            cves_json = EXCLUDED.cves_json, issue_time = EXCLUDED.issue_time,
            raw_detail_json = EXCLUDED.raw_detail_json, last_seen = EXCLUDED.last_seen,
            detail_updated_at = EXCLUDED.detail_updated_at
        WHERE (vulnerability_passports.name, vulnerability_passports.severity, vulnerability_passports.score,
               vulnerability_passports.raw_detail_json)
              IS DISTINCT FROM (EXCLUDED.name, EXCLUDED.severity, EXCLUDED.score, EXCLUDED.raw_detail_json)
        """,
        (now, now, now, ids),
    ).rowcount
    if changed:
        conn.execute("UPDATE circl_sync_state SET passport_revision = passport_revision + 1 WHERE source = 'cvelistv5'")
