"""Persistence for the CVE-level Wazuh CTI passports."""

import json
from collections.abc import Iterator
from datetime import datetime, timedelta
from typing import Any

from psycopg.types.json import Jsonb

from ...persistence import codecs, connection, locks, schema
from .counts import invalidate_passport_totals
from .serializers import decode_vulnerability_passport


def record_refresh_failures(operation_id: str, failures: list[tuple[str, int, int, str]]) -> None:
    with connection.connect() as conn, conn.cursor() as cursor:
        cursor.executemany(
            """
            INSERT INTO wazuh_cti_refresh_failures (operation_id, passport_id, status_code, attempts, reason)
            VALUES (%s, %s, %s, %s, %s)
            ON CONFLICT (operation_id, passport_id) DO UPDATE
            SET status_code = EXCLUDED.status_code, attempts = EXCLUDED.attempts, reason = EXCLUDED.reason
            """,
            [(operation_id, *failure) for failure in failures],
        )


def iter_refresh_failures(operation_id: str) -> Iterator[dict[str, Any]]:
    with connection.connect() as conn, conn.cursor(name="wazuh_refresh_failures_export") as cursor:
        cursor.execute(
            """
            SELECT passport_id, status_code, attempts, reason FROM wazuh_cti_refresh_failures
            WHERE operation_id = %s ORDER BY passport_id
            """,
            (operation_id,),
        )
        yield from cursor


def refresh_candidates(ttl_hours: int) -> tuple[list[str], int]:
    schema.init_db()
    cutoff = (datetime.fromisoformat(codecs.now_utc()) - timedelta(hours=ttl_hours)).isoformat(timespec="seconds")
    with connection.connect() as conn:
        rows = conn.execute(
            """
            SELECT internal_id,
                   detail_updated_at >= %s AND raw_detail_json IS NOT NULL AND
                       raw_detail_json::jsonb ->> 'rules_count' = (
                           SELECT count(*)::text FROM wazuh_cti_package_rules
                           WHERE passport_id = vulnerability_passports.internal_id
                       ) AS fresh
            FROM vulnerability_passports
            WHERE internal_id ~ '^wazuh-cti:CVE-[0-9]{4}-[0-9]{4,}$'
            ORDER BY detail_updated_at NULLS FIRST, internal_id
            """,
            (cutoff,),
        ).fetchall()
    due = [row["internal_id"] for row in rows if not row["fresh"]]
    return due, len(rows) - len(due)


def snapshot_targets(*, include_observed: bool = False) -> dict[str, bool]:
    schema.init_db()
    with connection.connect() as conn:
        rows = conn.execute(
            """
            SELECT internal_id,
                   (EXISTS (SELECT 1 FROM wazuh_cti_package_rules
                            WHERE passport_id = vulnerability_passports.internal_id)
                    OR COALESCE(raw_detail_json::jsonb ->> 'rules_indexed' = 'true', FALSE)) AS has_rules
            FROM vulnerability_passports
            WHERE internal_id ~ '^wazuh-cti:CVE-[0-9]{4}-[0-9]{4,}$'
            UNION ALL
            SELECT DISTINCT 'wazuh-cti:' || observed.cve_name, FALSE
            FROM vulnerability_passport_cves AS observed
            WHERE %s AND observed.cve_name ~ '^CVE-[0-9]{4}-[0-9]{4,}$'
              AND observed.passport_internal_id NOT LIKE 'wazuh-cti:%%'
              AND observed.passport_internal_id NOT LIKE 'circl:%%'
              AND NOT EXISTS (
                  SELECT 1 FROM vulnerability_passports
                  WHERE internal_id = 'wazuh-cti:' || observed.cve_name
              )
            ORDER BY internal_id
            """,
            (include_observed,),
        ).fetchall()
    return {row["internal_id"].removeprefix("wazuh-cti:"): row["has_rules"] for row in rows}


def snapshot_applied(offset: int, scope: str) -> bool:
    with connection.connect() as conn:
        row = conn.execute(
            """
            SELECT 1 FROM operations
            WHERE kind = 'passport_catalog_refresh' AND status = 'completed'
              AND request_json::jsonb ->> 'source' IN ('wazuh-cti', 'wazuh-cti-upload')
              AND result_json::jsonb #>> '{snapshot,offset}' = %s
              AND result_json::jsonb #>> '{snapshot,scope}' = %s
              AND NOT EXISTS (
                  SELECT 1 FROM vulnerability_passports p
                  WHERE p.internal_id LIKE 'wazuh-cti:%%'
                    AND p.raw_detail_json::jsonb ->> 'rules_count' IS NOT NULL
                    AND (p.raw_detail_json::jsonb ->> 'rules_count') IS DISTINCT FROM (
                        SELECT count(*)::text FROM wazuh_cti_package_rules r WHERE r.passport_id = p.internal_id
                    )
              )
            LIMIT 1
            """,
            (str(offset), scope),
        ).fetchone()
    return row is not None


def newer_snapshot_recorded(offset: int) -> bool:
    with connection.connect() as conn:
        row = conn.execute(
            """
            SELECT 1 FROM operations
            WHERE kind = 'passport_catalog_refresh'
              AND request_json::jsonb ->> 'source' IN ('wazuh-cti', 'wazuh-cti-upload')
              AND (result_json::jsonb #>> '{snapshot,offset}')::bigint > %s
            LIMIT 1
            """,
            (offset,),
        ).fetchone()
    return row is not None


def save_snapshot_batch(
    entries: list[tuple[str, dict[str, Any], list[tuple[str, str, str, str, list[dict[str, Any]]]]]],
) -> int:
    now = codecs.now_utc()
    payload = [
        {"id": passport_id, "detail": detail, "score": codecs.clean_value(detail["score"]), "expected": len(rules)}
        for passport_id, detail, rules in entries
    ]
    with connection.connect() as conn:
        locks._lock_vulnerability_passport_writes(conn)
        rows = conn.execute(
            """
            UPDATE vulnerability_passports AS passport
            SET raw_detail_json = incoming.detail::text,
                severity = incoming.detail ->> 'severity',
                score = incoming.score,
                issue_time = incoming.detail ->> 'publishedAt',
                detail_updated_at = %s, last_seen = %s
            FROM jsonb_to_recordset(%s) AS incoming(id TEXT, detail JSONB, score TEXT, expected INT)
            WHERE passport.internal_id = incoming.id
              AND (passport.raw_detail_json::jsonb IS DISTINCT FROM incoming.detail
                   OR incoming.expected <> (SELECT count(*) FROM wazuh_cti_package_rules
                                             WHERE passport_id = incoming.id))
            RETURNING passport.internal_id
            """,
            (now, now, Jsonb(payload)),
        ).fetchall()
        changed_ids = {row["internal_id"] for row in rows}
        if changed_ids:
            conn.execute("DELETE FROM wazuh_cti_package_rules WHERE passport_id = ANY(%s)", (list(changed_ids),))
            values = [
                (passport_id, vendor, release, name, default, Jsonb(versions))
                for passport_id, _, rules in entries if passport_id in changed_ids
                for vendor, release, name, default, versions in rules
            ]
            if values:
                with conn.cursor() as cursor:
                    cursor.executemany(
                        """
                        INSERT INTO wazuh_cti_package_rules
                            (passport_id, vendor, release, package_name, default_status, versions)
                        VALUES (%s, %s, %s, %s, %s, %s)
                        """,
                        values,
                    )
            # Reset assessments in the same transaction as the new rules.
            conn.execute("DELETE FROM wazuh_asset_assessments")
    if changed_ids:
        invalidate_passport_totals()
    return len(changed_ids)


def create_passports(discovered_cves: list[str] | None = None) -> int:
    schema.init_db()
    now = codecs.now_utc()
    with connection.connect() as conn:
        locks._lock_vulnerability_passport_writes(conn)
        inserted = conn.execute(
            """
            INSERT INTO vulnerability_passports (internal_id, name, cves_json, first_seen, last_seen)
            SELECT 'wazuh-cti:' || cve_name, 'wazuh-cti · ' || cve_name,
                   json_build_array(json_build_object(
                       'display_name', cve_name,
                       'url', 'https://cti.wazuh.com/vulnerabilities/cves/' || cve_name
                   ))::text, %s, %s
            FROM (
                SELECT DISTINCT cve_name FROM vulnerability_passport_cves
                WHERE cve_name ~ '^CVE-[0-9]{4}-[0-9]{4,}$'
                  AND passport_internal_id NOT LIKE 'wazuh-cti:%%'
                  AND passport_internal_id NOT LIKE 'circl:%%'
                UNION
                SELECT cve FROM unnest(%s::text[]) AS snapshot(cve)
                WHERE cve ~ '^CVE-[0-9]{4}-[0-9]{4,}$'
            ) AS observed
            ON CONFLICT (internal_id) DO NOTHING
            """,
            (now, now, discovered_cves or []),
        ).rowcount
    if inserted:
        invalidate_passport_totals()
    return inserted


def save_detail(
    passport_id: str, detail: dict[str, Any], rules: list[tuple[str, str, str, str, list[dict[str, Any]]]],
) -> dict[str, Any] | None:
    now = codecs.now_utc()
    with connection.connect() as conn:
        locks._lock_vulnerability_passport_writes(conn)
        row = conn.execute(
            """
            UPDATE vulnerability_passports
            SET raw_detail_json = %s, severity = %s, score = %s, issue_time = %s,
                detail_updated_at = %s, last_seen = %s
            WHERE internal_id = %s
            RETURNING *
            """,
            (
                json.dumps(detail, ensure_ascii=False), detail["severity"],
                codecs.clean_value(detail["score"]), detail["publishedAt"], now, now, passport_id,
            ),
        ).fetchone()
        if row:
            conn.execute("DELETE FROM wazuh_cti_package_rules WHERE passport_id = %s", (passport_id,))
            if rules:
                with conn.cursor() as cursor:
                    cursor.executemany(
                        """
                        INSERT INTO wazuh_cti_package_rules
                            (passport_id, vendor, release, package_name, default_status, versions)
                        VALUES (%s, %s, %s, %s, %s, %s)
                        """,
                        [(passport_id, vendor, release, name, default, Jsonb(versions))
                         for vendor, release, name, default, versions in rules],
                    )
    if row:
        invalidate_passport_totals()
        return decode_vulnerability_passport(row)
    return None
