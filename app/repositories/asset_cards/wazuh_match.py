"""Read the host package collection and matching local passport rules."""

from datetime import datetime
from time import perf_counter
from typing import Any

import psycopg
from psycopg.types.json import Jsonb

from ...diagnostics import log_event
from ...persistence import connection, locks


def inventory_package_names() -> list[dict[str, Any]]:
    with connection.connect() as conn:
        return conn.execute(
            """
            SELECT DISTINCT card.os_name, card.os_version, item.data_json::jsonb ->> 'name' AS package
            FROM asset_cards AS card
            JOIN asset_card_collections AS collection ON collection.asset_id = card.asset_id
              AND collection.name = 'packages'
              AND collection.parent_object_id = card.root_json::jsonb ->> 'objectId'
            JOIN asset_card_collection_items AS item
              ON item.asset_id = collection.asset_id AND item.collection_path = collection.path
            WHERE item.object_type IN (
                'OperatingSystem.UNIX.Linux.Debian.UbuntuPackage',
                'OperatingSystem.UNIX.Linux.Debian.DebianPackage',
                'OperatingSystem.UNIX.Linux.Redhat.AlmaLinuxPackage',
                'OperatingSystem.UNIX.Linux.Redhat.RockyLinuxPackage',
                'OperatingSystem.UNIX.Linux.Redhat.RockyPackage',
                'OperatingSystem.UNIX.Linux.Redhat.CentosPackage'
            )
            """
        ).fetchall()


def read_inventory(conn: psycopg.Connection[dict[str, Any]], asset_id: str) -> dict[str, Any] | None:
    return conn.execute(
        """
        SELECT card.os_name, card.os_version, card.last_seen,
               inventory.complete, inventory.packages, inventory.metadata
        FROM asset_cards AS card
        LEFT JOIN LATERAL (
            SELECT NOT collection.truncated
                   AND COUNT(*) = collection.reported_count
                   AND COUNT(*) = collection.fetched_count AS complete,
                   jsonb_agg(jsonb_build_array(item.data_json::jsonb->>'name',
                                             item.data_json::jsonb->>'version',
                                             COALESCE(NULLIF(item.data_json::jsonb->>'architecture', ''),
                                                      item.data_json::jsonb->>'arch'))) AS packages,
                   jsonb_agg(jsonb_strip_nulls(jsonb_build_object(
                       'name', d->>'name', 'version', d->>'version',
                       'arch', COALESCE(NULLIF(d->>'architecture',''),d->>'arch'),
                       'source', COALESCE(d->>'sourcePackage',d->>'sourceName',d->>'source'),
                       'source_version', COALESCE(d->>'sourceVersion',d->>'sourcePackageVersion'),
                       'origin', COALESCE(d->>'origin',d->>'repository'),
                       'release', d->>'release', 'epoch', d->>'epoch'
                   ))) AS metadata
            FROM asset_card_collections AS collection
            JOIN asset_card_collection_items AS item
              ON item.asset_id = collection.asset_id AND item.collection_path = collection.path
            CROSS JOIN LATERAL (SELECT item.data_json::jsonb AS d) package
            WHERE collection.asset_id = card.asset_id
              AND collection.name = 'packages'
              AND collection.parent_object_id = card.root_json::jsonb->>'objectId'
              AND (item.object_type = CASE lower(trim(card.os_name))
                  WHEN 'ubuntu' THEN 'OperatingSystem.UNIX.Linux.Debian.UbuntuPackage'
                  WHEN 'debian' THEN 'OperatingSystem.UNIX.Linux.Debian.DebianPackage'
                  WHEN 'almalinux' THEN 'OperatingSystem.UNIX.Linux.Redhat.AlmaLinuxPackage'
                  WHEN 'almalinux os' THEN 'OperatingSystem.UNIX.Linux.Redhat.AlmaLinuxPackage'
                  WHEN 'centos' THEN 'OperatingSystem.UNIX.Linux.Redhat.CentosPackage'
              END OR (lower(trim(card.os_name)) IN ('rocky','rocky linux','rockylinux')
                  AND item.object_type IN ('OperatingSystem.UNIX.Linux.Redhat.RockyLinuxPackage',
                                           'OperatingSystem.UNIX.Linux.Redhat.RockyPackage')))
            GROUP BY collection.path, collection.truncated,
                     collection.reported_count, collection.fetched_count
            ORDER BY collection.path
            LIMIT 1
        ) AS inventory ON TRUE
        WHERE card.asset_id = %s
        """,
        (asset_id,),
    ).fetchone()


def read_windows_inventory(conn: psycopg.Connection[dict[str, Any]], asset_id: str) -> dict[str, Any] | None:
    return conn.execute(r"""
        SELECT c.os_name, c.os_version, c.root_json::jsonb->'data' AS system,
               ARRAY(
                 SELECT DISTINCT kb[1]
                 FROM asset_card_collections x
                 JOIN asset_card_collection_items i ON i.asset_id=x.asset_id AND i.collection_path=x.path
                 CROSS JOIN LATERAL regexp_matches(
                    concat_ws(' ', i.data_json::jsonb->>'updateId', i.data_json::jsonb->>'name', i.data_json::jsonb->>'title',
                              i.data_json::jsonb->>'hotFixId', i.data_json::jsonb->>'kbArticleId',
                              i.data_json::jsonb->>'kb'), 'KB[ -]?([0-9]{6,8})\M', 'gi'
                 ) kb
                 WHERE x.asset_id=c.asset_id AND x.parent_object_id=c.root_json::jsonb->>'objectId'
                   AND lower(x.name) IN ('updates','hotfixes','installedupdates','securityupdates','patches')
                   AND NOT x.truncated AND x.fetched_count=x.reported_count
                   AND NOT COALESCE(i.data_json::jsonb->>'installed','true') IN ('false','0')
               ) AS kbs
        FROM asset_cards c WHERE c.asset_id=%s
    """, (asset_id,)).fetchone()


def coverage_asset_ids(conn: psycopg.Connection[dict[str, Any]]) -> list[str]:
    # Include unsupported systems: their MP VM findings still count in the fleet baseline.
    return [row["asset_id"] for row in conn.execute("SELECT asset_id FROM asset_cards ORDER BY asset_id")]


def read_existing_cves(conn: psycopg.Connection[dict[str, Any]], asset_id: str) -> set[str]:
    rows = conn.execute(
        """
        SELECT DISTINCT UPPER(TRIM(cve_name)) AS cve
        FROM asset_card_vulnerabilities
        WHERE asset_id = %s AND cve_name IS NOT NULL
        """,
        (asset_id,),
    ).fetchall()
    return {row["cve"] for row in rows}


def read_rules(conn: psycopg.Connection[dict[str, Any]], vendor: str, release: str, packages: list[str]) -> list[dict[str, Any]]:
    return conn.execute(
        """
        SELECT passport_id, package_name, default_status, versions
        FROM wazuh_cti_package_rules
        WHERE vendor = %s AND release = %s AND package_name = ANY(%s)
        ORDER BY package_name, passport_id
        """,
        (vendor, release, packages),
    ).fetchall()


def read_circl_rules(
    conn: psycopg.Connection[dict[str, Any]], vendor: str, release: str, packages: list[str],
) -> list[dict[str, Any]]:
    return conn.execute(
        """
        SELECT 'circl:' || rule.cve AS passport_id, rule.package_name,
               item->>'default_status' AS default_status, item->'versions' AS versions,
               item->'architectures' AS architectures
        FROM circl_package_rules AS rule
        JOIN vulnerability_passports AS passport ON passport.internal_id = 'circl:' || rule.cve
        CROSS JOIN LATERAL jsonb_array_elements(rule.rules) AS item
        WHERE rule.vendor = %s AND rule.release = %s AND rule.package_name = ANY(%s)
        ORDER BY rule.package_name, rule.cve
        """,
        (vendor, release, packages),
    ).fetchall()


def read_postgresql_advisories(conn: psycopg.Connection[dict[str, Any]]) -> list[dict[str, Any]]:
    return conn.execute("""
        SELECT c.cve, c.detail->'affected' AS affected, c.detail->'references' AS refs
        FROM circl_vulnerabilities c
        JOIN vulnerability_passports p ON p.internal_id = 'circl:' || c.cve
        WHERE c.detail @> '{"affected":[{"product":"PostgreSQL"}]}'::jsonb
          AND c.detail->>'state'='PUBLISHED'
        ORDER BY c.cve
    """).fetchall()


def read_osv_rules(
    conn: psycopg.Connection[dict[str, Any]], vendor: str, release: str, packages: list[str],
) -> list[dict[str, Any]]:
    source = {"canonical": "osv_ubuntu", "almalinux": "osv_almalinux", "rocky": "osv_rocky",
              "microsoft": "csaf_microsoft"}.get(vendor)
    if not source or not packages:
        return []
    # Keep index probes correlated. A single overlap against the entire inventory
    # can force scans of every package array and every TOASTed CVE document.
    started = perf_counter()
    rows = conn.execute("""
        SELECT 'circl:' || r.cve AS passport_id, i.name AS package_name, r.advisory_id,
               'unaffected' AS default_status, r.versions
        FROM unnest(%s::text[]) i(name)
        CROSS JOIN LATERAL (
            SELECT cve, advisory_id, versions FROM circl_osv_rules
            WHERE source = %s AND release = %s AND packages @> ARRAY[i.name]
            OFFSET 0
        ) r
        CROSS JOIN LATERAL (
            SELECT 1 FROM circl_vulnerabilities c
            JOIN vulnerability_passports p ON p.internal_id = 'circl:' || c.cve
            WHERE c.cve = r.cve AND c.detail->>'state' = 'PUBLISHED'
            LIMIT 1
        ) published
        ORDER BY i.name, r.cve, r.advisory_id
    """, (packages, source, release), prepare=False).fetchall()
    log_event("database", "circl.osv_rules", source=source, packages=len(packages),
              rows=len(rows), duration_ms=round((perf_counter() - started) * 1000, 2))
    return rows


def due_asset_ids(after: str, cutoff: datetime, limit: int) -> list[str]:
    with connection.connect() as conn:
        rows = conn.execute(
            """
            SELECT card.asset_id
            FROM asset_cards AS card
            LEFT JOIN wazuh_asset_assessments AS assessment USING (asset_id)
            WHERE card.asset_id > %s
              AND (lower(trim(card.os_name)) IN ('ubuntu','debian','almalinux','almalinux os','centos',
                                                 'rocky','rocky linux','rockylinux')
                   OR lower(trim(card.os_name)) ~ '^(microsoft )?windows( |$)')
              AND (assessment.inventory_at IS DISTINCT FROM card.last_seen
                   OR assessment.checked_at < %s)
            ORDER BY card.asset_id
            LIMIT %s
            """,
            (after, cutoff, limit),
        ).fetchall()
    return [row["asset_id"] for row in rows]


def claim_due_asset(conn: psycopg.Connection[dict[str, Any]], asset_id: str, cutoff: datetime) -> bool:
    # A worker must not publish findings based on rules from before a batch reset.
    if not locks.try_lock_vulnerability_passport_reads(conn):
        return False
    claim = conn.execute(
        "SELECT pg_try_advisory_xact_lock(hashtextextended(%s, 0)) AS acquired",
        (f"wazuh-asset-assessment:{asset_id}",),
    ).fetchone()
    if claim is None or not claim["acquired"]:
        return False
    return conn.execute(
        """
        SELECT 1
        FROM asset_cards AS card
        LEFT JOIN wazuh_asset_assessments AS assessment USING (asset_id)
        WHERE card.asset_id = %s
          AND (lower(trim(card.os_name)) IN ('ubuntu','debian','almalinux','almalinux os','centos',
                                             'rocky','rocky linux','rockylinux')
               OR lower(trim(card.os_name)) ~ '^(microsoft )?windows( |$)')
          AND (assessment.inventory_at IS DISTINCT FROM card.last_seen
               OR assessment.checked_at < %s)
        FOR SHARE OF card SKIP LOCKED
        """,
        (asset_id, cutoff),
    ).fetchone() is not None


def save_assessment(conn: psycopg.Connection[dict[str, Any]], asset_id: str, result: dict[str, Any]) -> None:
    conn.execute(
        """
        INSERT INTO wazuh_asset_assessments (asset_id, inventory_at, checked_at, result)
        SELECT asset_id, last_seen, clock_timestamp(), %s
        FROM asset_cards
        WHERE asset_id = %s AND last_seen = %s
        ON CONFLICT (asset_id) DO UPDATE
        SET inventory_at = EXCLUDED.inventory_at, checked_at = EXCLUDED.checked_at, result = EXCLUDED.result
        """,
        (Jsonb(result), asset_id, result["inventory_at"]),
    )


def circl_catalogs(conn: psycopg.Connection[dict[str, Any]], sources: list[str]) -> list[dict[str, Any]]:
    """Current checkpoints, independent of the last saved asset assessment."""
    return conn.execute("""
        SELECT feeds.source, greatest(s.snapshot_at, s.synced_at) AS updated_at, s.rules_ready,
               floor(extract(epoch FROM now() - greatest(s.snapshot_at, s.synced_at)) / 3600)::int AS age_hours
        FROM unnest(%s::text[]) AS feeds(source)
        LEFT JOIN (
            SELECT source, snapshot_at, synced_at, NULL::boolean AS rules_ready FROM circl_sync_state
            UNION ALL
            SELECT source, snapshot_at, synced_at, rules_ready FROM circl_osv_state
        ) s USING (source)
        ORDER BY feeds.source
    """, (sources,)).fetchall()


def read_assessment(conn: psycopg.Connection[dict[str, Any]], asset_id: str) -> dict[str, Any] | None:
    return conn.execute(
        """
        SELECT card.os_name, card.os_version, card.last_seen, assessment.checked_at, assessment.result,
               EXISTS (SELECT 1 FROM wazuh_cti_package_rules) AS wazuh_available,
               (EXISTS (SELECT 1 FROM circl_package_rules)
                OR EXISTS (SELECT 1 FROM circl_osv_rules)) AS circl_available
        FROM asset_cards AS card
        LEFT JOIN wazuh_asset_assessments AS assessment
          ON assessment.asset_id = card.asset_id AND assessment.inventory_at = card.last_seen
        WHERE card.asset_id = %s
        """,
        (asset_id,),
    ).fetchone()


def read_passports(conn: psycopg.Connection[dict[str, Any]], passport_ids: list[str]) -> dict[str, dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT internal_id, name, NULLIF(score, '') AS cvss_score
        FROM vulnerability_passports
        WHERE internal_id = ANY(%s)
        """,
        (passport_ids,),
    ).fetchall()
    return {row["internal_id"]: row for row in rows}
