"""Rebuild of asset card to vulnerability passport links after catalog, detail, or trend changes."""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

import psycopg

from ...diagnostics import log_event
from ...persistence import codecs, connection, locks, schema
from .passport_matching import matching_sql
from .passport_preview import decision_sql

_RECONCILE_CHUNK_FINDINGS = 5000


# A full relink handles this many findings per statement.
_RECONCILE_FULL_CHUNK_FINDINGS = 10000


# Above this many changed passports a relink of every asset is the cheaper plan.
_RECONCILE_TARGETED_MAX_PASSPORTS = 20000


def _passport_link_scopes(
    conn: psycopg.Connection[dict[str, Any]],
    passport_ids: list[str] | None,
    asset_id: str | None,
) -> list[tuple[str, tuple[Any, ...]]]:
    """Finding scopes (SQL condition, parameters) to relink, each a bounded statement.

    One statement over every finding of every asset exceeds statement_timeout on
    a large catalog, which rolled back the whole passport save with it.
    """

    if asset_id is not None:
        return [("finding.asset_id = %s", (asset_id,))]
    if passport_ids is None:
        # Chunk by finding id, not by asset: an asset can own any number of
        # findings, so a fixed asset count gave statements of unbounded size.
        starts = [
            row["id"]
            for row in conn.execute(
                """
                SELECT id FROM (
                    SELECT id, ROW_NUMBER() OVER (ORDER BY id) AS position
                    FROM asset_card_vulnerabilities
                ) AS ordered
                WHERE (position - 1) %% %s = 0
                ORDER BY id
                """,
                (_RECONCILE_FULL_CHUNK_FINDINGS,),
            ).fetchall()
        ]
        scopes: list[tuple[str, tuple[Any, ...]]] = [
            ("finding.id >= %s AND finding.id < %s", (low, high))
            for low, high in zip(starts, starts[1:], strict=False)
        ]
        if starts:
            scopes.append(("finding.id >= %s", (starts[-1],)))
        return scopes
    if not passport_ids:
        return []
    # Include external keys and non-CVE findings, even before a first link
    # exists. Do not make a change to an unrelated passport refresh all cards.
    finding_ids = [
        row["id"]
        for row in conn.execute(
            """
            WITH changed AS MATERIALIZED (
                SELECT internal_id, external_id, name FROM vulnerability_passports
                WHERE internal_id=ANY(%s)
            )
            SELECT finding.id
            FROM asset_card_vulnerabilities AS finding
            WHERE finding.vulnerability_id = ANY(%s)
            UNION
            SELECT finding.id
            FROM vulnerability_passport_cves AS passport_cve
            JOIN asset_card_vulnerabilities AS finding
              ON UPPER(TRIM(finding.cve_name)) = passport_cve.cve_name
            WHERE passport_cve.passport_internal_id = ANY(%s)
            UNION
            SELECT link.asset_vulnerability_id
            FROM asset_card_vulnerability_passports AS link
            WHERE link.passport_internal_id = ANY(%s)
            UNION
            SELECT f.id FROM changed p JOIN asset_card_vulnerabilities f
                ON f.vulnerability_json::jsonb->>'vulnerability_kb'=p.external_id
            WHERE p.external_id IS NOT NULL AND f.vulnerability_json::jsonb ? 'vulnerability_kb'
            UNION
            SELECT f.id FROM asset_card_vulnerabilities f
            WHERE nullif(trim(f.cve_name),'') IS NULL AND (
                f.name IN (SELECT name FROM changed WHERE name ~* '^(уязвимость в |vulnerability in )')
                OR (f.name ~* 'BDU' AND substring(upper(f.name) FROM 'BDU[_: -]([0-9]{4}-[0-9]+)') IN (
                    SELECT substring(upper(external_id) FROM 'BDU[_: -]([0-9]{4}-[0-9]+)') FROM changed
                    UNION SELECT substring(upper(name) FROM 'BDU[_: -]([0-9]{4}-[0-9]+)') FROM changed
                ))
                OR (f.name ~* '(неподдерживаемая версия|конец поддержки|end.of.(life|support)|unsupported version|eol|eos)'
                    AND EXISTS (SELECT FROM changed WHERE external_id LIKE 'EolEos.%%'))
            )
            ORDER BY 1
            """,
            (passport_ids, passport_ids, passport_ids, passport_ids),
        ).fetchall()
    ]
    return [
        ("finding.id = ANY(%s)", (finding_ids[offset : offset + _RECONCILE_CHUNK_FINDINGS],))
        for offset in range(0, len(finding_ids), _RECONCILE_CHUNK_FINDINGS)
    ]


def reconcile_asset_card_vulnerability_passport_links(
    conn: psycopg.Connection[dict[str, Any]],
    passport_ids: list[str] | None,
    linked_at: str,
    asset_id: str | None = None,
    progress: Callable[[int, int], None] | None = None,
) -> int:
    """Choose one best passport per finding using vulnerability and host OS context.

    ``passport_ids`` limits the relink to findings those passports can affect;
    ``None`` relinks every finding, one bounded chunk of assets at a time.
    ``progress(done_chunks, total_chunks)`` is called after each chunk.
    """

    locks._lock_vulnerability_passport_writes(conn)
    return _reconcile_locked(conn, passport_ids, linked_at, asset_id, progress)


def _maintenance_lock(conn: psycopg.Connection[dict[str, Any]]) -> bool:
    conn.execute("SET LOCAL jit=off")
    guard = conn.execute(
        "SELECT pg_try_advisory_xact_lock(hashtextextended('mpvm.passport.link.repair', 0)) AS acquired"
    ).fetchone()
    return bool(guard and guard["acquired"] and locks.try_lock_vulnerability_passport_reads(conn))


def review_existing_links(after_id: int, *, replace: bool = False, limit: int = 5000) -> dict[str, int] | None:
    """Audit by default. Optional corrections only replace unambiguous winners.

    Never delete a link during background maintenance. A review without a
    trustworthy winner needs a separate decision. Skip busy cards until the
    next pass, re-reading findings under their parent locks before any write.
    """
    with connection.connect() as conn:
        if not replace:
            conn.execute("SET TRANSACTION READ ONLY")
        if not _maintenance_lock(conn):
            return None
        page = conn.execute("""
            SELECT l.asset_vulnerability_id AS id, f.asset_id
            FROM asset_card_vulnerability_passports l
            JOIN asset_card_vulnerabilities f ON f.id=l.asset_vulnerability_id
            WHERE l.asset_vulnerability_id > %s
            ORDER BY l.asset_vulnerability_id LIMIT %s
        """, (after_id, limit)).fetchall()
        if not page:
            return {"after_id": after_id, "checked": 0, "replace": 0, "review": 0, "updated": 0, "skipped": 0}
        params: list[Any] = [after_id, page[-1]["id"]]
        scope = "finding.id > %s AND finding.id <= %s"
        changed = "SELECT 0 AS n"
        if replace:
            cards = conn.execute("""
                SELECT asset_id FROM asset_cards WHERE asset_id = ANY(%s)
                ORDER BY asset_id FOR SHARE SKIP LOCKED
            """, (sorted({row["asset_id"] for row in page}),)).fetchall()
            if not cards:
                return {"after_id": page[-1]["id"], "checked": 0, "replace": 0, "review": 0,
                        "updated": 0, "skipped": len(page)}
            scope += " AND finding.asset_id = ANY(%s)"
            params.extend(([row["asset_id"] for row in cards], codecs.now_utc()))
            changed = """
                UPDATE asset_card_vulnerability_passports l SET
                    passport_internal_id=d.proposed, match_method=d.match_method,
                    match_confidence=d.match_confidence, version_status=d.version_status, inferred_cve=d.inferred_cve,
                    linked_at=%s, link_revision=nextval('passport_link_revision')
                FROM decisions d
                WHERE d.finding_id=l.asset_vulnerability_id AND l.passport_internal_id=d.previous
                  AND d.action IN ('keep','replace')
                  AND (l.passport_internal_id,l.match_method,l.match_confidence,l.version_status,l.inferred_cve)
                      IS DISTINCT FROM (d.proposed,d.match_method,d.match_confidence,d.version_status,d.inferred_cve)
                RETURNING 1 AS n
            """
        scope += " AND EXISTS (SELECT FROM asset_card_vulnerability_passports l WHERE l.asset_vulnerability_id=finding.id)"
        stats = conn.execute(
            decision_sql(scope) + f"""
            , changed AS ({changed})
            SELECT count(*) AS checked, count(*) FILTER(WHERE action='replace') AS replace,
                   count(*) FILTER(WHERE action='review') AS review,
                   (SELECT coalesce(sum(n),0) FROM changed) AS updated
            FROM decisions
            """, params, prepare=False,
        ).fetchone()
        assert stats is not None
        return {**stats, "after_id": page[-1]["id"], "skipped": len(page) - stats["checked"]}


def repair_missing_links(after_id: int, limit: int = 5000) -> tuple[int, int, int] | None:
    """Return cursor, gaps inspected and links inserted, or None when busy.

    Startup owns schema initialization. Each call commits a bounded batch,
    so a restart can rediscover unfinished work directly from missing rows.
    """
    with connection.connect() as conn:
        if not _maintenance_lock(conn):
            return None
        gaps = conn.execute("""
            SELECT f.id, f.asset_id FROM asset_card_vulnerabilities f
            WHERE f.id > %s AND NOT EXISTS (
                SELECT FROM asset_card_vulnerability_passports l WHERE l.asset_vulnerability_id = f.id
            )
            ORDER BY f.id LIMIT %s
        """, (after_id, limit)).fetchall()
        if not gaps:
            return after_id, 0, 0

        # Card writers take the same catalog lock followed by a card row lock.
        # Re-read candidates after locking, since the card may have changed.
        cards = conn.execute("""
            SELECT asset_id FROM asset_cards WHERE asset_id = ANY(%s)
            ORDER BY asset_id FOR SHARE SKIP LOCKED
        """, (sorted({row["asset_id"] for row in gaps}),)).fetchall()
        if not cards:
            return gaps[-1]["id"], len(gaps), 0
        scope = """
            finding.id = ANY(%s) AND finding.asset_id = ANY(%s)
            AND NOT EXISTS (SELECT FROM asset_card_vulnerability_passports l
                            WHERE l.asset_vulnerability_id = finding.id)
        """
        inserted = conn.execute(
            matching_sql(scope) + """
            INSERT INTO asset_card_vulnerability_passports
                (asset_vulnerability_id, passport_internal_id, match_method, linked_at, match_confidence, version_status, inferred_cve)
            SELECT finding_id, internal_id, match_method, %s, match_confidence, version_status, inferred_cve FROM winners
            ON CONFLICT (asset_vulnerability_id) DO NOTHING
            """,
            ([row["id"] for row in gaps], [row["asset_id"] for row in cards], codecs.now_utc()),
            prepare=False,
        ).rowcount
        return gaps[-1]["id"], len(gaps), inserted


def _reconcile_locked(
    conn: psycopg.Connection[dict[str, Any]],
    passport_ids: list[str] | None,
    linked_at: str,
    asset_id: str | None,
    progress: Callable[[int, int], None] | None = None,
) -> int:
    """Caller holds either exclusive catalog access or shared access plus the scoped card row."""
    inserted_total = 0
    # Decide scope once for both the matching query and the freshness marker.
    if passport_ids is not None and len(passport_ids) > _RECONCILE_TARGETED_MAX_PASSPORTS:
        passport_ids = None
    complete = asset_id is not None or passport_ids is None
    scopes = _passport_link_scopes(conn, passport_ids, asset_id)
    if scopes:
        # Compiling the candidate graph can cost more than matching a whole card.
        conn.execute("SET LOCAL jit=off")
    for done, (scope_sql, scope_params) in enumerate(scopes, start=1):
        chunk_started = time.perf_counter()
        result = conn.execute(
            f"""
            {matching_sql(scope_sql)}, removed AS (
                -- Do not delete and recreate unchanged winners: that invalidates
                -- the whole dashboard even for a wording-only passport update.
                DELETE FROM asset_card_vulnerability_passports AS link
                USING scoped_finding AS finding
                WHERE link.asset_vulnerability_id = finding.id
                  AND NOT EXISTS (SELECT FROM winners WHERE finding_id = finding.id)
            ), refreshed AS (
                INSERT INTO asset_passport_refresh (asset_id, linked_at)
                SELECT %s::text, %s WHERE %s::text IS NOT NULL AND EXISTS (SELECT FROM winners)
                ON CONFLICT (asset_id) DO UPDATE SET
                    revision = excluded.revision, linked_at = excluded.linked_at
            ), changed AS (
                INSERT INTO asset_card_vulnerability_passports (
                    asset_vulnerability_id, passport_internal_id, match_method, linked_at, link_revision,
                    match_confidence, version_status, inferred_cve
                )
                SELECT w.finding_id, w.internal_id, w.match_method, %s,
                       (SELECT nextval('passport_link_revision')), w.match_confidence, w.version_status, w.inferred_cve
                FROM winners w
                JOIN scoped_finding f ON f.id=w.finding_id
                LEFT JOIN asset_card_vulnerability_passports l ON l.asset_vulnerability_id=w.finding_id
                LEFT JOIN asset_passport_refresh r ON r.asset_id=f.asset_id AND NOT %s
                WHERE (l.passport_internal_id, l.match_method, l.match_confidence, l.version_status, l.inferred_cve)
                    IS DISTINCT FROM (w.internal_id, w.match_method, w.match_confidence, w.version_status, w.inferred_cve)
                   OR (NOT %s AND CASE WHEN r.revision > l.link_revision THEN r.linked_at
                                       ELSE l.linked_at END IS DISTINCT FROM %s)
                ON CONFLICT(asset_vulnerability_id) DO UPDATE SET
                    passport_internal_id = EXCLUDED.passport_internal_id,
                    match_method = EXCLUDED.match_method,
                    match_confidence = EXCLUDED.match_confidence,
                    version_status = EXCLUDED.version_status,
                    inferred_cve = EXCLUDED.inferred_cve,
                    linked_at = EXCLUDED.linked_at,
                    link_revision = EXCLUDED.link_revision
            )
            SELECT count(*) AS matched FROM winners
            """,
            (*scope_params, asset_id, linked_at, asset_id, linked_at, complete, complete, linked_at),
            prepare=False,
        ).fetchone()
        assert result is not None  # SELECT count(*) always returns one row.
        matched = result["matched"]
        inserted_total += matched
        if len(scopes) > 1:
            log_event(
                "passport-link",
                "relink.chunk.completed",
                chunk=done,
                chunks=len(scopes),
                links=matched,
                duration_ms=round((time.perf_counter() - chunk_started) * 1000),
            )
        if progress:
            progress(done, len(scopes))
    # A full catalog pass can split an asset across chunks. Publish its
    # markers only after all chunks, still under the exclusive catalog lock.
    if asset_id is None and complete and inserted_total:
        conn.execute("""
            INSERT INTO asset_passport_refresh (asset_id, linked_at)
            SELECT asset_id, %s FROM asset_cards
            ON CONFLICT (asset_id) DO UPDATE SET
                revision = excluded.revision, linked_at = excluded.linked_at
        """, (linked_at,))
    return inserted_total


def list_asset_card_links_for_vulnerability_passport(passport_id: str) -> list[dict[str, Any]]:
    schema.init_db()
    with connection.connect() as conn:
        rows = conn.execute(
            """
            SELECT
                card.asset_id,
                card.display_name,
                card.ip_address,
                card.fqdn,
                link.cve_name,
                link.vulnerability_name,
                link.vulnerability_instance_id,
                link.match_method,
                link.linked_at, evidence.match_confidence, evidence.version_status, evidence.inferred_cve
            FROM effective_passport_links AS link
            JOIN asset_card_vulnerability_passports evidence USING(asset_vulnerability_id)
            JOIN asset_cards AS card ON card.asset_id = link.asset_id
            WHERE link.passport_internal_id = %s
            ORDER BY card.display_name NULLS LAST, card.asset_id, link.cve_name NULLS LAST
            """,
            (passport_id,),
        ).fetchall()
    return [dict(row) for row in rows]
