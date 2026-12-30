"""Repository for asset card rows: upserts, quality, history, reads, deletion, and decoding."""

from __future__ import annotations

import json
import time
from contextlib import nullcontext
from datetime import UTC, datetime
from threading import Event
from typing import Any

from psycopg import Connection
from psycopg.errors import DeadlockDetected

from ...diagnostics import log_event
from ...persistence import codecs, connection, locks, schema
from ...persistence.codecs import clean_value, first_non_empty, json_loads
from ...persistence.sql import validated_sort_sql
from ..jobs import inventory_updated
from ..scan_tasks.postprocess import assert_owner
from ..search_patterns import contains_literal
from . import guard
from .inventory import build_asset_card_software_inventory_rows, replace_asset_card_software_inventory
from .queries import canonical_asset_card_id
from .save_state import INVENTORY_VERSION, SECTIONS, SaveState, signature
from .search_index import build_asset_card_search_rows, replace_asset_card_search_index, update_search_identity
from .vulnerabilities import ASSET_CARD_BASE_COLUMNS, load_asset_card_structure, load_asset_card_vulnerabilities


def asset_card_exists(asset_id: str) -> bool:
    schema.init_db()
    with connection.connect() as conn:
        row = conn.execute("SELECT 1 FROM asset_cards WHERE asset_id = %s", (asset_id,)).fetchone()
    return row is not None


def saved_card_stats_for_removal(asset_ids: list[str]) -> dict[str, dict[str, Any]]:
    """Read the saved proof in one batch, excluding superseded or unfinished builds."""
    with connection.connect() as conn:
        rows = conn.execute(
            """
            SELECT c.asset_id, c.stats_json FROM asset_cards c
            WHERE c.asset_id = ANY(%s::text[])
              AND NOT EXISTS (
                  SELECT FROM external_operations e
                  WHERE e.asset_ids @> ARRAY[c.asset_id]::text[] AND e.state='completed'
                    AND e.created_at >= c.last_seen::timestamptz
              )
              AND NOT EXISTS (
                  SELECT FROM asset_card_build_jobs j WHERE j.asset_id = c.asset_id
                  -- Jobs store whole seconds. A different job in the same
                  -- second may be a failed refresh after this snapshot.
                  AND ((j.created_at::timestamptz >= date_trunc('second', c.last_seen::timestamptz)
                        AND j.job_id IS DISTINCT FROM (c.stats_json::jsonb->>'build_job_id'))
                       OR j.status IN ('queued', 'running', 'cancelling')
                       OR (j.job_id = c.stats_json::jsonb->>'build_job_id'
                           AND (j.status <> 'completed' OR j.cancel_requested OR j.warning_count > 0)))
              )
            """,
            (asset_ids,),
        ).fetchall()
    return {row["asset_id"]: json_loads(row["stats_json"], {}) for row in rows}


def upsert_asset_card(card: dict[str, Any], *, cancel_event: Event | None = None) -> dict[str, Any] | None:
    schema.init_db()
    # Separate merge statements can encounter shared selectors in opposite
    # orders. The entire unit of work, including history, rolls back together.
    for attempt in range(3):
        try:
            saved = _save_card(card, cancel_event)
            break
        except DeadlockDetected:
            if attempt == 2:
                raise
    if saved is None:
        return None
    row, asset_id, save_duration_ms = saved
    result = decode_asset_card_summary(dict(row)) if row else None
    log_event(
        "database",
        "db.write.completed",
        asset_id=asset_id,
        operation="upsert_asset_card",
        duration_ms=save_duration_ms,
        stages_ms=(card.get("stats") or {}).get("save_stages_ms", {}),
        section_decisions=(card.get("stats") or {}).get("section_decisions", {}),
        finding_changes=(card.get("stats") or {}).get("finding_changes", {}),
        table_row_changes=(card.get("stats") or {}).get("table_row_changes", {}),
        node_count=len(card.get("nodes") or []),
        collection_count=len(card.get("collections") or []),
        table_row_count=len(card.get("table_rows") or []),
    )
    return result


def _save_card(card: dict[str, Any], cancel_event: Event | None) -> tuple[dict[str, Any] | None, str, float] | None:
    root = card.get("root")
    if not isinstance(root, dict):
        root = {}
    data = root.get("data")
    if not isinstance(data, dict):
        data = {}
    remote_asset_id = clean_value(first_non_empty(card.get("asset_id"), root.get("objectId")))
    if not remote_asset_id:
        return None

    fqdn = clean_value(data.get("fqdn"))
    hostname = clean_value(data.get("hostname"))
    ip_address = clean_value(data.get("ipAddress"))
    # A partial first snapshot is useful for diagnostics, but must never
    # replace an archived card, including a card rebound to a canonical id.
    stats = card.get("stats") or {}
    incomplete = stats.get("complete") is False or bool(stats.get("warnings"))
    if stats.get("remote_asset_id") and stats["remote_asset_id"] != remote_asset_id:
        return None

    with connection.connect() as conn:
        waiting = time.perf_counter()
        if cancel_event is None:
            conn.execute("SELECT pg_advisory_xact_lock(1297106512, 1)")
        else:
            while not cancel_event.is_set():
                locked = conn.execute("SELECT pg_try_advisory_xact_lock(1297106512, 1) AS ok").fetchone()
                if locked and locked["ok"]:
                    break
                cancel_event.wait(0.25)
            if cancel_event.is_set():
                raise guard.SaveCancelled()
        write_started = time.perf_counter()
        if isinstance(card.setdefault("stats", {}), dict):
            card["stats"]["save_wait_ms"] = round((write_started - waiting) * 1000, 2)
        state = SaveState(remote_asset_id)
        locks._lock_vulnerability_passport_writes(conn, shared=True)
        asset_id = canonical_asset_card_id(
            conn,
            remote_asset_id=remote_asset_id,
            fqdn=fqdn,
            hostname=hostname,
            ip_address=ip_address,
        )
        guard.ensure_writable(conn, [remote_asset_id, asset_id])
        state.asset_id = asset_id
        state.load(conn)
        state.inputs(card, root, data)
        state.mark("check_inputs")
        state.verify_reuse(conn, card)
        current = datetime.now(UTC).isoformat(timespec="microseconds")
        documents = state.documents
        dirty = set(documents)
        row = conn.execute(
            """
            INSERT INTO asset_cards (
                asset_id, display_name, asset_type, fqdn, hostname, ip_address,
                os_name, os_version, vulnerability_level, token_timestamp, asset_token,
                root_json, metadata_json, nodes_json, collections_json, table_rows_json,
                vulnerabilities_json, stats_json, raw_card_json, first_seen, last_seen, software_inventory_updated_at
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT(asset_id) DO UPDATE SET
                display_name = EXCLUDED.display_name,
                asset_type = EXCLUDED.asset_type,
                fqdn = EXCLUDED.fqdn,
                hostname = EXCLUDED.hostname,
                ip_address = EXCLUDED.ip_address,
                os_name = EXCLUDED.os_name,
                os_version = EXCLUDED.os_version,
                vulnerability_level = EXCLUDED.vulnerability_level,
                token_timestamp = EXCLUDED.token_timestamp,
                asset_token = EXCLUDED.asset_token,
                -- Reuse external TOAST pointers for unchanged documents.
                root_json = CASE WHEN asset_cards.root_json = EXCLUDED.root_json
                    THEN asset_cards.root_json ELSE EXCLUDED.root_json END,
                metadata_json = CASE WHEN asset_cards.metadata_json = EXCLUDED.metadata_json
                    THEN asset_cards.metadata_json ELSE EXCLUDED.metadata_json END,
                nodes_json = CASE WHEN %s OR asset_cards.nodes_json = EXCLUDED.nodes_json
                    THEN asset_cards.nodes_json ELSE EXCLUDED.nodes_json END,
                collections_json = CASE WHEN %s OR asset_cards.collections_json = EXCLUDED.collections_json
                    THEN asset_cards.collections_json ELSE EXCLUDED.collections_json END,
                table_rows_json = CASE WHEN %s OR asset_cards.table_rows_json = EXCLUDED.table_rows_json
                    THEN asset_cards.table_rows_json ELSE EXCLUDED.table_rows_json END,
                vulnerabilities_json = CASE WHEN %s OR asset_cards.vulnerabilities_json = EXCLUDED.vulnerabilities_json
                    THEN asset_cards.vulnerabilities_json ELSE EXCLUDED.vulnerabilities_json END,
                software_inventory_updated_at = EXCLUDED.software_inventory_updated_at,
                stats_json = EXCLUDED.stats_json,
                raw_card_json = EXCLUDED.raw_card_json,
                last_seen = EXCLUDED.last_seen
            WHERE NOT %s
            RETURNING
                id, asset_id, display_name, asset_type, fqdn, hostname, ip_address,
                os_name, os_version, vulnerability_level, token_timestamp,
                stats_json, first_seen, last_seen
            """,
            (
                asset_id,
                clean_value(first_non_empty(card.get("display_name"), root.get("displayName"))),
                clean_value(first_non_empty(card.get("asset_type"), root.get("type"))),
                fqdn,
                hostname,
                ip_address,
                clean_value(data.get("osName")),
                clean_value(data.get("osVersion")),
                clean_value(first_non_empty(card.get("vulnerability_level"), root.get("vulnerabilityLevel"))),
                card.get("timeline_timestamp"),
                clean_value(card.get("timeline_token")),
                json.dumps(root, ensure_ascii=False),
                json.dumps(card.get("metadata") or {}, ensure_ascii=False),
                documents["nodes"] if "nodes" in dirty else "[]",
                documents["collections"] if "collections" in dirty else "[]",
                documents["table_rows"] if "table_rows" in dirty else "[]",
                documents["vulnerabilities"] if "vulnerabilities" in dirty else "{}",
                json.dumps(card.get("stats") or {}, ensure_ascii=False),
                "{}",
                current,
                current,
                current,
                *(key not in dirty for key in SECTIONS),
                incomplete,
            ),
        ).fetchone()
        if row is None:
            return None
        from .cache import replace_asset_card_cache

        state.mark("parent")
        replace_asset_card_cache(conn, asset_id, card, current, dirty=dirty, state=state)
        projections = ("inventory", "search_body", "search_id", "single_search_id")
        if state.changed("search") or any(key not in state.previous for key in projections):
            fields = build_asset_card_search_rows(card)
            action = state.search_action(fields)
            state.mark("build_search")
            if action == "full":
                replace_asset_card_search_index(conn, asset_id, card, current, fields, state.mark)
                state.mark("write_search")
                state.reasons.setdefault("search", state.initial_reason if "search" not in state.previous
                                         else "search_fields_changed")
            elif action == "identity":
                identity = next(field[4] for field in fields if field[1] == "asset.assetId")
                assert identity is not None
                update_search_identity(conn, asset_id, identity, current)
                state.mark("write_search_identity")
                state.reasons["search"] = "remote_id_only"
            if action != "reuse":
                state.written.add("search")
            if state.changed("search_body") or "inventory" not in state.previous:
                # The inventory writer always substitutes the canonical ID.
                software = build_asset_card_software_inventory_rows({**card, "asset_id": asset_id}, fields)
                state.current["inventory"] = signature((INVENTORY_VERSION, software))
                state.mark("project_inventory")
                if state.changed("inventory"):
                    replace_asset_card_software_inventory(
                        conn, asset_id, card, current, mark_updated=False, prepared=software,
                    )
                    state.written.add("inventory")
                    state.reasons.setdefault("inventory", state.initial_reason if "inventory" not in state.previous
                                             else "software_changed")
                    state.mark("software")
        for key in projections:
            if key not in state.current:
                state.current[key] = state.previous[key]
        for key in ("search", "inventory"):
            state.reasons.setdefault(key, "reused")

        # Both CTI assessment and remediation consume this outbox event.
        # An unchanged CTI inventory can reuse only a previously current result.
        if not state.changed("assessment") and (card.get("stats") or {}).get("complete") is True:
            state.carry_assessment(conn, current)
        if any(state.changed(key) for key in ("inventory", "assessment", "vulnerabilities", "links")):
            inventory_updated(conn, asset_id)
        state.save(conn, current)
        state.mark("publish")
        save_duration_ms = round((time.perf_counter() - write_started) * 1000, 2)
        skip = {"nodes", "collections", "table_rows", "search", "inventory"} - state.written
        stats = card.setdefault("stats", {})
        if isinstance(stats, dict):
            stats["skipped_sections"] = sorted(skip)
            stats["section_decisions"] = state.reasons
            stats["finding_changes"] = state.finding_counts
            stats["table_row_changes"] = state.row_changes
            stats["save_duration_ms"] = save_duration_ms
            stats["save_stages_ms"] = state.stages
            row["stats_json"] = json.dumps(stats, ensure_ascii=False)
            conn.execute(
                "UPDATE asset_cards SET stats_json = %s WHERE asset_id = %s",
                (row["stats_json"], asset_id),
            )
        record_asset_card_history(decode_asset_card_summary(dict(row)), card, transaction=conn)
        # Check at commit so a long inventory build cannot overwrite a newer scan.
        if cancel_event is not None and cancel_event.is_set():
            raise guard.SaveCancelled()
        guard.verify()
        assert_owner(conn)
    return row, asset_id, save_duration_ms


def asset_card_quality(card: dict[str, Any]) -> dict[str, Any]:
    stats = card.get("stats")
    if not isinstance(stats, dict):
        stats = {}
    warnings = stats.get("warnings")
    if not isinstance(warnings, list):
        warnings = []
    http = stats.get("http")
    if not isinstance(http, dict):
        http = {}
    errors = int(http.get("errors") or 0)
    score = max(0, 100 - min(70, len(warnings) * 5) - min(30, errors * 10))
    return {"score": score, "status": "good" if score >= 90 else "warning" if score >= 60 else "poor", "warning_count": len(warnings), "http_error_count": errors}


def record_asset_card_history(
    summary: dict[str, Any], card: dict[str, Any], *, transaction: Connection[dict[str, Any]] | None = None,
) -> None:
    asset_id = str(summary.get("asset_id") or "")
    if not asset_id:
        return
    compact = {k: summary.get(k) for k in ("display_name", "asset_type", "fqdn", "hostname", "ip_address", "os_name", "os_version", "vulnerability_level")}
    compact.update({k: len(card.get(k) or []) for k in ("nodes", "collections", "table_rows")})
    quality = asset_card_quality(card)
    with (nullcontext(transaction) if transaction is not None else connection.connect()) as conn:
        previous = conn.execute("SELECT summary_json FROM asset_card_history WHERE asset_id=%s ORDER BY captured_at DESC,id DESC LIMIT 1", (asset_id,)).fetchone()
        before = json_loads(previous["summary_json"], {}) if previous else {}
        changes = [{"field": k, "before": before.get(k), "after": v} for k, v in compact.items() if k in before and before.get(k) != v]
        conn.execute("INSERT INTO asset_card_history (asset_id,captured_at,quality_json,changes_json,summary_json) VALUES (%s,%s,%s,%s,%s)", (asset_id, summary.get("last_seen") or codecs.now_utc(), json.dumps(quality), json.dumps(changes, ensure_ascii=False), json.dumps(compact, ensure_ascii=False)))
    log_event("database", "asset_card.history_recorded", asset_id=asset_id, quality=quality, change_count=len(changes))


def get_asset_card_history(asset_id: str, limit: int = 20) -> list[dict[str, Any]]:
    with connection.connect() as conn:
        rows = conn.execute("SELECT captured_at,quality_json,changes_json,summary_json FROM asset_card_history WHERE asset_id=%s ORDER BY captured_at DESC LIMIT %s", (asset_id, max(1, min(limit, 100)))).fetchall()
    return [{"captured_at": r["captured_at"], "quality": json_loads(r["quality_json"], {}), "changes": json_loads(r["changes_json"], []), "summary": json_loads(r["summary_json"], {})} for r in rows]


def delete_asset_card(asset_id: str) -> bool:
    schema.init_db()
    with connection.connect() as conn:
        locks._lock_vulnerability_passport_writes(conn, shared=True)
        guard.ensure_writable(conn, [asset_id])
        row = conn.execute(
            "DELETE FROM asset_cards WHERE asset_id = %s RETURNING asset_id",
            (asset_id,),
        ).fetchone()
    return row is not None


def is_asset_card_cache_empty(cache: dict[str, Any] | None) -> bool:
    if not isinstance(cache, dict):
        return True
    return not any(cache.get(key) for key in ("nodes", "collections", "table_rows"))


def list_asset_cards(
    *,
    q: str | None = None,
    limit: int = 100,
    offset: int = 0,
    sort_by: str | None = None,
    sort_dir: str | None = None,
) -> dict[str, Any]:
    schema.init_db()
    filters: list[str] = []
    params: list[Any] = []
    if q:
        like = contains_literal(q)
        filters.append(
            """
            (
                asset_id ILIKE %s OR display_name ILIKE %s OR asset_type ILIKE %s OR
                fqdn ILIKE %s OR hostname ILIKE %s OR ip_address ILIKE %s OR
                os_name ILIKE %s OR os_version ILIKE %s
            )
            """
        )
        params.extend([like, like, like, like, like, like, like, like])
    where = "WHERE " + " AND ".join(filters) if filters else ""
    limit = max(1, min(limit, 50000))
    offset = max(0, offset)
    sort_expression, direction = validated_sort_sql(
        sort_by,
        sort_dir,
        {"display_name": "LOWER(display_name)", "ip_address": "LOWER(ip_address)", "fqdn": "LOWER(fqdn)", "os_name": "LOWER(os_name)", "asset_type": "LOWER(asset_type)", "vulnerability_level": "LOWER(vulnerability_level)", "last_seen": "last_seen"},
        default="last_seen",
    )
    if sort_by is None:
        direction = "DESC"

    with connection.connect() as conn:
        total_row = conn.execute(f"SELECT COUNT(*) AS count FROM asset_cards {where}", params).fetchone()
        assert total_row is not None
        rows = conn.execute(
            f"""
            SELECT
                id, asset_id, display_name, asset_type, fqdn, hostname, ip_address,
                os_name, os_version, vulnerability_level, token_timestamp,
                stats_json, first_seen, last_seen
            FROM asset_cards
            {where}
            ORDER BY {sort_expression} {direction} NULLS LAST, asset_id ASC
            LIMIT %s OFFSET %s
            """,
            [*params, limit, offset],
        ).fetchall()
    return {
        "total": int(total_row["count"] or 0),
        "rows": [decode_asset_card_summary(dict(row)) for row in rows],
        "limit": limit,
        "offset": offset,
    }


def get_asset_card(asset_id: str) -> dict[str, Any] | None:
    schema.init_db()
    from .cache import load_asset_card_cache, replace_asset_card_cache

    with connection.connect() as conn:
        row = conn.execute("SELECT * FROM asset_cards WHERE asset_id = %s", (asset_id,)).fetchone()
        cache = load_asset_card_cache(conn, asset_id) if row else None
        if row and is_asset_card_cache_empty(cache):
            legacy_card = decode_asset_card(dict(row))
            replace_asset_card_cache(conn, asset_id, legacy_card, codecs.now_utc())
            cache = load_asset_card_cache(conn, asset_id)
    card = decode_asset_card(dict(row), cache=cache) if row else None
    if card:
        card["loaded_sections"] = ["summary", "configuration", "vulnerabilities"]
    return card


def get_asset_card_section(asset_id: str, section: str) -> dict[str, Any] | None:
    schema.init_db()
    with connection.connect() as conn:
        row = conn.execute(
            f"SELECT {ASSET_CARD_BASE_COLUMNS} FROM asset_cards WHERE asset_id = %s",
            (asset_id,),
        ).fetchone()
        if not row:
            return None
        cache: dict[str, Any] = {}
        loaded_sections = ["summary"]
        if section == "configuration":
            cache.update(load_asset_card_structure(conn, asset_id))
            cache["vulnerabilities"] = {}
            loaded_sections.append("configuration")
        elif section == "vulnerabilities":
            cache["vulnerabilities"] = load_asset_card_vulnerabilities(conn, asset_id)
            loaded_sections.append("vulnerabilities")
    card = decode_asset_card(dict(row), cache=cache)
    if section == "summary":
        for key in ("metadata", "nodes", "collections", "table_rows", "vulnerabilities"):
            card.pop(key, None)
    elif section == "configuration":
        card.pop("vulnerabilities", None)
    elif section == "vulnerabilities":
        for key in ("metadata", "nodes", "collections", "table_rows"):
            card.pop(key, None)
    card["loaded_sections"] = loaded_sections
    return card


def get_asset_card_summary(asset_id: str) -> dict[str, Any] | None:
    return get_asset_card_section(asset_id, "summary")


def decode_asset_card(row: dict[str, Any], cache: dict[str, Any] | None = None) -> dict[str, Any]:
    root = json_loads(row.get("root_json"), {})
    metadata = json_loads(row.get("metadata_json"), {})
    cached_nodes = cache.get("nodes") if isinstance(cache, dict) else None
    cached_collections = cache.get("collections") if isinstance(cache, dict) else None
    cached_table_rows = cache.get("table_rows") if isinstance(cache, dict) else None
    cached_vulnerabilities = cache.get("vulnerabilities") if isinstance(cache, dict) else None
    nodes = cached_nodes if cached_nodes else json_loads(row.get("nodes_json"), [])
    collections = cached_collections if cached_collections else json_loads(row.get("collections_json"), [])
    table_rows = cached_table_rows if cached_table_rows else json_loads(row.get("table_rows_json"), [])
    vulnerabilities = cached_vulnerabilities if isinstance(cached_vulnerabilities, dict) else json_loads(row.get("vulnerabilities_json"), {})
    stats = json_loads(row.get("stats_json"), {})
    return {
        "id": row.get("id"),
        "asset_id": row.get("asset_id"),
        "display_name": row.get("display_name"),
        "asset_type": row.get("asset_type"),
        "fqdn": row.get("fqdn"),
        "hostname": row.get("hostname"),
        "ip_address": row.get("ip_address"),
        "os_name": row.get("os_name"),
        "os_version": row.get("os_version"),
        "vulnerability_level": row.get("vulnerability_level"),
        "token_timestamp": row.get("token_timestamp"),
        "root": root if isinstance(root, dict) else {},
        "metadata": metadata if isinstance(metadata, dict) else {},
        "nodes": strip_asset_card_raw(nodes) if isinstance(nodes, list) else [],
        "collections": strip_asset_card_raw(collections) if isinstance(collections, list) else [],
        "table_rows": strip_asset_card_raw(table_rows) if isinstance(table_rows, list) else [],
        "vulnerabilities": strip_asset_card_raw(vulnerabilities) if isinstance(vulnerabilities, dict) else {},
        "stats": stats if isinstance(stats, dict) else {},
        "first_seen": row.get("first_seen"),
        "last_seen": row.get("last_seen"),
    }


RAW_KEYS = frozenset({"raw", "raw_card", "raw_record", "raw_detail", "raw_value"})


def strip_asset_card_raw(value: Any) -> Any:
    if isinstance(value, list):
        return [strip_asset_card_raw(item) for item in value]
    if isinstance(value, dict):
        return {
            key: strip_asset_card_raw(item)
            for key, item in value.items()
            if key not in RAW_KEYS
        }
    return value


def decode_asset_card_summary(row: dict[str, Any]) -> dict[str, Any]:
    stats = json_loads(row.get("stats_json"), {})
    return {
        "id": row.get("id"),
        "asset_id": row.get("asset_id"),
        "display_name": row.get("display_name"),
        "asset_type": row.get("asset_type"),
        "fqdn": row.get("fqdn"),
        "hostname": row.get("hostname"),
        "ip_address": row.get("ip_address"),
        "os_name": row.get("os_name"),
        "os_version": row.get("os_version"),
        "vulnerability_level": row.get("vulnerability_level"),
        "token_timestamp": row.get("token_timestamp"),
        "stats": stats if isinstance(stats, dict) else {},
        "first_seen": row.get("first_seen"),
        "last_seen": row.get("last_seen"),
    }
