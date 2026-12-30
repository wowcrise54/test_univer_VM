"""Repository for asset card JSON cache: replacement, hydration of legacy caches, coverage metrics, and backfill batches."""

from __future__ import annotations

import json
from typing import Any

import psycopg

from ...diagnostics import log_event
from ...persistence import codecs, connection, locks, schema
from ...persistence.codecs import clean_value, json_loads, safe_decimal, safe_int
from ...persistence.sql import copy_rows
from .passport_links import _reconcile_locked
from .save_state import SaveState


def _merge_structure(
    cur: psycopg.Cursor[Any], asset_id: str, table: str, columns: tuple[str, ...], rows: list[tuple[Any, ...]],
    *, row_changes: dict[str, int] | None = None,
) -> None:
    """Preserve unchanged paths. Table rows use their position because paths can repeat."""
    key = {
        "asset_card_nodes": "path",
        "asset_card_collections": "path",
        "asset_card_collection_items": "item_path",
        "asset_card_table_rows": "row_order",
        "asset_card_software_inventory": "entity_path",
    }[table]
    if not rows:
        cur.execute(f"DELETE FROM {table} WHERE asset_id = %s", (asset_id,))
        if row_changes is not None:
            row_changes.update(removed=cur.rowcount, inserted=0, updated=0)
        return
    stage = f"incoming_{table}"
    # Keep only the schema between pool checkouts. TRUNCATE also isolates
    # consecutive replacements within the same transaction.
    cur.execute(f"CREATE TEMP TABLE IF NOT EXISTS {stage} ON COMMIT DELETE ROWS AS SELECT * FROM {table} WITH NO DATA")
    cur.execute(f"TRUNCATE pg_temp.{stage}")
    copy_rows(cur, f"pg_temp.{stage}", columns, rows)
    # Autovacuum cannot analyze temp tables. Their size varies between cards.
    cur.execute(f"ANALYZE pg_temp.{stage}")
    names = ", ".join(columns)
    values = [c for c in columns if c not in ("asset_id", key, "updated_at")]
    updates = ", ".join(f"{c} = i.{c}" for c in values)
    old = ", ".join(f"t.{c}" for c in values)
    new = ", ".join(f"i.{c}" for c in values)
    insert = f"INSERT INTO {table} ({names}) SELECT {names} FROM incoming WHERE id IS NULL"
    # Only row_order lacks a uniqueness constraint. Retain the lowest old
    # ID per position, including when hydrating a legacy cache with duplicates.
    previous = f"SELECT {key}, min(id) AS id FROM {table} WHERE asset_id = %s GROUP BY {key}"
    compare = removed = changed = ""
    if row_changes is not None:
        # Carry the flags through UPDATE RETURNING. Joining changed IDs back
        # to a materialized input can cause a full rescan per changed row.
        previous = """
            SELECT DISTINCT ON (row_order) id, row_order, path, parent_object_id,
                   value_text, name, title, value_type, kind, parent_type
            FROM asset_card_table_rows WHERE asset_id = %s ORDER BY row_order, id
        """
        compare = """,
            p.path IS DISTINCT FROM s.path AS path_changed,
            p.parent_object_id IS DISTINCT FROM s.parent_object_id AS parent_changed,
            p.value_text IS DISTINCT FROM s.value_text AS value_changed,
            (p.name,p.title,p.value_type,p.kind,p.parent_type)
                IS DISTINCT FROM (s.name,s.title,s.value_type,s.kind,s.parent_type) AS metadata_changed
        """
        removed = "RETURNING 1"
        changed = "RETURNING i.path_changed, i.parent_changed, i.value_changed, i.metadata_changed"
        insert = f""", added AS ({insert} RETURNING 1)
            SELECT (SELECT count(*) FROM added) AS inserted, (SELECT count(*) FROM removed) AS removed,
                   count(*) AS updated, count(*) FILTER (WHERE path_changed) AS path,
                   count(*) FILTER (WHERE parent_changed) AS parent_id,
                   count(*) FILTER (WHERE value_changed) AS value,
                   count(*) FILTER (WHERE metadata_changed) AS metadata,
                   count(*) FILTER (WHERE NOT (path_changed OR parent_changed OR value_changed OR metadata_changed))
                       AS json_only
            FROM changed"""
    # Resolve incoming IDs once. Keep every scan restricted to this asset.
    cur.execute(f"""
        WITH previous AS MATERIALIZED ({previous}), incoming AS MATERIALIZED (
            SELECT p.id, {", ".join(f"s.{c}" for c in columns)} {compare}
            FROM pg_temp.{stage} s LEFT JOIN previous p USING ({key})
        ), removed AS (
            DELETE FROM {table} t WHERE t.asset_id = %s
            AND NOT EXISTS (SELECT FROM incoming i WHERE i.id = t.id)
            {removed}
        ), changed AS (
            UPDATE {table} t SET {updates}, updated_at = i.updated_at
            FROM incoming i WHERE t.asset_id = %s AND t.id = i.id AND ({old}) IS DISTINCT FROM ({new})
            {changed}
        )
        {insert}
    """, (asset_id, asset_id, asset_id))
    if row_changes is not None:
        counts = cur.fetchone()
        assert counts is not None
        row_changes.update(counts)


def _refresh_references(
    conn: psycopg.Connection[dict[str, Any]], asset_id: str, section: str, stamp: str,
) -> None:
    # The locked parent already contains the new, raw-free documents.
    params = {"asset": asset_id, "stamp": stamp}
    if section == "table_rows":
        conn.execute("""
            UPDATE asset_card_table_rows t SET parent_object_id=r.doc->>'parent_object_id',
                row_json=r.doc::text, updated_at=%(stamp)s
            FROM asset_cards c, json_array_elements(c.table_rows_json::json) WITH ORDINALITY r(doc,pos)
            WHERE c.asset_id=%(asset)s AND t.asset_id=c.asset_id AND t.row_order=r.pos-1
              AND t.parent_object_id IS DISTINCT FROM r.doc->>'parent_object_id'
        """, params)
    elif section == "nodes":
        conn.execute("""
            UPDATE asset_card_nodes t SET object_id=r.doc->>'object_id',
                node_json=r.doc::text, updated_at=%(stamp)s
            FROM asset_cards c, json_array_elements(c.nodes_json::json) r(doc)
            WHERE c.asset_id=%(asset)s AND t.asset_id=c.asset_id AND t.path=r.doc->>'path'
              AND t.object_id IS DISTINCT FROM r.doc->>'object_id'
        """, params)
    elif section == "collections":
        conn.execute("""
            WITH collections AS MATERIALIZED (
                SELECT r.doc FROM asset_cards c, jsonb_array_elements(c.collections_json::jsonb) r(doc)
                WHERE c.asset_id=%(asset)s
            ), parents AS (
                UPDATE asset_card_collections t SET parent_object_id=c.doc->>'parent_object_id',
                    collection_json=(c.doc-'items')::text, updated_at=%(stamp)s
                FROM collections c WHERE t.asset_id=%(asset)s AND t.path=c.doc->>'path'
                  AND t.parent_object_id IS DISTINCT FROM c.doc->>'parent_object_id'
            ), items AS MATERIALIZED (
                -- Expand each array once even before PostgreSQL has fresh table statistics.
                SELECT c.doc->>'path' AS path, i.pos-1 AS idx, i.doc
                FROM collections c, jsonb_array_elements(c.doc->'items') WITH ORDINALITY i(doc,pos)
            )
            UPDATE asset_card_collection_items t SET object_id=i.doc->>'object_id',
                item_json=i.doc::text, updated_at=%(stamp)s
            FROM items i WHERE t.asset_id=%(asset)s AND t.collection_path=i.path AND t.item_index=i.idx
              AND t.object_id IS DISTINCT FROM i.doc->>'object_id'
        """, params)


def replace_asset_card_cache(
    conn: psycopg.Connection[dict[str, Any]],
    asset_id: str,
    card: dict[str, Any],
    updated_at: str,
    *,
    dirty: set[str] | None = None,
    state: SaveState | None = None,
) -> None:
    from .cards import strip_asset_card_raw

    locks._lock_vulnerability_passport_writes(conn, shared=True)
    conn.execute("SELECT asset_id FROM asset_cards WHERE asset_id=%s FOR UPDATE", (asset_id,))

    if dirty is None:
        # Standalone cache repairs bypass the normal save transaction.
        conn.execute("DELETE FROM asset_card_save_state WHERE asset_id=%s", (asset_id,))
        dirty = {"nodes", "collections", "table_rows", "vulnerabilities"}
    elif state and state.references:
        for section in sorted(state.references):
            _refresh_references(conn, asset_id, section, updated_at)
            state.mark(section + "_references")
        dirty = dirty - state.references

    if "nodes" in dirty:
        nodes = [item for item in card.get("nodes") or [] if isinstance(item, dict)]
        with conn.cursor() as cur:
            _merge_structure(
                cur, asset_id,
                "asset_card_nodes",
                (
                    "asset_id", "path", "title", "display_name", "object_id", "object_type",
                    "vulnerability_level", "data_json", "node_json", "updated_at",
                ),
                [
                    (
                        asset_id,
                        clean_value(node.get("path")) or "",
                        clean_value(node.get("title")),
                        clean_value(node.get("display_name")),
                        clean_value(node.get("object_id")),
                        clean_value(node.get("type")),
                        clean_value(node.get("vulnerability_level")),
                        json.dumps(strip_asset_card_raw(node.get("data") or {}), ensure_ascii=False),
                        json.dumps(strip_asset_card_raw(node), ensure_ascii=False),
                        updated_at,
                    )
                    for node in nodes
                    if clean_value(node.get("path"))
                ],
            )
        if state:
            state.mark("nodes")

    if "collections" in dirty:
        collections = [item for item in card.get("collections") or [] if isinstance(item, dict)]
        with conn.cursor() as cur:
            _merge_structure(
                cur, asset_id,
                "asset_card_collections",
                (
                    "asset_id", "path", "name", "title", "value_type", "kind", "parent_type",
                    "parent_object_id", "reported_count", "fetched_count", "truncated",
                    "collection_json", "updated_at",
                ),
                [
                    (
                        asset_id,
                        clean_value(collection.get("path")) or "",
                        clean_value(collection.get("name")),
                        clean_value(collection.get("title")),
                        clean_value(collection.get("type")),
                        clean_value(collection.get("kind")),
                        clean_value(collection.get("parent_type")),
                        clean_value(collection.get("parent_object_id")),
                        safe_int(collection.get("count")),
                        safe_int(collection.get("fetched_count")),
                        bool(collection.get("truncated")),
                        json.dumps(strip_asset_card_raw({k: v for k, v in collection.items() if k != "items"}), ensure_ascii=False),
                        updated_at,
                    )
                    for collection in collections
                    if clean_value(collection.get("path"))
                ],
            )

            item_rows: list[tuple[Any, ...]] = []
            for collection in collections:
                collection_path = clean_value(collection.get("path"))
                if not collection_path:
                    continue
                items = collection.get("items")
                if not isinstance(items, list):
                    items = []
                for index, item in enumerate(items):
                    item_doc = item if isinstance(item, dict) else {"path": f"{collection_path}[{index}]", "value": item}
                    data = item_doc.get("data") if isinstance(item_doc.get("data"), dict) else {}
                    item_rows.append(
                        (
                            asset_id,
                            collection_path,
                            index,
                            clean_value(item_doc.get("path")) or f"{collection_path}[{index}]",
                            clean_value(item_doc.get("display_name")),
                            clean_value(item_doc.get("object_id")),
                            clean_value(item_doc.get("type")),
                            clean_value(item_doc.get("vulnerability_level")),
                            json.dumps(strip_asset_card_raw(data), ensure_ascii=False),
                            json.dumps(strip_asset_card_raw(item_doc), ensure_ascii=False),
                            updated_at,
                        )
                    )
            _merge_structure(
                cur, asset_id,
                "asset_card_collection_items",
                (
                    "asset_id", "collection_path", "item_index", "item_path", "display_name",
                    "object_id", "object_type", "vulnerability_level", "data_json", "item_json",
                    "updated_at",
                ),
                item_rows,
            )
        if state:
            state.mark("collections")

    if "table_rows" in dirty:
        table_rows = [item for item in card.get("table_rows") or [] if isinstance(item, dict)]
        with conn.cursor() as cur:
            _merge_structure(
                cur, asset_id,
                "asset_card_table_rows",
                (
                    "asset_id", "row_order", "path", "name", "title", "value_text", "value_type",
                    "kind", "parent_type", "parent_object_id", "row_json", "updated_at",
                ),
                [
                    (
                        asset_id,
                        index,
                        clean_value(row.get("path")) or "",
                        clean_value(row.get("name")),
                        clean_value(row.get("title")),
                        clean_value(row.get("value")),
                        clean_value(row.get("type")),
                        clean_value(row.get("kind")),
                        clean_value(row.get("parent_type")),
                        clean_value(row.get("parent_object_id")),
                        json.dumps(row, ensure_ascii=False),
                        updated_at,
                    )
                    for index, row in enumerate(map(strip_asset_card_raw, table_rows))
                    if clean_value(row.get("path"))
                ],
                row_changes=state.row_changes if state and state.reasons.get("table_rows") == "content_changed" else None,
            )
        if state:
            state.mark("table_rows")

    if "vulnerabilities" in dirty:
        _replace_findings(conn, asset_id, card, updated_at, state)
        if state:
            state.mark("findings")

    if state is None or state.match_inputs(conn):
        if state:
            state.written.add("links")
            state.reasons["links"] = ("findings_changed" if state.changed("vulnerabilities")
                                      else state.reasons.get("links", "matching_inputs_changed"))
        if conn.execute(
            "SELECT 1 FROM asset_card_vulnerabilities WHERE asset_id=%s LIMIT 1", (asset_id,),
        ).fetchone():
            _reconcile_locked(conn, None, updated_at, asset_id=asset_id)
    elif state.counts.get("links"):
        # A successful complete poll advances freshness without rewriting
        # individual winners or running the candidate graph again.
        conn.execute("""
            INSERT INTO asset_passport_refresh(asset_id,linked_at) VALUES (%s,%s)
            ON CONFLICT(asset_id) DO UPDATE SET revision=excluded.revision,linked_at=excluded.linked_at
        """, (asset_id, updated_at))
    if state:
        state.reasons.setdefault("links", "reused")
        state.mark("passport_links")


def _replace_findings(
    conn: psycopg.Connection[dict[str, Any]], asset_id: str, card: dict[str, Any], updated_at: str,
    state: SaveState | None = None,
) -> None:
    from .cards import strip_asset_card_raw
    from .vulnerabilities import deduplicate_asset_card_vulnerability_findings, iter_asset_card_vulnerability_groups

    stats = card.get("stats") or {}
    remote = clean_value(card.get("asset_id"))
    prior = state.prior_remote if state and stats.get("complete") is True else None
    vulnerability_groups = iter_asset_card_vulnerability_groups(card.get("vulnerabilities"))
    group_rows = [
        (
            asset_id,
            group["source"],
            group["collection_type"],
            group["collection_id"],
            clean_value(group.get("name")),
            clean_value(group.get("level")),
            safe_int(group.get("vulnerabilities_count")) or 0,
            safe_decimal(group.get("cvss_score")),
            safe_int(group.get("order")) or 0,
            bool(group.get("truncated")),
            json.dumps(strip_asset_card_raw({key: value for key, value in group.items() if key != "items"}), ensure_ascii=False),
            updated_at,
        )
        for group in vulnerability_groups
    ]
    with conn.cursor() as cur:
        cur.execute("""
            CREATE TEMP TABLE IF NOT EXISTS incoming_groups ON COMMIT DELETE ROWS AS
            SELECT *, NULL::text AS prior_collection FROM asset_card_vulnerability_groups WITH NO DATA
        """)
        cur.execute("TRUNCATE pg_temp.incoming_groups")
        copy_rows(
            cur,
            "pg_temp.incoming_groups",
            (
                "asset_id", "source_type", "collection_type", "collection_id", "name", "severity",
                "vulnerability_count", "cvss_score", "group_order", "truncated", "group_json", "updated_at",
            ),
            group_rows,
        )
        if prior and remote and prior != remote:
            # Keep the local group stable only for a unique named counterpart.
            # Never repurpose an existing key or move anonymous instances.
            cur.execute("""
                WITH names AS (
                    SELECT source_type, collection_type, name, min(collection_id) AS old_key
                    FROM asset_card_vulnerability_groups WHERE asset_id=%s
                      AND source_type IN ('os','software') AND nullif(trim(name),'') IS NOT NULL
                    GROUP BY source_type, collection_type, name HAVING count(*)=1
                ), pairs AS (
                    SELECT source_type, collection_type, name, old_key, min(collection_id) AS new_key
                    FROM names JOIN pg_temp.incoming_groups USING(source_type,collection_type,name)
                    GROUP BY source_type, collection_type, name, old_key HAVING count(*)=1
                ), moved AS (
                    UPDATE asset_card_vulnerability_groups g SET collection_id=p.new_key
                    FROM pairs p WHERE g.asset_id=%s AND g.source_type=p.source_type
                      AND g.collection_id=p.old_key AND p.old_key<>p.new_key
                      AND NOT EXISTS (SELECT FROM pg_temp.incoming_groups i
                                      WHERE i.source_type=p.source_type AND i.collection_id=p.old_key)
                      AND NOT EXISTS (SELECT FROM asset_card_vulnerability_groups other
                                      WHERE other.asset_id=g.asset_id AND other.source_type=p.source_type
                                        AND other.collection_id=p.new_key)
                      AND NOT EXISTS (SELECT FROM asset_card_vulnerabilities f
                                      WHERE f.group_id=g.id AND f.vulnerability_instance_id IS NULL)
                    RETURNING g.source_type, g.collection_id, p.old_key
                )
                UPDATE pg_temp.incoming_groups i SET prior_collection=m.old_key
                FROM moved m WHERE i.source_type=m.source_type AND i.collection_id=m.collection_id
            """, (asset_id, asset_id))
            # Remember renamed groups before the upsert overwrites their
            # old names. Such groups cannot establish fallback identity.
            cur.execute("""
                UPDATE pg_temp.incoming_groups i SET id=g.id
                FROM asset_card_vulnerability_groups g
                WHERE g.asset_id=%s AND (g.source_type,g.collection_id)=(i.source_type,i.collection_id)
                  AND (g.name,g.collection_type) IS DISTINCT FROM (i.name,i.collection_type)
            """, (asset_id,))
        cur.execute("""
            INSERT INTO asset_card_vulnerability_groups AS g
                (asset_id, source_type, collection_type, collection_id, name, severity,
                 vulnerability_count, cvss_score, group_order, truncated, group_json, updated_at)
            SELECT asset_id, source_type, collection_type, collection_id, name, severity,
                   vulnerability_count, cvss_score, group_order, truncated, group_json, updated_at
            FROM pg_temp.incoming_groups i
            -- The parent row is locked. Avoid even a conflict lock and a
            -- sequence allocation for groups identical to the stored copy.
            WHERE NOT EXISTS (
                SELECT FROM asset_card_vulnerability_groups old
                WHERE old.asset_id = %s AND old.source_type = i.source_type
                  AND old.collection_id = i.collection_id
                  AND (old.collection_type, old.name, old.severity, old.vulnerability_count,
                       old.cvss_score, old.group_order, old.truncated, old.group_json)
                      IS NOT DISTINCT FROM
                      (i.collection_type, i.name, i.severity, i.vulnerability_count,
                       i.cvss_score, i.group_order, i.truncated, i.group_json)
            )
            ON CONFLICT (asset_id, source_type, collection_id) DO UPDATE SET
                collection_type = excluded.collection_type, name = excluded.name, severity = excluded.severity,
                vulnerability_count = excluded.vulnerability_count, cvss_score = excluded.cvss_score,
                group_order = excluded.group_order, truncated = excluded.truncated,
                group_json = excluded.group_json, updated_at = excluded.updated_at
            WHERE (g.collection_type, g.name, g.severity, g.vulnerability_count, g.cvss_score,
                   g.group_order, g.truncated, g.group_json)
              IS DISTINCT FROM (excluded.collection_type, excluded.name, excluded.severity,
                   excluded.vulnerability_count, excluded.cvss_score, excluded.group_order,
                   excluded.truncated, excluded.group_json)
        """, (asset_id,))

    stored_groups = conn.execute(
        """
        SELECT id, source_type, collection_type, collection_id
        FROM asset_card_vulnerability_groups
        WHERE asset_id = %s
        """,
        (asset_id,),
    ).fetchall()
    group_ids = {
        (row["source_type"], row["collection_type"], row["collection_id"]): int(row["id"])
        for row in stored_groups
    }
    finding_rows: list[tuple[Any, ...]] = []
    unique_findings, duplicate_finding_count = deduplicate_asset_card_vulnerability_findings(
        vulnerability_groups
    )
    for group, finding in unique_findings:
        group_id = group_ids.get((group["source"], group["collection_type"], group["collection_id"]))
        if group_id is None:
            continue
        finding_rows.append(
            (
                asset_id,
                group_id,
                clean_value(finding.get("vulnerability_instance_id")),
                clean_value(finding.get("vulnerability_id")),
                clean_value(finding.get("object_id")),
                clean_value(finding.get("cve_name")),
                clean_value(finding.get("name")),
                clean_value(finding.get("level")),
                safe_decimal(finding.get("cvss_score")),
                clean_value(finding.get("description_key")),
                json.dumps(strip_asset_card_raw(finding), ensure_ascii=False),
                updated_at,
            )
        )
    if duplicate_finding_count:
        log_event(
            "database",
            "asset_card.vulnerabilities.deduplicated",
            level=30,
            asset_id=asset_id,
            duplicate_count=duplicate_finding_count,
            retained_count=len(finding_rows),
        )
    with conn.cursor() as cur:
        cur.execute("""
            CREATE TEMP TABLE IF NOT EXISTS incoming_findings ON COMMIT DELETE ROWS AS
            SELECT * FROM asset_card_vulnerabilities WITH NO DATA
        """)
        cur.execute("TRUNCATE pg_temp.incoming_findings")
        copy_rows(
            cur,
            "pg_temp.incoming_findings",
            (
                "asset_id", "group_id", "vulnerability_instance_id", "vulnerability_id",
                "object_id", "cve_name", "name", "severity", "cvss_score", "description_key",
                "vulnerability_json", "updated_at",
            ),
            finding_rows,
        )
        counts = _merge_findings(cur, asset_id, prior, remote)
        if state:
            state.finding_counts = counts
        # Move retained instances before removing obsolete groups (ON DELETE CASCADE).
        cur.execute("""
            DELETE FROM asset_card_vulnerability_groups g WHERE g.asset_id = %s
            AND NOT EXISTS (SELECT FROM pg_temp.incoming_groups i
                            WHERE (i.source_type, i.collection_id) = (g.source_type, g.collection_id))
        """, (asset_id,))

    if (card.get("stats") or {}).get("complete") is True:
        expected = (card.get("vulnerabilities") or {}).get("stats", {}).get("findings")
        if expected is not None:
            persisted = conn.execute(
                "SELECT count(*) AS n FROM asset_card_vulnerabilities WHERE asset_id=%s", (asset_id,),
            ).fetchone()
            if not persisted or persisted["n"] != len(finding_rows) or expected != len(finding_rows) + duplicate_finding_count:
                raise RuntimeError("Не подтверждена полнота сохранённых уязвимостей.")


def _match_rebound_findings(cur: psycopg.Cursor[Any], asset_id: str, prior: str, remote: str) -> int:
    """Only unambiguous counterparts on a recreated host may inherit local IDs."""
    # Keep package, version, status and every other persisted attribute.
    # Ignore an object reference only when it points to the host or group
    # itself. A different component is not proof of the same occurrence.
    # Keep a derived description distinct from a missing one. Normalize
    # only the comparison key, never the incoming JSON or persisted columns.
    cur.execute("""
        WITH candidates AS MATERIALIZED (
            SELECT false AS incoming, f.id AS old_id, NULL::tid AS new_row, f.group_id,
                   f.vulnerability_id, f.vulnerability_json::jsonb AS doc, f.object_id, f.description_key,
                   %s::text AS remote
            FROM asset_card_vulnerabilities f
            WHERE f.asset_id = %s AND f.vulnerability_instance_id IS NOT NULL AND f.vulnerability_id IS NOT NULL
              AND NOT EXISTS (SELECT FROM pg_temp.incoming_findings i WHERE i.id = f.id)
            UNION ALL
            SELECT true, NULL, i.ctid, i.group_id, i.vulnerability_id, i.vulnerability_json::jsonb,
                   i.object_id, i.description_key, %s::text
            FROM pg_temp.incoming_findings i
            WHERE i.id IS NULL AND i.vulnerability_instance_id IS NOT NULL AND i.vulnerability_id IS NOT NULL
        ), anchored AS (
            SELECT c.*, g.source_type, g.collection_type, g.name,
                   coalesce(i.prior_collection, g.collection_id) AS collection_id
            FROM candidates c JOIN asset_card_vulnerability_groups g ON g.id=c.group_id
            LEFT JOIN pg_temp.incoming_groups i ON NOT c.incoming
              AND i.source_type=g.source_type AND i.collection_id=g.collection_id
            WHERE g.asset_id=%s
              AND NOT EXISTS (SELECT FROM pg_temp.incoming_groups bad WHERE bad.id=g.id)
        ), keyed AS (
            SELECT c.*,
                   CASE WHEN c.source_type='docker' THEN 'container'
                        WHEN c.object_id=c.remote THEN 'host'
                        WHEN c.object_id=c.collection_id THEN 'group' ELSE 'component' END AS reference,
                   (c.object_id IN (c.remote, c.collection_id)
                    AND c.description_key = c.vulnerability_id || '_' || c.object_id
                    AND c.doc->>'description_key' = c.description_key) IS TRUE AS derived
            FROM anchored c
            WHERE (c.source_type IN ('os','software') OR (
                  -- The Docker instance UUID includes the remote host. Only
                  -- a concrete container and image can anchor its replacement.
                  c.source_type='docker' AND c.collection_type='DockerContainerVulnerabilities'
                  AND c.doc->>'asset_id'=c.remote
                  AND c.doc->>'container_id'=c.collection_id
                  AND c.doc->>'image_id'=c.object_id
                  AND c.doc->>'vulnerability_id'=c.vulnerability_id
                  AND nullif(trim(c.doc->>'package_name'),'') IS NOT NULL
                  AND nullif(trim(c.doc->>'package_version'),'') IS NOT NULL
              ))
        ), pairs AS (
            SELECT min(old_id) AS old_id, min(new_row) AS new_row
            FROM keyed
            GROUP BY vulnerability_id, source_type, collection_type, name,
                     CASE WHEN nullif(trim(name),'') IS NULL THEN collection_id END,
                     reference, derived,
                     CASE WHEN reference='container'
                          THEN doc - ARRAY['asset_id','vulnerability_instance_id','source_vulnerability_instance_id']
                          WHEN derived THEN doc - ARRAY['vulnerability_instance_id','object_id','description_key']
                          WHEN reference <> 'component' THEN doc - ARRAY['vulnerability_instance_id','object_id']
                          ELSE doc - 'vulnerability_instance_id' END
            HAVING count(*) = 2 AND count(*) FILTER (WHERE incoming) = 1
        )
        UPDATE pg_temp.incoming_findings i SET id=p.old_id FROM pairs p WHERE i.ctid=p.new_row
    """, (prior, asset_id, remote, asset_id))
    return cur.rowcount


def _merge_findings(
    cur: psycopg.Cursor[Any], asset_id: str, prior: str | None, remote: str | None,
) -> dict[str, int]:
    """Match stable instances across moves and anonymous rows as a multiset within a group."""
    cur.execute("""
        UPDATE pg_temp.incoming_findings i SET id = f.id
        FROM asset_card_vulnerabilities f
        WHERE f.asset_id = %s AND f.vulnerability_instance_id = i.vulnerability_instance_id
    """, (asset_id,))
    counts = {"instance_matches": cur.rowcount, "rebound_matches": 0}
    if prior and remote and prior != remote:
        counts["rebound_matches"] = _match_rebound_findings(cur, asset_id, prior, remote)
    cur.execute("""
        WITH existing AS (
            SELECT id, group_id, vulnerability_json::jsonb AS document,
                   row_number() OVER (PARTITION BY group_id, vulnerability_json::jsonb ORDER BY id) AS occurrence
            FROM asset_card_vulnerabilities WHERE asset_id = %s AND vulnerability_instance_id IS NULL
        ), incoming AS (
            SELECT ctid, group_id, vulnerability_json::jsonb AS document,
                   row_number() OVER (PARTITION BY group_id, vulnerability_json::jsonb ORDER BY ctid) AS occurrence
            FROM pg_temp.incoming_findings WHERE vulnerability_instance_id IS NULL
        )
        UPDATE pg_temp.incoming_findings i SET id = e.id
        FROM incoming n JOIN existing e USING (group_id, document, occurrence)
        WHERE i.ctid = n.ctid
    """, (asset_id,))
    counts["anonymous_matches"] = cur.rowcount
    cur.execute("""
        DELETE FROM asset_card_vulnerabilities f WHERE f.asset_id = %s
        AND NOT EXISTS (SELECT FROM pg_temp.incoming_findings i WHERE i.id = f.id)
    """, (asset_id,))
    counts["removed"] = cur.rowcount
    # A pure rebind still needs the latest external identifiers and JSON.
    # Check the stored scalar columns too, so a repair can never skip a drifted value.
    references_only = counts["rebound_matches"] > 0 and not counts["instance_matches"] and not counts["anonymous_matches"]
    if references_only:
        cur.execute("""
            SELECT FROM pg_temp.incoming_findings i JOIN asset_card_vulnerabilities f ON f.id=i.id
            WHERE (f.group_id,f.vulnerability_id,f.cve_name,f.name,f.severity,f.cvss_score)
              IS DISTINCT FROM (i.group_id,i.vulnerability_id,i.cve_name,i.name,i.severity,i.cvss_score)
            LIMIT 1
        """)
        references_only = cur.fetchone() is None
    content = "" if references_only else """
            group_id = i.group_id, vulnerability_id = i.vulnerability_id,
            cve_name = i.cve_name, name = i.name, severity = i.severity, cvss_score = i.cvss_score,
    """
    cur.execute(f"""
        UPDATE asset_card_vulnerabilities f SET
            {content}
            vulnerability_instance_id = i.vulnerability_instance_id, object_id = i.object_id,
            description_key = i.description_key, vulnerability_json = i.vulnerability_json,
            updated_at = i.updated_at
        FROM pg_temp.incoming_findings i
        WHERE f.id = i.id AND f.asset_id = %s
          AND (f.group_id, f.vulnerability_instance_id, f.vulnerability_id, f.object_id, f.cve_name, f.name, f.severity,
               f.cvss_score, f.description_key, f.vulnerability_json)
          IS DISTINCT FROM (i.group_id, i.vulnerability_instance_id, i.vulnerability_id, i.object_id, i.cve_name, i.name, i.severity,
                            i.cvss_score, i.description_key, i.vulnerability_json)
    """, (asset_id,))
    counts["updated"] = cur.rowcount
    counts["reference_updates"] = cur.rowcount if references_only else 0
    cur.execute("""
        INSERT INTO asset_card_vulnerabilities
            (asset_id, group_id, vulnerability_instance_id, vulnerability_id, object_id, cve_name,
             name, severity, cvss_score, description_key, vulnerability_json, updated_at)
        SELECT asset_id, group_id, vulnerability_instance_id, vulnerability_id, object_id, cve_name,
               name, severity, cvss_score, description_key, vulnerability_json, updated_at
        FROM pg_temp.incoming_findings WHERE id IS NULL
    """)
    counts["inserted"] = cur.rowcount
    return counts


def load_asset_card_cache(
    conn: psycopg.Connection[dict[str, Any]],
    asset_id: str,
) -> dict[str, Any]:
    from .vulnerabilities import load_asset_card_structure, load_asset_card_vulnerabilities

    return {
        **load_asset_card_structure(conn, asset_id),
        "vulnerabilities": load_asset_card_vulnerabilities(conn, asset_id),
    }


def paging_card(
    conn: psycopg.Connection[dict[str, Any]], asset_id: str, *, include_vulnerabilities: bool = False
) -> dict[str, Any] | None:
    """Avoid transferring the full legacy JSON on each normalized page."""
    row = conn.execute(
        """SELECT c.asset_id,c.display_name,c.asset_type,c.fqdn,c.hostname,c.ip_address,
                  c.os_name,c.os_version,c.vulnerability_level,c.root_json,
                  CASE WHEN %s THEN c.vulnerabilities_json END AS vulnerabilities_json,
                  (NOT EXISTS (
                       SELECT 1 FROM asset_card_nodes WHERE asset_id=c.asset_id
                       UNION ALL SELECT 1 FROM asset_card_collections WHERE asset_id=c.asset_id
                       UNION ALL SELECT 1 FROM asset_card_table_rows WHERE asset_id=c.asset_id
                   ) AND (c.nodes_json <> '[]' OR c.collections_json <> '[]' OR c.table_rows_json <> '[]'))
                   OR (NOT EXISTS (
                       SELECT 1 FROM asset_card_vulnerability_groups WHERE asset_id=c.asset_id
                   ) AND c.vulnerabilities_json <> '{}') AS check_legacy
           FROM asset_cards c WHERE c.asset_id=%s""",
        (include_vulnerabilities, asset_id),
    ).fetchone()
    if row and row.get("check_legacy"):
        row = conn.execute("SELECT * FROM asset_cards WHERE asset_id=%s", (asset_id,)).fetchone()
        if row:
            _hydrate_legacy_asset_card_cache(conn, asset_id, dict(row))
    return row


def _hydrate_legacy_asset_card_cache(
    conn: psycopg.Connection[dict[str, Any]],
    asset_id: str,
    row: dict[str, Any],
) -> bool:
    """Populate normalized paging tables for cards saved before they existed."""
    from .cards import decode_asset_card
    from .vulnerabilities import iter_asset_card_vulnerability_groups

    legacy_structure = any(
        json_loads(row.get(column), [])
        for column in ("nodes_json", "collections_json", "table_rows_json")
    )
    legacy_vulnerabilities = json_loads(row.get("vulnerabilities_json"), {})
    legacy_groups = iter_asset_card_vulnerability_groups(legacy_vulnerabilities)
    if not legacy_structure and not legacy_groups:
        return False

    coverage = conn.execute(
        """
        SELECT
            EXISTS (
                SELECT 1 FROM asset_card_nodes WHERE asset_id = %s
                UNION ALL
                SELECT 1 FROM asset_card_collections WHERE asset_id = %s
                UNION ALL
                SELECT 1 FROM asset_card_table_rows WHERE asset_id = %s
            ) AS has_structure,
            EXISTS (
                SELECT 1 FROM asset_card_vulnerability_groups WHERE asset_id = %s
            ) AS has_vulnerabilities
        """,
        (asset_id, asset_id, asset_id, asset_id),
    ).fetchone()
    assert coverage is not None
    needs_structure = bool(legacy_structure) and not bool(coverage["has_structure"])
    needs_vulnerabilities = bool(legacy_groups) and not bool(coverage["has_vulnerabilities"])
    if not needs_structure and not needs_vulnerabilities:
        return False

    replace_asset_card_cache(conn, asset_id, decode_asset_card(row), codecs.now_utc())
    return True


def asset_card_search_index_coverage() -> dict[str, int]:
    """Index coverage of asset cards.

    ``indexed_cards`` is counted from the small ``asset_cards`` side with
    an indexed ``EXISTS`` lookup.  Because of the FK
    ``asset_card_search_fields.asset_id -> asset_cards.asset_id`` this is
    exactly equivalent to ``COUNT(DISTINCT asset_id)`` on the search
    fields table, but avoids a parallel full scan + sort of the
    15 GB / 21 M-row ``asset_card_search_fields`` table.  The old form
    took 2-3 minutes per call on production-sized data and blocked
    application startup (and made every asset-card API response slow).
    """
    schema.init_db()
    with connection.connect() as conn:
        row = conn.execute(
            """
            SELECT
                (SELECT COUNT(*) FROM asset_cards) AS total_cards,
                (
                    SELECT COUNT(*)
                    FROM asset_cards card
                    WHERE EXISTS (
                        SELECT 1
                        FROM asset_card_search_fields field
                        WHERE field.asset_id = card.asset_id
                    )
                )
                    AS indexed_cards,
                (
                    SELECT COUNT(*)
                    FROM asset_cards
                    WHERE software_inventory_updated_at IS NOT NULL
                )
                    AS software_inventory_indexed_cards
            """
        ).fetchone()
    assert row is not None
    total_cards = int(row["total_cards"] or 0)
    return {
        "total_cards": total_cards,
        "indexed_cards": int(row["indexed_cards"] or 0),
        "software_inventory_total_cards": total_cards,
        "software_inventory_indexed_cards": int(
            row["software_inventory_indexed_cards"] or 0
        ),
    }


def asset_card_software_inventory_coverage() -> dict[str, int]:
    schema.init_db()
    with connection.connect() as conn:
        coverage = conn.execute(
            """SELECT COUNT(*) AS total, COUNT(software_inventory_updated_at) AS indexed
               FROM asset_cards"""
        ).fetchone()
    assert coverage is not None
    return {
        "software_inventory_total_cards": int(coverage["total"]),
        "software_inventory_indexed_cards": int(coverage["indexed"]),
    }


def backfill_asset_card_search_index_batch(limit: int = 20) -> dict[str, int]:
    from .cards import get_asset_card
    from .inventory import replace_asset_card_software_inventory
    from .search_index import build_asset_card_search_rows, replace_asset_card_search_index

    schema.init_db()
    limit = max(1, min(100, int(limit)))
    with connection.connect() as conn:
        missing = conn.execute(
            """
            SELECT card.asset_id
            FROM asset_cards card
            WHERE NOT EXISTS (
                SELECT 1 FROM asset_card_search_fields field WHERE field.asset_id = card.asset_id
            )
            ORDER BY card.last_seen DESC, card.asset_id
            LIMIT %s
            """,
            (limit,),
        ).fetchall()
    processed = 0
    indexed_fields = 0
    for row in missing:
        asset_id = str(row["asset_id"])
        card = get_asset_card(asset_id)
        if not card:
            continue
        current = codecs.now_utc()
        with connection.connect() as conn:
            fields = build_asset_card_search_rows(card)
            indexed_fields += replace_asset_card_search_index(conn, asset_id, card, current, fields)
            replace_asset_card_software_inventory(conn, asset_id, card, current, fields)
        processed += 1
    coverage = asset_card_search_index_coverage()
    return {**coverage, "processed": processed, "indexed_fields": indexed_fields}


def backfill_asset_card_software_inventory_batch(limit: int = 20) -> dict[str, int]:
    """Populate the materialized software rows for legacy asset cards."""
    from .cards import get_asset_card
    from .inventory import replace_asset_card_software_inventory

    schema.init_db()
    limit = max(1, min(100, int(limit)))
    with connection.connect() as conn:
        missing = conn.execute(
            """
            SELECT card.asset_id
            FROM asset_cards card
            WHERE card.software_inventory_updated_at IS NULL
            ORDER BY card.last_seen DESC, card.asset_id
            LIMIT %s
            """,
            (limit,),
        ).fetchall()
    processed = 0
    indexed_rows = 0
    for row in missing:
        asset_id = str(row["asset_id"])
        card = get_asset_card(asset_id)
        if not card:
            continue
        current = codecs.now_utc()
        with connection.connect() as conn:
            indexed_rows += replace_asset_card_software_inventory(
                conn,
                asset_id,
                card,
                current,
            )
        processed += 1
    return {
        **asset_card_software_inventory_coverage(),
        "processed": processed,
        "indexed_rows": indexed_rows,
    }
