"""Read-only inventory queries over the saved asset cards."""
from __future__ import annotations

from typing import Any

from ..persistence import connection

_SOFTWARE = """
SELECT i.asset_id, 'software'::text AS kind, i.soft_name AS name,
       i.soft_version AS version, i.vendor, i.architecture, i.install_path,
       i.entity_path AS record_key, NULL::boolean AS collection_truncated
FROM asset_card_software_inventory i
"""
_PACKAGES = """
SELECT item.asset_id, 'package'::text AS kind, item.data_json::jsonb->>'name' AS name,
       item.data_json::jsonb->>'version' AS version, NULL::text AS vendor,
       COALESCE(item.data_json::jsonb->>'architecture', item.data_json::jsonb->>'arch') AS architecture,
       NULL::text AS install_path, item.collection_path AS record_key,
       collection.truncated AS collection_truncated
FROM asset_card_collection_items item
JOIN asset_card_collections collection
  ON collection.asset_id = item.asset_id AND collection.path = item.collection_path
JOIN asset_cards owner ON owner.asset_id = item.asset_id
WHERE lower(collection.name) = 'packages'
  AND collection.parent_object_id = owner.root_json::jsonb->>'objectId'
  AND NULLIF(item.data_json::jsonb->>'name', '') IS NOT NULL
"""


def read_page(conn: Any, statement: str, params: list[Any], order: str, limit: int, offset: int) -> dict[str, Any]:
    """Count even an empty out-of-range page. SQL and sort expressions are internal constants."""
    count = conn.execute(f"SELECT COUNT(*) AS count FROM ({statement}) AS result", params).fetchone()
    rows = conn.execute(
        f"SELECT * FROM ({statement}) AS result ORDER BY {order} LIMIT %s OFFSET %s",
        [*params, limit, offset],
    ).fetchall()
    total = int(count["count"])
    return {"rows": [dict(row) for row in rows], "total": total, "limit": limit,
            "offset": offset, "has_more": offset + len(rows) < total, "source": "local_saved_data"}


def inventory(
    *, kind: str = "all", asset_id: str | None = None, name: str | None = None,
    version: str | None = None, version_like: str | None = None, vendor: str | None = None,
    os_name: str | None = None, group_by: str | None = None, distinct_hosts: bool = False,
    limit: int = 50, offset: int = 0,
) -> dict[str, Any]:
    branches = {"software": _SOFTWARE, "package": _PACKAGES, "all": _SOFTWARE + " UNION ALL " + _PACKAGES}
    branch = branches[kind]
    filters = ["TRUE"]
    params: list[Any] = []
    for value, expression in (
        (asset_id, "i.asset_id = %s"), (name, "strpos(lower(i.name), lower(%s)) > 0"),
        (version, "lower(i.version) = lower(%s)"), (version_like, "i.version ILIKE %s"),
        (vendor, "strpos(lower(i.vendor), lower(%s)) > 0"),
        (os_name, "strpos(lower(card.os_name), lower(%s)) > 0"),
    ):
        if value is not None:
            filters.append(expression)
            params.append(value)
    selected = f"""
        SELECT i.*, card.display_name, card.hostname, card.fqdn, card.ip_address,
               card.os_name, card.os_version, card.last_seen
        FROM ({branch}) i JOIN asset_cards card ON card.asset_id = i.asset_id
        WHERE {' AND '.join(filters)}
    """
    if group_by:
        fields = {
            "name": "kind, name",
            "name_version": "kind, name, version",
            "vendor": "kind, vendor",
            "os": "os_name, os_version",
            "architecture": "kind, architecture",
        }[group_by]
        statement = f"""SELECT {fields}, COUNT(*) AS installations,
                        COUNT(DISTINCT asset_id) AS asset_count
                        FROM ({selected}) matching GROUP BY {fields}"""
        order = f"asset_count DESC, {fields}"
    elif distinct_hosts:
        statement = f"""SELECT asset_id, display_name, hostname, fqdn, ip_address,
                        os_name, os_version, last_seen, COUNT(*) AS matching_records,
                        BOOL_OR(collection_truncated) AS package_collection_truncated
                        FROM ({selected}) matching GROUP BY asset_id, display_name, hostname,
                        fqdn, ip_address, os_name, os_version, last_seen"""
        order = "asset_id"
    else:
        statement = selected
        order = "asset_id, kind, name, version, architecture, vendor, install_path, record_key"
    with connection.connect() as conn:
        conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        conn.execute("SET LOCAL statement_timeout = '25s'")
        result = read_page(conn, statement, params, order, limit, offset)
        coverage = conn.execute("""
            SELECT COUNT(*) AS total_cards,
                   COUNT(software_inventory_updated_at) AS software_indexed_cards,
                   COUNT(*) FILTER (WHERE EXISTS (
                       SELECT 1 FROM asset_card_collections c
                       WHERE c.asset_id = a.asset_id AND lower(c.name) = 'packages'
                         AND c.parent_object_id = a.root_json::jsonb->>'objectId'
                   )) AS cards_with_package_collection,
                   COUNT(*) FILTER (WHERE EXISTS (
                       SELECT 1 FROM asset_card_collections c
                       WHERE c.asset_id = a.asset_id AND lower(c.name) = 'packages'
                         AND c.parent_object_id = a.root_json::jsonb->>'objectId' AND c.truncated
                   )) AS cards_with_truncated_packages
            FROM asset_cards a
        """).fetchone()
    assert coverage is not None
    result["coverage"] = dict(coverage)
    result["note"] = "Saved inventory only; missing or truncated collections do not prove absence. Counts are observed records."
    return result
