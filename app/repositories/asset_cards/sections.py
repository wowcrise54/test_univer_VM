"""Input fingerprints for the derived tables published in the card transaction."""
from __future__ import annotations

import hashlib
import json
from typing import Any

from psycopg import Connection


def _digest(value: Any) -> str:
    # Preserve list and object order. A false miss is safe, a false hit is not.
    return hashlib.sha256(json.dumps(value, ensure_ascii=False).encode()).hexdigest()


def plan(conn: Connection[dict[str, Any]], asset_id: str, card: dict[str, Any]) -> tuple[dict[str, str], set[str]]:
    from ...core.config import get_settings

    if not get_settings().asset_card_reuse_sections:
        conn.execute("DELETE FROM card_section_versions WHERE asset_id=%s", (asset_id,))
        return {}, set()
    # Serialize with repairs/backfills before reading their invalidation markers.
    row = conn.execute(
        "SELECT software_inventory_updated_at FROM asset_cards WHERE asset_id=%s FOR UPDATE", (asset_id,),
    ).fetchone()
    previous = {r["section"]: r["digest"] for r in conn.execute(
        "SELECT section, digest FROM card_section_versions WHERE asset_id=%s FOR UPDATE", (asset_id,),
    )}
    inputs = {name: _digest(card.get(name) or []) for name in ("nodes", "collections", "table_rows")}
    # Search and inventory both consume the flattened root, nodes and collections.
    summary = {k: card.get(k) for k in (
        "asset_id", "display_name", "asset_type", "fqdn", "hostname", "ip_address",
        "os_name", "os_version", "vulnerability_level", "root",
    )}
    inputs["search"] = inputs["inventory"] = _digest([summary, inputs["nodes"], inputs["collections"]])
    skip = {name for name, digest in inputs.items() if previous.get(name) == digest}
    if not row:
        return inputs, set()
    if not row["software_inventory_updated_at"]:
        skip.discard("inventory")
    return inputs, skip


def publish(conn: Connection[dict[str, Any]], asset_id: str, inputs: dict[str, str], skip: set[str]) -> None:
    for section, digest in inputs.items():
        # The raw-document trigger clears these markers on every card UPDATE
        # mentioning their columns, even when ON CONFLICT reused the old values.
        if section not in skip or section in {"nodes", "collections", "table_rows"}:
            conn.execute("""
                INSERT INTO card_section_versions(asset_id,section,digest) VALUES (%s,%s,%s)
                ON CONFLICT(asset_id,section) DO UPDATE SET digest=excluded.digest
            """, (asset_id, section, digest))
