"""Input signatures and completeness checks for one locked card, in its save transaction."""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from time import perf_counter
from typing import Any

from psycopg import Connection
from psycopg.types.json import Jsonb

Row = dict[str, Any]
SECTIONS = ("nodes", "collections", "table_rows", "vulnerabilities")
CACHE_VERSION = 2
SEARCH_VERSION = 1
INVENTORY_VERSION = 1
MATCH_VERSION = 1


def signature(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True).encode()).hexdigest()


def sizes(conn: Connection[Row], asset_id: str) -> Row:
    # Count the actual outputs, including both halves of the search index.
    # A missing row must force a repair even when the input hash matches.
    row = conn.execute("""
        SELECT (SELECT count(*) FROM asset_card_nodes WHERE asset_id=%(id)s) nodes,
               (SELECT count(*) FROM asset_card_collections WHERE asset_id=%(id)s) collections,
               (SELECT count(*) FROM asset_card_collection_items WHERE asset_id=%(id)s) items,
               (SELECT count(*) FROM asset_card_table_rows WHERE asset_id=%(id)s) table_rows,
               (SELECT count(*) FROM asset_card_vulnerability_groups WHERE asset_id=%(id)s) groups,
               (SELECT count(*) FROM asset_card_vulnerabilities WHERE asset_id=%(id)s) vulnerabilities,
               (SELECT count(*) FROM asset_card_search_fields WHERE asset_id=%(id)s) search,
               (SELECT count(*) FROM asset_card_search_field_catalog WHERE asset_id=%(id)s) catalog,
               (SELECT count(*) FROM asset_card_software_inventory WHERE asset_id=%(id)s) inventory,
               (SELECT count(*) FROM asset_card_vulnerability_passports l
                  JOIN asset_card_vulnerabilities f ON f.id=l.asset_vulnerability_id WHERE f.asset_id=%(id)s) links
    """, {"id": asset_id}).fetchone()
    assert row is not None
    return row


@dataclass
class SaveState:
    asset_id: str
    previous_seen: str | None = None
    previous: Row = field(default_factory=dict)
    current: Row = field(default_factory=dict)
    counts: Row = field(default_factory=dict)
    stages: dict[str, float] = field(default_factory=dict)
    _start: float = field(default_factory=perf_counter)

    def mark(self, stage: str) -> None:
        now = perf_counter()
        self.stages[stage] = round((now - self._start) * 1000, 2)
        self._start = now

    def load(self, conn: Connection[Row]) -> None:
        from ...core.config import get_settings

        if not get_settings().asset_card_reuse_sections:
            return
        # Read the marker only after acquiring the parent lock. A competing
        # writer can commit a newer marker while this transaction waits.
        card = conn.execute("""
            SELECT last_seen,software_inventory_updated_at FROM asset_cards WHERE asset_id=%s FOR UPDATE
        """, (self.asset_id,)).fetchone()
        if not card:
            return
        self.previous_seen = card["last_seen"]
        state = conn.execute("""
            SELECT signatures,sizes FROM asset_card_save_state WHERE asset_id=%s AND saved_at=%s
        """, (self.asset_id, self.previous_seen)).fetchone()
        if not state:
            return
        self.previous = state["signatures"]
        self.counts = sizes(conn, self.asset_id)
        for key, actual in self.counts.items():
            if state["sizes"].get(key) != actual:
                section = {"items": "collections", "groups": "vulnerabilities", "catalog": "search"}.get(key, key)
                self.previous.pop(section, None)
        if card["software_inventory_updated_at"] is None:
            self.previous.pop("inventory", None)

    def inputs(self, card: Row, root: Row, data: Row) -> set[str]:
        self.current["inventory_version"] = INVENTORY_VERSION
        if self.changed("inventory_version"):
            self.previous.pop("inventory", None)
        # Fingerprint source data before stripping raw records or preparing
        # SQL documents. Only changed sections need the recursive conversion.
        for key in SECTIONS:
            payload: object = card.get(key) or ({} if key == "vulnerabilities" else [])
            if key == "vulnerabilities":
                payload = [payload, (card.get("stats") or {}).get("complete")]
            document = json.dumps(payload, ensure_ascii=False)
            self.current[key] = f"{CACHE_VERSION}:" + hashlib.sha256(document.encode()).hexdigest()
        # Search consumes the summary and root data, nodes and collections,
        # never table_rows, scan timestamps, stats or vulnerability payloads.
        summary = {k: card.get(k) for k in (
            "asset_id", "display_name", "asset_type", "fqdn", "hostname", "ip_address",
            "os_name", "os_version", "vulnerability_level",
        )}
        self.current["search"] = signature((
            SEARCH_VERSION, summary, data, root.get("displayName"), root.get("type"),
            root.get("vulnerabilityLevel"), self.current["nodes"], self.current["collections"],
        ))
        self.current["platform"] = signature((data.get("osName"), data.get("osVersion")))
        # Wazuh/CIRCL also consume distribution packages and Windows patches,
        # independently of the software preset table.
        packages = [c for c in card.get("collections") or [] if isinstance(c, dict)
                    and str(c.get("name")).strip().lower() in {"packages", "updates", "hotfixes",
                                                       "installedupdates", "securityupdates", "patches"}]
        windows = "windows" in str(data.get("osName")).lower()
        self.current["assessment"] = signature((
            INVENTORY_VERSION, self.current["platform"], root.get("objectId"), data if windows else None, packages,
            (card.get("stats") or {}).get("complete"),
        ))
        return {key for key in SECTIONS if self.changed(key)}

    def changed(self, key: str) -> bool:
        return key not in self.previous or self.previous[key] != self.current.get(key)

    def software_changed(self, card: Row, root: Row, data: Row) -> bool:
        # Only direct software entities can enter the preset inventory. A
        # device edit should not cause a second pass over every search leaf.
        from .inventory import SOFTWARE_ENTITY_PATTERN

        if not self.changed("search") and "software_input" in self.previous:
            self.current["software_input"] = self.previous["software_input"]
        else:
            entities = []
            for node in card.get("nodes") or []:
                if isinstance(node, dict) and re.search(SOFTWARE_ENTITY_PATTERN, str(node.get("path")).strip(), re.I):
                    entities.append(node)
            for collection in card.get("collections") or []:
                if not isinstance(collection, dict):
                    continue
                path = str(collection.get("path")).strip()
                if re.search(SOFTWARE_ENTITY_PATTERN, path + "[0]", re.I) or any(
                    isinstance(item, dict) and re.search(SOFTWARE_ENTITY_PATTERN, str(item.get("path")).strip(), re.I)
                    for item in collection.get("items") or []
                ):
                    entities.append(collection)
            self.current["software_input"] = signature((
                INVENTORY_VERSION, SEARCH_VERSION, card.get("asset_id"), card.get("asset_type"),
                root.get("type"), card.get("os_name"), data.get("osName"), entities,
            ))
        return self.changed("software_input") or "inventory" not in self.previous

    def match_inputs(self, conn: Connection[Row]) -> bool:
        # Only unnamed software findings can infer a CVE from another host.
        # Read the version before matching: a concurrent edit must never be
        # silently marked as already examined.
        row = conn.execute("""
            SELECT coalesce(sum(passports + matching_catalog),0)::bigint AS catalog,
                   CASE WHEN EXISTS (
                       SELECT FROM asset_card_vulnerabilities f
                       JOIN asset_card_vulnerability_groups g ON g.id=f.group_id
                       WHERE f.asset_id=%s AND g.source_type='software'
                         AND nullif(f.name,'') IS NULL AND nullif(trim(f.cve_name),'') IS NULL
                   ) THEN coalesce(sum(matching_inputs),0)::bigint ELSE 0 END AS evidence
            FROM snapshot_revisions
        """, (self.asset_id,)).fetchone()
        self.current["links"] = signature((MATCH_VERSION, self.current["platform"], self.current["vulnerabilities"], row))
        return self.changed("links") or self.changed("vulnerabilities")

    def save(self, conn: Connection[Row], stamp: str) -> None:
        counts = sizes(conn, self.asset_id) if self.previous != self.current else self.counts
        conn.execute("""
            INSERT INTO asset_card_save_state(asset_id,saved_at,signatures,sizes) VALUES (%s,%s,%s,%s)
            ON CONFLICT(asset_id) DO UPDATE SET saved_at=excluded.saved_at,
                signatures=excluded.signatures,sizes=excluded.sizes
        """, (self.asset_id, stamp, Jsonb(self.current), Jsonb(counts)))

    def carry_assessment(self, conn: Connection[Row], stamp: str) -> None:
        # Preserve the actual rules check time. Never revive a stale assessment.
        conn.execute("""
            UPDATE wazuh_asset_assessments SET inventory_at=%(stamp)s,
                result=jsonb_set(CASE WHEN result ? 'circl'
                    THEN jsonb_set(result,'{circl,inventory_at}',to_jsonb(%(stamp)s::text),false)
                    ELSE result END,'{inventory_at}',to_jsonb(%(stamp)s::text),false)
            WHERE asset_id=%(id)s AND inventory_at=%(before)s
        """, {"stamp": stamp, "id": self.asset_id, "before": self.previous_seen})
