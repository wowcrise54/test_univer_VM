"""Input signatures and completeness checks for one locked card, in its save transaction."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from time import perf_counter
from typing import Any

from psycopg import Connection
from psycopg.types.json import Jsonb

from ...persistence.codecs import json_loads

Row = dict[str, Any]
SECTIONS = ("nodes", "collections", "table_rows", "vulnerabilities")
CACHE_VERSION = 3
SEARCH_VERSION = 2
INVENTORY_VERSION = 1
MATCH_VERSION = 1


def signature(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True).encode()).hexdigest()


def _document(card: Row, key: str) -> str:
    from .cards import RAW_KEYS, strip_asset_card_raw

    payload: object = card.get(key) or ({} if key == "vulnerabilities" else [])
    document = json.dumps(payload, ensure_ascii=False, sort_keys=True)
    if any(f'"{name}":' in document for name in RAW_KEYS):
        return json.dumps(strip_asset_card_raw(payload), ensure_ascii=False, sort_keys=True)
    return document


def _structure_content(section: str, document: str) -> str | None:
    # Mask only references we can refresh in both the SQL columns and the JSON.
    if '"object_id":' not in document and '"parent_object_id":' not in document:
        return None
    rows = json.loads(document)
    if not isinstance(rows, list):
        return None
    field_name = "object_id" if section == "nodes" else "parent_object_id"
    for row in rows:
        path = row.get("path") if isinstance(row, dict) else None
        if not isinstance(path, str) or not path or path != path.strip():
            return None
        ref = row.get(field_name)
        if ref is not None:
            if not isinstance(ref, str) or not ref or ref != ref.strip():
                return None
            row[field_name] = "*"
        if section == "collections":
            items = row.get("items", [])
            if not isinstance(items, list):
                return None
            for item in items:
                if not isinstance(item, dict) or item.get("object_id") is None:
                    continue
                obj = item["object_id"]
                if not isinstance(obj, str) or not obj or obj != obj.strip():
                    return None
                node = item.get("node")
                if isinstance(node, dict) and "objectId" in node:
                    if node["objectId"] != obj:
                        return None
                    node["objectId"] = "*"
                item["object_id"] = "*"
    return signature(rows)


_OUTPUTS = {
    "nodes": ("nodes",), "collections": ("collections", "items"), "table_rows": ("table_rows",),
    "vulnerabilities": ("groups", "vulnerabilities"), "search": ("search", "catalog"),
    "inventory": ("inventory",), "links": ("links",),
}
_TABLES = {
    "nodes": "nodes", "collections": "collections", "items": "collection_items",
    "table_rows": "table_rows", "groups": "vulnerability_groups", "vulnerabilities": "vulnerabilities",
    "search": "search_fields", "catalog": "search_field_catalog", "inventory": "software_inventory",
}


def sizes(conn: Connection[Row], asset_id: str, sections: set[str] | None = None) -> Row:
    # Count the actual outputs, including both halves of the search index.
    # A missing row must force a repair even when the input hash matches.
    wanted = {k for section, keys in _OUTPUTS.items() if sections is None or section in sections for k in keys}
    queries = [f"(SELECT count(*) FROM asset_card_{table} WHERE asset_id=%(id)s) AS {key}"
               for key, table in _TABLES.items() if key in wanted]
    if "links" in wanted:
        queries.append("""(SELECT count(*) FROM asset_card_vulnerability_passports l
            JOIN asset_card_vulnerabilities f ON f.id=l.asset_vulnerability_id WHERE f.asset_id=%(id)s) AS links""")
    row = conn.execute("SELECT " + ", ".join(queries), {"id": asset_id}).fetchone()
    assert row is not None
    return row


@dataclass
class SaveState:
    asset_id: str
    previous_seen: str | None = None
    previous: Row = field(default_factory=dict)
    current: Row = field(default_factory=dict)
    expected_counts: Row = field(default_factory=dict)
    counts: Row = field(default_factory=dict)
    documents: dict[str, str] = field(default_factory=dict)
    reasons: dict[str, str] = field(default_factory=dict)
    finding_counts: dict[str, int] = field(default_factory=dict)
    row_changes: dict[str, int] = field(default_factory=dict)
    prior_remote: str | None = None
    initial_reason: str = "new_card"
    written: set[str] = field(default_factory=set)
    references: set[str] = field(default_factory=set)
    stages: dict[str, float] = field(default_factory=dict)
    _start: float = field(default_factory=perf_counter)

    def mark(self, stage: str) -> None:
        now = perf_counter()
        self.stages[stage] = round((now - self._start) * 1000, 2)
        self._start = now

    def load(self, conn: Connection[Row]) -> None:
        from ...core.config import get_settings

        # Read the marker only after acquiring the parent lock. A competing
        # writer can commit a newer marker while this transaction waits.
        card = conn.execute("""
            SELECT last_seen,software_inventory_updated_at,stats_json,root_json
            FROM asset_cards WHERE asset_id=%s FOR UPDATE
        """, (self.asset_id,)).fetchone()
        if not card:
            return
        stats = json_loads(card["stats_json"], {})
        if isinstance(stats, dict) and stats.get("complete") is True and not stats.get("warnings"):
            root = json_loads(card["root_json"], {})
            self.prior_remote = stats.get("remote_asset_id") or (root.get("objectId") if isinstance(root, dict) else None)
        if not get_settings().asset_card_reuse_sections:
            self.initial_reason = "disabled"
            return
        self.previous_seen = card["last_seen"]
        self.initial_reason = "missing_or_stale_marker"
        state = conn.execute("""
            SELECT signatures,sizes FROM asset_card_save_state WHERE asset_id=%s AND saved_at=%s
        """, (self.asset_id, self.previous_seen)).fetchone()
        if not state:
            return
        self.previous = state["signatures"]
        self.expected_counts = state["sizes"]
        self.initial_reason = "invalidated"
        self.mark("load_marker")
        if card["software_inventory_updated_at"] is None:
            self.previous.pop("inventory", None)
            self.reasons["inventory"] = "missing_timestamp"

    def verify_reuse(self, conn: Connection[Row], card: Row) -> None:
        # Changed documents are always written and counted after the merge.
        # Search and inventory may still be reused after a source edit, so
        # validate both when their output markers are available.
        candidates = (set(_OUTPUTS).intersection(self.previous) - self.written) | self.references
        if "vulnerabilities" not in candidates:
            candidates.discard("links")
        if not candidates:
            return
        self.counts = sizes(conn, self.asset_id, candidates)
        self.mark("counts_before")
        for section in candidates:
            for key in _OUTPUTS[section]:
                if self.expected_counts.get(key) == self.counts[key]:
                    continue
                self.previous.pop(section, None)
                self.reasons[section] = f"count_mismatch:{key}"
                self.references.discard(section)
                if section in SECTIONS:
                    self.documents[section] = _document(card, section)
                    self.written.add(section)
                break

    def inputs(self, card: Row, root: Row, data: Row) -> None:
        self.current["inventory_version"] = INVENTORY_VERSION
        if self.changed("inventory_version"):
            self.previous.pop("inventory", None)
        # Object keys are unordered. Array positions, object IDs and all
        # other persisted fields remain significant. Reuse the serialized
        # document on a miss, without a second full traversal on a hit.
        for key in SECTIONS:
            document = _document(card, key)
            digest = hashlib.sha256(document.encode())
            if key == "vulnerabilities":
                digest.update(json.dumps((card.get("stats") or {}).get("complete")).encode())
            self.current[key] = f"{CACHE_VERSION}:" + digest.hexdigest()
            if self.changed(key):
                self.documents[key] = document
                if key in self.previous:
                    self.reasons[key] = ("content_changed" if str(self.previous[key]).startswith(f"{CACHE_VERSION}:")
                                         else "version_changed")
                else:
                    self.reasons.setdefault(key, self.initial_reason)
            else:
                self.reasons[key] = "reused"
            if key != "vulnerabilities":
                content = key + "_content"
                if not self.changed(key) and content in self.previous:
                    self.current[content] = self.previous[content]
                else:
                    self.current[content] = _structure_content(key, document)
                if (self.reasons[key] == "content_changed" and self.current[content] and not self.changed(content)
                        and self.prior_remote and card.get("asset_id") and self.prior_remote != card["asset_id"]
                        and (card.get("stats") or {}).get("complete") is True):
                    self.references.add(key)
                    self.reasons[key] = "references_only"
        self.mark("prepare_documents")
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
        self.written.update(self.documents)

    def changed(self, key: str) -> bool:
        return key not in self.previous or self.previous[key] != self.current.get(key)

    def search_action(self, fields: list[tuple[Any, ...]]) -> str:
        # A rebuilt projection may differ only by the remote summary ID.
        # A missing marker (including a repair) must force the full write.
        identity = [r for r in fields if r[1] == "asset.assetId"]
        self.current["search_body"] = signature((SEARCH_VERSION, [r for r in fields if r[1] != "asset.assetId"]))
        self.current["search_id"] = signature(identity)
        self.current["single_search_id"] = (
            len(identity) == 1 and identity[0][:4] == ("asset", "asset.assetId", "assetId", "text")
        )
        if "search" not in self.previous or self.changed("search_body"):
            return "full"
        if not self.changed("search_id"):
            return "reuse"
        if self.current["single_search_id"] and self.previous.get("single_search_id"):
            return "identity"
        return "full"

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
        # The parent is locked. Only outputs written since load need a
        # second count. Keep the independent completeness check for findings.
        counts = self.counts.copy()
        self.mark("publish_events")
        if self.written:
            counts.update(sizes(conn, self.asset_id, self.written))
            self.mark("counts_after")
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
