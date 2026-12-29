"""Compare two local card JSON objects without printing values or contacting MP VM."""
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any

from app.persistence.codecs import clean_value
from app.repositories.asset_cards.cards import RAW_KEYS
from app.repositories.asset_cards.save_state import SECTIONS, SaveState
from app.repositories.asset_cards.vulnerabilities import iter_asset_card_vulnerability_groups

_KNOWN = RAW_KEYS | {
    "asset_id", "objectId", "object_id", "parent_object_id", "collection_id", "collection_type",
    "vulnerability_instance_id", "vulnerability_id", "vulnerability_level", "vulnerabilities_count",
    "name", "path", "items", "groups", "sources", "data", "value", "type", "order", "level",
    "header", "stats", "timestamp", "updated_at", "count", "fetched_count", "truncated", "source",
    "display_name", "title", "kind", "status", "version", "package_name", "package_version",
    "fixed_version", "cve_name", "description_key", "cvss_score", "complete",
}


def _changes(old: Any, new: Any, path: str, counts: Counter[str]) -> None:
    if isinstance(old, dict) and isinstance(new, dict):
        if old.keys() == new.keys() and list(old) != list(new):
            counts[path + ".<key_order>"] += 1
        for key in old.keys() | new.keys():
            field = path + "." + (key if key in _KNOWN else "<other>")
            if key not in old or key not in new:
                counts[field] += 1
            elif key in RAW_KEYS:
                counts[field] += int(old[key] != new[key])
            else:
                _changes(old[key], new[key], field, counts)
    elif isinstance(old, list) and isinstance(new, list):
        if len(old) != len(new):
            counts[path + ".<length>"] += 1
        for a, b in zip(old, new, strict=False):
            _changes(a, b, path + "[]", counts)
    elif type(old) is not type(new) or old != new:
        counts[path] += 1


def _instances(card: dict[str, Any]) -> set[str]:
    return {
        instance
        for group in iter_asset_card_vulnerability_groups(card.get("vulnerabilities"))
        for item in group.get("items") or [] if isinstance(item, dict)
        if (instance := clean_value(item.get("vulnerability_instance_id")))
    }


def compare(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    before, after = _instances(old), _instances(new)
    original = SaveState("")
    root = old.get("root") or {}
    original.inputs(old, root, root.get("data") or {})
    stats = old.get("stats") or {}
    prior = stats.get("remote_asset_id") or root.get("objectId")
    state = SaveState("", previous=original.current,
                      prior_remote=prior if stats.get("complete") is True and not stats.get("warnings") else None)
    root = new.get("root") or {}
    state.inputs(new, root, root.get("data") or {})
    changes: Counter[str] = Counter()
    for key in SECTIONS:
        _changes(old.get(key), new.get(key), key, changes)
    for key in ("complete", "remote_asset_id"):
        _changes((old.get("stats") or {}).get(key), (new.get("stats") or {}).get(key), "stats." + key, changes)
    return {
        "distinct_instance_ids": {"before": len(before), "after": len(after), "shared": len(before & after)},
        "normalized_sections": state.reasons,
        "positional_changes": {key: n for key, n in changes.most_common() if n},
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    args = parser.parse_args()
    snapshots = [json.loads(path.read_text(encoding="utf-8-sig")) for path in (args.before, args.after)]
    print(json.dumps(compare(*snapshots), indent=2, sort_keys=True))
