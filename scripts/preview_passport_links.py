"""Run with python -m scripts.preview_passport_links. The CLI has no write mode."""

from __future__ import annotations

import argparse
import csv
import json
import sys
import time
from collections import Counter
from contextlib import ExitStack
from pathlib import Path
from typing import Any

from app.repositories.asset_cards.passport_preview import preview_batches

_FIELDS = (
    "finding_id", "action", "reason", "severity", "source_type", "os_family", "product",
    "installed", "cve_name", "bdu", "kb", "previous", "proposed", "old_package", "new_package",
    "old_external", "new_external", "previous_method", "match_method", "match_confidence", "version_status",
)


def _cell(value: Any) -> Any:
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def preview(limit: int, changes: Path | None = None) -> dict[str, Any]:
    counts: Counter[str] = Counter()
    reasons: Counter[tuple[str, str]] = Counter()
    methods: Counter[tuple[str, str]] = Counter()
    evidence: Counter[tuple[str, str]] = Counter()
    hosts: set[str] = set()
    started = time.monotonic()
    with ExitStack() as stack:
        writer = None
        if changes:
            out = stack.enter_context(changes.open("x", encoding="utf-8-sig", newline=""))
            writer = csv.writer(out, delimiter=";")
            writer.writerow(_FIELDS)
        for rows in preview_batches(limit):
            for row in rows:
                action = row["action"]
                counts[action] += 1
                reasons[action, row["reason"]] += 1
                methods[row["previous_method"] or "none", action] += 1
                if row["proposed"]:
                    evidence[row["match_confidence"], row["version_status"]] += 1
                if action != "keep":
                    hosts.add(row["asset_id"])
                    if writer:
                        writer.writerow([_cell(row[key]) for key in _FIELDS])
            print(f"{counts.total()} findings, {time.monotonic()-started:.1f}s", file=sys.stderr, flush=True)
    return {
        "read_only": True, "findings": counts.total(), "actions": dict(counts),
        "hosts_with_changes_or_gaps": len(hosts),
        "by_reason": {f"{a}/{b}": n for (a, b), n in sorted(reasons.items())},
        "by_previous_method": {f"{a}/{b}": n for (a, b), n in sorted(methods.items())},
        "evidence": {f"{a}/{b}": n for (a, b), n in sorted(evidence.items())},
        "seconds": round(time.monotonic()-started, 2),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--changes", type=Path, help="New CSV for differences and unresolved findings")
    parser.add_argument("--batch-size", type=int, default=5000)
    args = parser.parse_args()
    print(json.dumps(preview(args.batch_size, args.changes), indent=2))
