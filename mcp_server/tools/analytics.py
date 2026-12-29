from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any
from urllib.parse import quote

from pydantic import Field

from ..shaping import render
from .inventory import AssetId


def register(tool: Any, client: Any, cap: int) -> None:
    @tool
    async def compare_host_snapshots(asset_id: AssetId,
                                     limit: Annotated[int, Field(ge=2, le=100)] = 20) -> str:
        """Compare oldest and newest saved compact card summaries in the selected history window."""
        data = await client.get(f"/api/asset-cards/{quote(asset_id, safe='')}/history", limit=limit)
        items = data.get("items") or []
        if len(items) < 2:
            return render({"asset_id": asset_id, "comparison_available": False, "snapshots": len(items)}, cap)
        before, after = items[-1], items[0]
        left, right = before.get("summary") or {}, after.get("summary") or {}
        changes = [{"field": k, "before": left.get(k), "after": right.get(k)}
                   for k in sorted(left.keys() | right.keys()) if left.get(k) != right.get(k)]
        return render({"asset_id": asset_id, "comparison_available": True, "from": before.get("captured_at"),
                       "to": after.get("captured_at"), "changes": changes,
                       "note": "Compact historical summaries, not complete per-finding snapshots."}, cap)

    @tool
    async def compare_vulnerability_snapshots(from_at: datetime, to_at: datetime) -> str:
        """Compare aggregate vulnerability totals from the first and last available historical snapshots."""
        data = await client.get("/api/vulnerabilities/trends",
                                **{"from": from_at.isoformat(), "to": to_at.isoformat(), "bucket": "day"})
        rows = data.get("rows") or []
        if len(rows) < 2 or rows[0].get("snapshot_at") == rows[-1].get("snapshot_at"):
            return render({"comparison_available": False, "note": "Two distinct snapshots are required."}, cap)
        before, after = rows[0], rows[-1]
        left, right = before["totals"], after["totals"]
        delta = {key: right[key] - left[key] for key in left.keys() & right.keys()
                 if type(left[key]) in (int, float) and type(right[key]) in (int, float)}
        return render({"comparison_available": True, "before": before, "after": after, "delta": delta,
                       "note": "Aggregate change only; cannot establish which individual findings were fixed."}, cap)

    @tool
    async def get_remediation_case(case_id: Annotated[str, Field(min_length=1, max_length=500)]) -> str:
        """Read an existing remediation case and its saved details."""
        return render(await client.get(f"/api/remediation/cases/{quote(case_id, safe='')}"), cap)

    @tool
    async def get_remediation_policy() -> str:
        """Read remediation SLA policy."""
        return render(await client.get("/api/remediation/policy"), cap)

    @tool
    async def get_remediation_efficiency(days: Annotated[int, Field(ge=1, le=3650)] = 30) -> str:
        """Read resolution statistics for a period; no case is changed."""
        return render(await client.get("/api/remediation/resolution-stats", days=days), cap)
