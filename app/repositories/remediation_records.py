from __future__ import annotations

from typing import Any

from ..persistence import connection


def _iso(value: Any) -> str | None:
    if value is None:
        return None
    return value.isoformat() if hasattr(value, "isoformat") else str(value)


def _case(row: dict[str, Any]) -> dict[str, Any]:
    result = dict(row)
    for key in (
        "due_at",
        "risk_expires_at",
        "first_seen_at",
        "last_seen_at",
        "resolved_at",
        "reopened_at",
        "created_at",
        "updated_at",
        "exception_expires_at",
        "resolution_confirmed_at",
    ):
        result[key] = _iso(result.get(key))
    if result.get("cvss_score") is not None:
        result["cvss_score"] = float(result["cvss_score"])
    result["overdue"] = bool(result.get("overdue"))
    result["near_due"] = bool(result.get("near_due"))
    if result.get("status") == "risk_accepted":
        result["risk_reason"] = result.get("exception_reason") or result.get("risk_reason")
        result["risk_expires_at"] = result.get("exception_expires_at") or result.get("risk_expires_at")
    return result


def _snapshot_revision(scope: str) -> int:
    with connection.connect() as conn:
        row = conn.execute("""
            SELECT COALESCE(sum(CASE WHEN %s='coverage' THEN coverage ELSE remediation END),0) AS revision
            FROM snapshot_revisions
        """, (scope,)).fetchone()
        return int(row["revision"]) if row else 0
