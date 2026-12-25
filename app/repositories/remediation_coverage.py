from __future__ import annotations

from typing import Any

from ..persistence import connection
from .remediation_records import _snapshot_revision


class CoverageRepository:
    def snapshot_revision(self) -> int:
        return _snapshot_revision("coverage")

    BASE_SQL = """WITH latest_operation AS (
            SELECT DISTINCT ON (subject_id) subject_id,status,operation_id FROM operations
            WHERE kind='asset_card_build' ORDER BY subject_id,created_at DESC
        ), base AS (
            SELECT COALESCE(card.asset_id,NULLIF(asset.mp_asset_id,''),asset.asset_key) asset_id,
              COALESCE(card.display_name,asset.fqdn,asset.ip_address,asset.asset_key) display_name,
              COALESCE(card.ip_address,asset.ip_address) ip_address,COALESCE(card.fqdn,asset.fqdn) fqdn,
              card.last_seen,card.asset_id IS NULL missing_card,
              card.asset_id IS NOT NULL AND NULLIF(card.last_seen,'')::timestamptz < NOW()-(%s||' days')::interval stale,
              COALESCE(EXISTS(SELECT 1 FROM asset_card_vulnerability_groups g WHERE g.asset_id=card.asset_id AND g.truncated),FALSE) truncated,
              COALESCE(op.status IN ('failed','interrupted','completed_with_errors'),FALSE) last_refresh_failed,
              op.operation_id
            FROM assets asset FULL OUTER JOIN asset_cards card
              ON card.asset_id=COALESCE(NULLIF(asset.mp_asset_id,''),asset.asset_key)
            LEFT JOIN latest_operation op ON op.subject_id=COALESCE(card.asset_id,NULLIF(asset.mp_asset_id,''),asset.asset_key)
        )"""

    def list_assets(
        self, *, stale_days: int, q: str | None, issue: str | None, limit: int, offset: int
    ) -> dict[str, Any]:
        clauses: list[str] = []
        params: list[Any] = [stale_days]
        if q:
            clauses.append("(display_name ILIKE %s OR ip_address ILIKE %s OR fqdn ILIKE %s OR asset_id ILIKE %s)")
            params.extend([f"%{q}%"] * 4)
        issue_map = {
            "missing": "missing_card",
            "stale": "stale",
            "truncated": "truncated",
            "failed": "last_refresh_failed",
        }
        if issue in issue_map:
            clauses.append(issue_map[issue])
        where = "WHERE " + " AND ".join(clauses) if clauses else ""
        base_sql = self.BASE_SQL
        sql = f"""{base_sql} SELECT *, COUNT(*) OVER() total FROM base {where}
          ORDER BY (missing_card OR stale OR truncated OR last_refresh_failed) DESC,display_name,asset_id LIMIT %s OFFSET %s"""
        with connection.connect() as conn:
            rows = conn.execute(sql, (*params, limit, offset)).fetchall()
            if rows:
                total = int(rows[0]["total"])
            else:
                total_row = conn.execute(f"{base_sql} SELECT COUNT(*) AS total FROM base {where}", params).fetchone()
                total = int(total_row["total"] if total_row else 0)
        return {"rows": [dict(row) for row in rows], "total": total, "stale_days": stale_days}

    def summary(self, *, stale_days: int) -> dict[str, Any]:
        with connection.connect() as conn:
            row = conn.execute(
                f"""{self.BASE_SQL} SELECT
                  COUNT(*) AS total_assets,
                  COUNT(*) FILTER (WHERE NOT (missing_card OR stale OR truncated OR last_refresh_failed)) AS healthy_assets,
                  COUNT(*) FILTER (WHERE missing_card) AS missing_card,
                  COUNT(*) FILTER (WHERE stale) AS stale,
                  COUNT(*) FILTER (WHERE truncated) AS truncated,
                  COUNT(*) FILTER (WHERE last_refresh_failed) AS last_refresh_failed
                  FROM base""",
                (stale_days,),
            ).fetchone()
        counts = dict(row) if row else {}
        total = int(counts.get("total_assets") or 0)
        healthy = int(counts.get("healthy_assets") or 0)
        return {
            "total_assets": total,
            "healthy_assets": healthy,
            "coverage_percent": round(healthy * 100 / total, 1) if total else 100.0,
            "missing_card": int(counts.get("missing_card") or 0),
            "stale": int(counts.get("stale") or 0),
            "truncated": int(counts.get("truncated") or 0),
            "last_refresh_failed": int(counts.get("last_refresh_failed") or 0),
            "stale_days": stale_days,
        }
