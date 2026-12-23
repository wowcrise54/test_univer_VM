from __future__ import annotations

import base64
import json
from typing import Any
from urllib.parse import quote

from .search_patterns import contains_literal

from ..persistence import connection, schema

_PRIORITY = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_RETRYABLE_OPERATION_KINDS = {"asset_card_build", "passport_detail_sync", "automation_run"}


def _iso(value: Any) -> str | None:
    return value.isoformat() if hasattr(value, "isoformat") else (str(value) if value is not None else None)


def encode_cursor(offset: int) -> str:
    return base64.urlsafe_b64encode(json.dumps({"offset": max(0, offset)}).encode()).decode().rstrip("=")


def decode_cursor(value: str | None) -> int:
    if not value:
        return 0
    try:
        raw = value + "=" * (-len(value) % 4)
        parsed = json.loads(base64.urlsafe_b64decode(raw.encode()).decode())
        if not isinstance(parsed, dict) or not isinstance(parsed.get("offset"), int) or parsed["offset"] < 0:
            raise ValueError("Invalid cursor.")
        return max(0, int(parsed.get("offset", 0)))
    except (ValueError, TypeError, json.JSONDecodeError) as exc:
        raise ValueError("Invalid cursor.") from exc


class AttentionRepository:
    def __init__(self, *, stale_days: int = 14) -> None:
        self.stale_days = max(1, int(stale_days))

    def _rows(
        self, *, permissions: set[str], owner: str | None, kind: str | None, priority: str | None, prefix: int
    ) -> tuple[list[dict[str, Any]], int]:
        schema.init_db()
        result: list[dict[str, Any]] = []
        omitted = 0
        with connection.connect() as conn:
            if "remediation.read" in permissions and (not kind or kind == "case"):
                clauses = ["c.status IN ('open','in_progress')"]
                params: list[Any] = []
                if owner:
                    clauses.append("LOWER(COALESCE(c.assignee,''))=LOWER(%s)")
                    params.append(owner)
                priority_filter = ""
                if priority:
                    priority_filter = "WHERE priority=%s"
                    params.append(priority)
                # Only this prefix can contribute to the merged page. Keep the
                # window narrow and fetch titles after limiting the candidates.
                rows = conn.execute(
                    f"""WITH ranked AS (
                            SELECT c.case_id,c.due_at,c.updated_at,
                                   CASE WHEN lower(c.severity)='critical'
                                             OR (lower(c.severity)='high' AND c.due_at<NOW()) THEN 'critical'
                                        WHEN lower(c.severity)='high' OR c.due_at<NOW() THEN 'high'
                                        ELSE 'medium' END AS priority
                            FROM remediation_cases c WHERE {' AND '.join(clauses)}
                        ), candidates AS MATERIALIZED (
                            SELECT case_id,priority,COUNT(*) OVER () AS total FROM ranked
                            {priority_filter}
                            ORDER BY priority COLLATE "C",due_at NULLS LAST,updated_at,case_id COLLATE "C"
                            LIMIT %s
                        )
                        SELECT c.case_id,c.title,c.assignee,c.due_at,c.updated_at,p.priority,p.total,
                               (c.due_at IS NOT NULL AND c.due_at < NOW()) AS overdue
                        FROM candidates p JOIN remediation_cases c USING(case_id)""",
                    [*params, min(max(1, prefix), 2**63 - 1)],
                ).fetchall()
                if rows:
                    omitted = int(rows[0]["total"]) - len(rows)
                for row in rows:
                    item = dict(row)
                    result.append({
                        "id": str(item["case_id"]), "type": "case", "priority": item["priority"],
                        "title": item.get("title") or f"Remediation case {item['case_id']}",
                        "reason": "SLA просрочен" if item.get("overdue") else "Открытый remediation-кейс",
                        "owner": item.get("assignee"), "due_at": _iso(item.get("due_at")),
                        "action": "open_case", "href": f"/remediation?case={item['case_id']}",
                        "updated_at": _iso(item.get("updated_at")),
                    })
            if "operations.read" in permissions and (not kind or kind == "operation") and (not priority or priority == "high"):
                clauses = ["cleared_at IS NULL", "status IN ('failed','interrupted','completed_with_errors')"]
                params = []
                rows = conn.execute(
                    f"SELECT operation_id,kind,status,subject_label,updated_at,created_at,message FROM operations WHERE {' AND '.join(clauses)}",
                    params,
                ).fetchall()
                for row in rows:
                    item = dict(row)
                    result.append({
                        "id": str(item["operation_id"]), "type": "operation", "priority": "high",
                        "title": item.get("subject_label") or item.get("kind") or str(item["operation_id"]),
                        "reason": item.get("message") or f"Операция завершилась со статусом {item.get('status')}",
                        "owner": None, "due_at": None,
                        "action": "retry" if item.get("kind") in _RETRYABLE_OPERATION_KINDS else "open_operation",
                        "can_retry": item.get("kind") in _RETRYABLE_OPERATION_KINDS,
                        "href": f"/operations?operation={item['operation_id']}",
                        "updated_at": _iso(item.get("updated_at") or item.get("created_at")),
                    })
            if {"assets.read", "asset_cards.read"}.issubset(permissions) and (not kind or kind == "coverage") and (not priority or priority == "medium"):
                rows = conn.execute(
                    f"""WITH latest AS (SELECT DISTINCT ON (subject_id) subject_id,status,updated_at
                       FROM operations WHERE kind='asset_card_build' ORDER BY subject_id,created_at DESC)
                       SELECT COALESCE(card.asset_id,asset.mp_asset_id,asset.asset_key) AS asset_id,
                         COALESCE(card.display_name,asset.fqdn,asset.ip_address,asset.asset_key) AS display_name,
                         card.last_seen, card.asset_id IS NULL AS missing_card,
                         card.asset_id IS NOT NULL AND NULLIF(card.last_seen,'')::timestamptz < NOW()-INTERVAL '{self.stale_days} days' AS stale,
                         COALESCE(latest.status IN ('failed','interrupted','completed_with_errors'),FALSE) AS failed,
                         latest.updated_at
                       FROM assets asset FULL OUTER JOIN asset_cards card
                         ON card.asset_id=COALESCE(NULLIF(asset.mp_asset_id,''),asset.asset_key)
                       LEFT JOIN latest ON latest.subject_id=COALESCE(card.asset_id,asset.mp_asset_id,asset.asset_key)
                       WHERE card.asset_id IS NULL OR card.last_seen IS NULL OR
                         NULLIF(card.last_seen,'')::timestamptz < NOW()-INTERVAL '{self.stale_days} days' OR
                         latest.status IN ('failed','interrupted','completed_with_errors')"""
                ).fetchall()
                for row in rows:
                    item = dict(row)
                    reason = "Карточка отсутствует" if item.get("missing_card") else ("Карточка устарела" if item.get("stale") else "Последнее обновление завершилось ошибкой")
                    result.append({
                        "id": str(item.get("asset_id")), "type": "coverage", "priority": "medium",
                        "title": item.get("display_name") or str(item.get("asset_id")), "reason": reason,
                        "owner": None, "due_at": None, "action": "open_asset",
                        "href": f"/asset-cards/{item.get('asset_id')}", "updated_at": _iso(item.get("updated_at") or item.get("last_seen")),
                    })
            if "automations.read" in permissions and (not kind or kind == "automation") and (not priority or priority == "high"):
                rows = conn.execute(
                    "SELECT a.run_id,r.name AS runbook_name,a.status,a.updated_at,a.created_at FROM automation_runs a LEFT JOIN automation_runbooks r ON r.runbook_id=a.runbook_id WHERE a.status IN ('failed','warning','completed_with_warnings')"
                ).fetchall()
                for row in rows:
                    item = dict(row)
                    result.append({
                        "id": str(item["run_id"]), "type": "automation", "priority": "high",
                        "title": item.get("runbook_name") or str(item["run_id"]), "reason": f"Автоматизация: {item.get('status')}",
                        "owner": None, "due_at": None, "action": "open_automation",
                        "href": f"/automations/runs/{item['run_id']}", "updated_at": _iso(item.get("updated_at") or item.get("created_at")),
                    })
        result.sort(key=lambda item: (_PRIORITY.get(item["priority"], 9), item.get("due_at") is None, item.get("due_at") or "", item.get("updated_at") or "", item["id"]))
        return result, omitted

    def attention(self, *, permissions: set[str], limit: int, cursor: str | None, owner: str | None = None, kind: str | None = None, priority: str | None = None) -> dict[str, Any]:
        offset = decode_cursor(cursor)
        rows, omitted = self._rows(
            permissions=permissions, owner=owner, kind=kind, priority=priority, prefix=offset + limit
        )
        if kind:
            rows = [item for item in rows if item["type"] == kind]
        if priority:
            rows = [item for item in rows if item["priority"] == priority]
        page = rows[offset:offset + limit]
        total = len(rows) + omitted
        return {"items": page, "total": total, "next_cursor": encode_cursor(offset + limit) if offset + limit < total else None}

    def search(self, *, query: str, kind: str | None, permissions: set[str], limit: int, cursor: str | None) -> dict[str, Any]:
        schema.init_db()
        q = query.strip()
        if len(q) < 2:
            raise ValueError("Search query must contain at least two characters.")
        pattern = contains_literal(q)
        offset = decode_cursor(cursor)
        parts = []
        params: list[Any] = []
        for category, (permission, statement) in _SEARCH.items():
            if permission in permissions and kind in (None, category):
                parts.append(statement)
                params.extend([pattern] * statement.count("%s"))
        if not parts:
            return {"items": [], "next_cursor": None}
        # Only constant SQL projections enter the union. Page the combined set once.
        sql = " UNION ALL ".join(parts)
        with connection.connect() as conn:
            rows = conn.execute(
                f"""SELECT * FROM ({sql}) hits(type,id,title,subtitle,status,asset_id)
                    ORDER BY type, lower(title), id LIMIT %s OFFSET %s""",
                (*params, limit + 1, offset),
            ).fetchall()
        items = []
        for row in rows[:limit]:
            item = dict(row)
            asset = item.pop("asset_id")
            href = _PATHS[item["type"]] + quote(item["id"], safe="")
            if asset is not None:
                href += "&asset_id=" + quote(asset, safe="")
            items.append({**item, "href": href})
        return {"items": items, "next_cursor": encode_cursor(offset + limit) if len(rows) > limit else None}


_PATHS = {
    "asset": "/asset-cards?asset=",
    "vulnerability": "/vulnerabilities?finding=",
    "passport": "/passports?passport=",
    "task": "/tasks?task=",
    "case": "/remediation?case=",
    "operation": "/operations?operation=",
}

_SEARCH = {
    "asset": ("asset_cards.read", """
        SELECT 'asset',asset_id,coalesce(nullif(display_name,''),asset_id),
               coalesce(nullif(ip_address,''),fqdn),vulnerability_level::text,NULL::text
        FROM asset_cards WHERE asset_id ILIKE %s OR display_name ILIKE %s
        OR ip_address ILIKE %s OR fqdn ILIKE %s OR hostname ILIKE %s"""),
    "vulnerability": ("assets.read", """
        SELECT 'vulnerability',f.id::text,
               concat_ws(' · ',coalesce(nullif(f.cve_name,''),f.name,f.id::text),
                         coalesce(nullif(c.display_name,''),nullif(c.hostname,''),nullif(c.fqdn,''),c.asset_id),
                         nullif(c.ip_address,'')),
               concat_ws(' · ',f.name,g.name,'#' || f.id),f.severity,c.asset_id
        FROM asset_card_vulnerabilities f JOIN asset_cards c ON c.asset_id=f.asset_id
        LEFT JOIN asset_card_vulnerability_groups g ON g.id=f.group_id
        WHERE f.cve_name ILIKE %s OR f.name ILIKE %s OR f.vulnerability_id ILIKE %s"""),
    "passport": ("passports.read", """
        SELECT 'passport',internal_id,coalesce(nullif(external_id,''),internal_id),
               concat_ws(' · ',name,package_id,package_version),severity,NULL::text
        FROM vulnerability_passports WHERE internal_id ILIKE %s OR external_id ILIKE %s
        OR name ILIKE %s OR package_id ILIKE %s OR package_version ILIKE %s OR cves_json ILIKE %s"""),
    "task": ("tasks.read", """
        SELECT 'task',mp_task_id,coalesce(name,mp_task_id),status,status,NULL::text FROM scan_tasks
        WHERE deleted_at IS NULL AND (mp_task_id ILIKE %s OR name ILIKE %s)"""),
    "case": ("remediation.read", """
        SELECT 'case',case_id,coalesce(title,case_id),status,severity,NULL::text FROM remediation_cases
        WHERE status <> 'resolved' AND (case_id ILIKE %s OR title ILIKE %s)"""),
    "operation": ("operations.read", """
        SELECT 'operation',operation_id,coalesce(subject_label,kind,operation_id),kind,status,NULL::text FROM operations
        WHERE cleared_at IS NULL AND (operation_id ILIKE %s OR trace_id ILIKE %s OR subject_label ILIKE %s)"""),
}
