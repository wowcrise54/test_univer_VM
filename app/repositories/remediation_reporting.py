from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from ..persistence import codecs, connection
from .remediation_records import _case, _iso


def ensure_daily_digest(*, webhook_enabled: bool, summary: dict[str, Any] | None = None) -> bool:
    summary = summary or read_summary()
    if not summary.get("overdue") and not summary.get("near_due"):
        return False
    day = datetime.now(UTC).date().isoformat()
    notification_id = f"remediation-digest:{day}"
    details = {key: summary.get(key) for key in ("open", "overdue", "near_due")}
    with connection.connect() as conn:
        row = conn.execute(
            """INSERT INTO notifications(notification_id,level,title,message,event_type,details_json,created_at)
               VALUES (%s,'warning','Контроль сроков устранения',%s,'remediation.daily_digest',%s,NOW())
               ON CONFLICT(notification_id) DO NOTHING RETURNING notification_id""",
            (
                notification_id,
                f"Открыто: {summary.get('open', 0)}, просрочено: {summary.get('overdue', 0)}, скоро срок: {summary.get('near_due', 0)}.",
                json.dumps(details),
            ),
        ).fetchone()
        if row and webhook_enabled:
            conn.execute(
                """INSERT INTO webhook_deliveries(delivery_id,notification_id,attempt,status,next_attempt_at,created_at,updated_at)
                   VALUES (%s,%s,0,'pending',%s,%s,%s)""",
                (str(uuid.uuid4()), notification_id, codecs.now_utc(), codecs.now_utc(), codecs.now_utc()),
            )
    return row is not None


def read_summary() -> dict[str, Any]:
    with connection.connect() as conn:
        row = conn.execute(
            """SELECT COUNT(*) FILTER (WHERE status IN ('open','in_progress')) AS open,
               COUNT(*) FILTER (WHERE status IN ('open','in_progress') AND due_at < NOW()) AS overdue,
               COUNT(*) FILTER (WHERE status IN ('open','in_progress') AND due_at >= NOW()
                 AND due_at <= (SELECT NOW() + (near_due_days || ' days')::interval
                                FROM remediation_sla_policy WHERE policy_id=1)) AS near_due,
               COUNT(*) FILTER (WHERE status='risk_accepted') AS risk_accepted,
               COUNT(*) FILTER (WHERE status='resolved' AND resolved_at >= NOW()-INTERVAL '30 days') AS resolved_30d,
               ROUND(AVG(EXTRACT(EPOCH FROM (resolved_at-first_seen_at))/86400)
                 FILTER (WHERE resolved_at IS NOT NULL),1) AS mean_time_to_resolve_days
               FROM remediation_cases
               WHERE EXISTS (SELECT 1 FROM remediation_sla_policy WHERE policy_id=1)"""
        ).fetchone()
    return (
        dict(row)
        if row
        else {
            "open": 0,
            "overdue": 0,
            "near_due": 0,
            "risk_accepted": 0,
            "resolved_30d": 0,
            "mean_time_to_resolve_days": None,
        }
    )


def resolution_stats(*, days: int, recent_limit: int = 10) -> dict[str, Any]:
    period_days = max(1, min(int(days), 3650))
    recent_limit = max(1, min(int(recent_limit), 100))
    as_of = datetime.now(UTC)
    period_start = (as_of - timedelta(days=period_days - 1)).replace(
        hour=0,
        minute=0,
        second=0,
        microsecond=0,
    )
    with connection.connect() as conn:
        conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        summary = dict(
            conn.execute(
                """
                WITH resolutions AS (
                    SELECT
                        event.event_id,
                        event.created_at AS resolution_confirmed_at,
                        remediation.*
                    FROM remediation_case_events AS event
                    JOIN remediation_cases AS remediation
                      ON remediation.case_id = event.case_id
                    WHERE event.event_type = 'finding_absent'
                      AND event.created_at >= %s
                      AND event.created_at <= %s
                )
                SELECT
                    COUNT(*) AS confirmed_resolutions,
                    COUNT(DISTINCT case_id) AS resolved_cases,
                    COUNT(DISTINCT asset_id) AS resolved_hosts,
                    COUNT(DISTINCT vulnerability_key) AS resolved_vulnerabilities,
                    COUNT(DISTINCT case_id) FILTER (
                        WHERE status = 'resolved'
                    ) AS currently_resolved,
                    ROUND(
                        AVG(
                            EXTRACT(
                                EPOCH FROM (resolution_confirmed_at - first_seen_at)
                            ) / 86400
                        ),
                        1
                    ) AS mean_time_to_resolve_days
                FROM resolutions
                """,
                (period_start, as_of),
            ).fetchone()
            or {}
        )
        severity_rows = conn.execute(
            """
            SELECT
                COALESCE(
                    NULLIF(event.changes_json->>'severity', ''),
                    remediation.severity
                ) AS severity,
                COUNT(*) AS confirmed_resolutions,
                COUNT(DISTINCT remediation.case_id) AS resolved_cases
            FROM remediation_case_events AS event
            JOIN remediation_cases AS remediation
              ON remediation.case_id = event.case_id
            WHERE event.event_type = 'finding_absent'
              AND event.created_at >= %s
              AND event.created_at <= %s
            GROUP BY COALESCE(
                NULLIF(event.changes_json->>'severity', ''),
                remediation.severity
            )
            ORDER BY CASE COALESCE(
                NULLIF(event.changes_json->>'severity', ''),
                remediation.severity
            )
                WHEN 'critical' THEN 1
                WHEN 'high' THEN 2
                WHEN 'medium' THEN 3
                WHEN 'low' THEN 4
                ELSE 5
            END
            """,
            (period_start, as_of),
        ).fetchall()
        trend_rows = conn.execute(
            """
            WITH days AS (
                SELECT generate_series(
                    %s::date,
                    %s::date,
                    INTERVAL '1 day'
                )::date AS bucket_start
            )
            SELECT
                days.bucket_start,
                COUNT(event.event_id) AS confirmed_resolutions,
                COUNT(DISTINCT remediation.case_id) AS resolved_cases,
                COUNT(DISTINCT remediation.asset_id) AS resolved_hosts
            FROM days
            LEFT JOIN remediation_case_events AS event
              ON (event.created_at AT TIME ZONE 'UTC')::date = days.bucket_start
             AND event.event_type = 'finding_absent'
             AND event.created_at >= %s
             AND event.created_at <= %s
            LEFT JOIN remediation_cases AS remediation
              ON remediation.case_id = event.case_id
            GROUP BY days.bucket_start
            ORDER BY days.bucket_start
            """,
            (period_start, as_of, period_start, as_of),
        ).fetchall()
        recent_rows = conn.execute(
            """
            SELECT
                remediation.*,
                card.display_name,
                card.ip_address,
                card.fqdn,
                event.created_at AS resolution_confirmed_at,
                COALESCE(
                    NULLIF(event.changes_json->>'severity', ''),
                    remediation.severity
                ) AS resolution_severity,
                COALESCE(
                    NULLIF(event.changes_json->>'cve', ''),
                    remediation.cve
                ) AS resolution_cve,
                COALESCE(
                    NULLIF(event.changes_json->>'title', ''),
                    remediation.title
                ) AS resolution_title,
                FALSE AS overdue,
                FALSE AS near_due
            FROM remediation_case_events AS event
            JOIN remediation_cases AS remediation
              ON remediation.case_id = event.case_id
            LEFT JOIN asset_cards AS card
              ON card.asset_id = remediation.asset_id
            WHERE event.event_type = 'finding_absent'
              AND event.created_at >= %s
              AND event.created_at <= %s
            ORDER BY event.created_at DESC, event.event_id DESC
            LIMIT %s
            """,
            (period_start, as_of, recent_limit),
        ).fetchall()

    return {
        "period_days": period_days,
        "period_start": period_start.isoformat(),
        "as_of": as_of.isoformat(),
        "confirmed_resolutions": int(summary.get("confirmed_resolutions") or 0),
        "resolved_cases": int(summary.get("resolved_cases") or 0),
        "resolved_hosts": int(summary.get("resolved_hosts") or 0),
        "resolved_vulnerabilities": int(summary.get("resolved_vulnerabilities") or 0),
        "currently_resolved": int(summary.get("currently_resolved") or 0),
        "mean_time_to_resolve_days": (
            float(summary["mean_time_to_resolve_days"])
            if summary.get("mean_time_to_resolve_days") is not None
            else None
        ),
        "by_severity": [
            {
                "severity": row.get("severity") or "unknown",
                "confirmed_resolutions": int(
                    row.get("confirmed_resolutions") or 0
                ),
                "resolved_cases": int(row.get("resolved_cases") or 0),
            }
            for row in severity_rows
        ],
        "trend": [
            {
                "bucket_start": _iso(row.get("bucket_start")),
                "confirmed_resolutions": int(
                    row.get("confirmed_resolutions") or 0
                ),
                "resolved_cases": int(row.get("resolved_cases") or 0),
                "resolved_hosts": int(row.get("resolved_hosts") or 0),
            }
            for row in trend_rows
        ],
        "recent": [_case(dict(row)) for row in recent_rows],
    }
