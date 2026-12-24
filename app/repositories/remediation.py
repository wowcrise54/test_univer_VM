from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from ..persistence import codecs, connection
from .vulnerabilities import VULNERABILITY_SELECTOR_SQL

STATUSES = {"open", "in_progress", "risk_accepted", "false_positive", "resolved"}
SEVERITIES = {"critical", "high", "medium", "low", "unknown"}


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


class RemediationRepository:
    def snapshot_revision(self) -> int:
        return _snapshot_revision("remediation")

    def asset_ids(self) -> list[str]:
        with connection.connect() as conn:
            rows = conn.execute("SELECT asset_id FROM asset_cards ORDER BY asset_id").fetchall()
        return [str(row["asset_id"]) for row in rows]

    def ensure_daily_digest(self, *, webhook_enabled: bool, summary: dict[str, Any] | None = None) -> bool:
        summary = summary or self.summary()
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

    def policy(self) -> dict[str, Any]:
        with connection.connect() as conn:
            row = conn.execute("SELECT * FROM remediation_sla_policy WHERE policy_id=1").fetchone()
        assert row is not None
        result = dict(row)
        result["updated_at"] = _iso(result.get("updated_at"))
        return result

    def update_policy(self, values: dict[str, int], *, apply_to_open: bool) -> dict[str, Any]:
        columns = ("critical_days", "high_days", "medium_days", "low_days", "near_due_days")
        with connection.connect() as conn:
            current = conn.execute("SELECT * FROM remediation_sla_policy WHERE policy_id=1 FOR UPDATE").fetchone()
            assert current is not None
            merged = {key: int(values.get(key, current[key])) for key in columns}
            row = conn.execute(
                """UPDATE remediation_sla_policy SET critical_days=%s,high_days=%s,medium_days=%s,
                   low_days=%s,near_due_days=%s,updated_at=NOW() WHERE policy_id=1 RETURNING *""",
                tuple(merged[key] for key in columns),
            ).fetchone()
            if apply_to_open:
                conn.execute(
                    """WITH updated AS (UPDATE remediation_cases SET due_at = first_seen_at +
                       CASE severity WHEN 'critical' THEN (%s || ' days')::interval
                       WHEN 'high' THEN (%s || ' days')::interval
                       WHEN 'medium' THEN (%s || ' days')::interval
                       WHEN 'low' THEN (%s || ' days')::interval END,
                       version=version+1, updated_at=NOW()
                       WHERE status IN ('open','in_progress') AND manual_due=FALSE
                       RETURNING case_id,status)
                       INSERT INTO remediation_case_events(case_id,event_type,old_status,new_status,changes_json)
                       SELECT case_id,'policy_recalculated',status,status,'{"due_at":"recalculated"}'::jsonb FROM updated""",
                    (merged["critical_days"], merged["high_days"], merged["medium_days"], merged["low_days"]),
                )
        assert row is not None
        result = dict(row)
        result["updated_at"] = _iso(result["updated_at"])
        return result

    def expire_risk_acceptances(self) -> int:
        with connection.connect() as conn:
            expired = conn.execute(
                """WITH expired AS (
                   UPDATE remediation_cases c SET status='open', risk_reason=NULL, risk_expires_at=NULL,
                   exception_reason=NULL, exception_expires_at=NULL,
                   reopened_at=NOW(), resolved_at=NULL, due_at=NOW() + CASE c.severity
                     WHEN 'critical' THEN (p.critical_days || ' days')::interval
                     WHEN 'high' THEN (p.high_days || ' days')::interval
                     WHEN 'medium' THEN (p.medium_days || ' days')::interval
                     WHEN 'low' THEN (p.low_days || ' days')::interval END,
                   manual_due=FALSE, version=version+1, updated_at=NOW()
                   FROM remediation_sla_policy p
                   WHERE p.policy_id=1 AND c.status IN ('risk_accepted','false_positive')
                     AND COALESCE(c.exception_expires_at,c.risk_expires_at) <= NOW()
                   RETURNING c.case_id)
                   INSERT INTO remediation_case_events(case_id,event_type,old_status,new_status,changes_json)
                   SELECT case_id,'exception_expired','exception','open','{}' FROM expired"""
            )
            return expired.rowcount

    def list(self, **filters: Any) -> dict[str, Any]:
        self.expire_risk_acceptances()
        clauses: list[str] = []
        params: list[Any] = []
        status = filters.get("status")
        severity = filters.get("severity")
        if status:
            clauses.append("c.status=%s")
            params.append(status)
        if severity:
            clauses.append("c.severity=%s")
            params.append(severity)
        if filters.get("assignee"):
            clauses.append("LOWER(COALESCE(c.assignee,''))=LOWER(%s)")
            params.append(filters["assignee"])
        if filters.get("overdue"):
            clauses.append("c.status IN ('open','in_progress') AND c.due_at < NOW()")
        if filters.get("q"):
            clauses.append("(c.title ILIKE %s OR c.cve ILIKE %s OR c.asset_id ILIKE %s)")
            needle = f"%{filters['q']}%"
            params.extend((needle, needle, needle))
        where = "WHERE " + " AND ".join(clauses) if clauses else ""
        limit = max(1, min(int(filters.get("limit", 50)), 500))
        offset = max(0, int(filters.get("offset", 0)))
        with connection.connect() as conn:
            total_row = conn.execute(f"SELECT COUNT(*) AS count FROM remediation_cases c {where}", params).fetchone()
            rows = conn.execute(
                f"""WITH page AS MATERIALIZED (
                    SELECT c.case_id,
                     CASE WHEN c.status IN ('open','in_progress') AND c.due_at < NOW() THEN 0 ELSE 1 END AS urgency,
                     CASE c.severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3
                     WHEN 'low' THEN 4 ELSE 5 END AS priority, c.cvss_score, c.first_seen_at
                    FROM remediation_cases c JOIN asset_cards card ON card.asset_id=c.asset_id
                    {where}
                    ORDER BY urgency, priority, c.cvss_score DESC NULLS LAST, c.first_seen_at, c.case_id
                    LIMIT %s OFFSET %s
                )
                SELECT c.*, card.display_name, card.ip_address, card.fqdn,
                    (c.status IN ('open','in_progress') AND c.due_at < NOW()) AS overdue,
                    (c.status IN ('open','in_progress') AND c.due_at >= NOW()
                     AND c.due_at <= NOW() + (policy.near_due_days || ' days')::interval) AS near_due
                    FROM page JOIN remediation_cases c ON c.case_id=page.case_id
                    JOIN asset_cards card ON card.asset_id=c.asset_id
                    JOIN remediation_sla_policy policy ON policy.policy_id=1
                    ORDER BY page.urgency, page.priority, page.cvss_score DESC NULLS LAST,
                             page.first_seen_at, page.case_id""",
                (*params, limit, offset),
            ).fetchall()
        return {"rows": [_case(dict(row)) for row in rows], "total": int(total_row["count"] if total_row else 0)}

    def get(self, case_id: str) -> dict[str, Any] | None:
        self.expire_risk_acceptances()
        with connection.connect() as conn:
            row = conn.execute(
                """SELECT c.*, card.display_name, card.ip_address, card.fqdn,
                   (c.status IN ('open','in_progress') AND c.due_at < NOW()) AS overdue,
                   FALSE AS near_due FROM remediation_cases c JOIN asset_cards card ON card.asset_id=c.asset_id
                   WHERE c.case_id=%s""",
                (case_id,),
            ).fetchone()
            if not row:
                return None
            events = conn.execute(
                "SELECT * FROM remediation_case_events WHERE case_id=%s ORDER BY created_at DESC,event_id DESC",
                (case_id,),
            ).fetchall()
        result = _case(dict(row))
        result["events"] = [
            {**dict(event), "created_at": _iso(event["created_at"]), "changes": event["changes_json"]}
            for event in events
        ]
        return result

    def start_for_finding(
        self,
        *,
        asset_id: str,
        vulnerability_key: str,
        assignee: str | None,
        due_at: datetime | None,
        comment: str | None,
        resume_exception: bool,
    ) -> dict[str, Any]:
        selector = VULNERABILITY_SELECTOR_SQL
        case_id: str | None = None
        with connection.connect() as conn:
            finding = conn.execute(
                f"""
                SELECT DISTINCT ON ({selector})
                    {selector} AS vulnerability_key,
                    finding.name AS title,
                    finding.cve_name AS cve,
                    CASE
                        WHEN LOWER(TRIM(COALESCE(finding.severity, ''))) IN
                            ('critical', 'high', 'medium', 'low')
                        THEN LOWER(TRIM(finding.severity))
                        ELSE 'unknown'
                    END AS severity,
                    finding.cvss_score,
                    link.passport_internal_id
                FROM asset_card_vulnerabilities AS finding
                JOIN asset_card_vulnerability_groups AS vulnerability_group
                  ON vulnerability_group.id = finding.group_id
                LEFT JOIN asset_card_vulnerability_passports AS link
                  ON link.asset_vulnerability_id = finding.id
                WHERE finding.asset_id = %s
                  AND {selector} = %s
                ORDER BY
                    {selector},
                    finding.cvss_score DESC NULLS LAST,
                    link.passport_internal_id
                """,
                (asset_id, vulnerability_key),
            ).fetchone()
            if not finding:
                raise LookupError("FINDING_NOT_FOUND")

            current = conn.execute(
                """
                SELECT *
                FROM remediation_cases
                WHERE asset_id = %s AND vulnerability_key = %s
                FOR UPDATE
                """,
                (asset_id, vulnerability_key),
            ).fetchone()
            if not current:
                policy = conn.execute(
                    "SELECT * FROM remediation_sla_policy WHERE policy_id = 1"
                ).fetchone()
                severity = str(finding["severity"])
                raw_days = (
                    policy.get(f"{severity}_days")
                    if policy and severity != "unknown"
                    else None
                )
                initial_due_at = (
                    datetime.now(UTC).replace(microsecond=0)
                    + timedelta(days=int(raw_days))
                    if raw_days is not None
                    else None
                )
                generated_case_id = hashlib.md5(
                    f"{asset_id}\x1f{vulnerability_key}".encode(),
                    usedforsecurity=False,
                ).hexdigest()
                inserted = conn.execute(
                    """
                    INSERT INTO remediation_cases (
                        case_id, asset_id, vulnerability_key, title, cve,
                        severity, cvss_score, passport_internal_id, due_at
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                    -- No conflict target: case_id is derived from the same pair, so a
                    -- concurrent insert can trip the primary key before the pair index.
                    ON CONFLICT DO NOTHING
                    RETURNING *
                    """,
                    (
                        generated_case_id,
                        asset_id,
                        vulnerability_key,
                        finding["title"],
                        finding["cve"],
                        severity,
                        finding["cvss_score"],
                        finding["passport_internal_id"],
                        initial_due_at,
                    ),
                ).fetchone()
                if inserted:
                    current = inserted
                    conn.execute(
                        """
                        INSERT INTO remediation_case_events (
                            case_id, event_type, new_status, changes_json
                        )
                        VALUES (
                            %s, 'finding_created', 'open',
                            %s::jsonb
                        )
                        """,
                        (
                            inserted["case_id"],
                            json.dumps(
                                {
                                    "source": "vulnerabilities",
                                    "severity": severity,
                                    "cve": finding["cve"],
                                    "title": finding["title"],
                                },
                                default=str,
                            ),
                        ),
                    )
                else:
                    current = conn.execute(
                        """
                        SELECT *
                        FROM remediation_cases
                        WHERE asset_id = %s AND vulnerability_key = %s
                        FOR UPDATE
                        """,
                        (asset_id, vulnerability_key),
                    ).fetchone()
            if not current:
                raise LookupError("FINDING_NOT_FOUND")

            current_status = str(current["status"])
            if current_status in {"risk_accepted", "false_positive"} and not resume_exception:
                raise ValueError(
                    "Explicit confirmation is required to resume a case with an active exception."
                )
            case_id = str(current["case_id"])
            if current_status == "in_progress" and assignee is None and due_at is None:
                return self.get(case_id) or _case(dict(current))

            assignments = [
                "title = %s",
                "cve = %s",
                "severity = %s",
                "cvss_score = %s",
                "passport_internal_id = %s",
                "last_seen_at = NOW()",
                "status = 'in_progress'",
                "resolved_at = NULL",
                "risk_reason = NULL",
                "risk_expires_at = NULL",
                "exception_reason = NULL",
                "exception_expires_at = NULL",
                "version = version + 1",
                "updated_at = NOW()",
            ]
            params: list[Any] = [
                finding["title"],
                finding["cve"],
                finding["severity"],
                finding["cvss_score"],
                finding["passport_internal_id"],
            ]
            if current_status == "resolved":
                assignments.append("reopened_at = NOW()")
                conn.execute(
                    """
                    INSERT INTO remediation_case_events (
                        case_id, event_type, old_status, new_status, changes_json
                    )
                    VALUES (
                        %s, 'finding_reappeared', 'resolved', 'in_progress',
                        %s::jsonb
                    )
                    """,
                    (
                        case_id,
                        json.dumps(
                            {
                                "source": "vulnerabilities",
                                "severity": finding["severity"],
                                "cve": finding["cve"],
                                "title": finding["title"],
                            },
                            default=str,
                        ),
                    ),
                )
            if assignee is not None:
                assignments.append("assignee = %s")
                params.append(assignee or None)
            if current_status == "resolved" and due_at is None:
                policy = conn.execute(
                    "SELECT * FROM remediation_sla_policy WHERE policy_id = 1"
                ).fetchone()
                severity = str(finding["severity"])
                raw_days = (
                    policy.get(f"{severity}_days")
                    if policy and severity != "unknown"
                    else None
                )
                reopened_due_at = (
                    datetime.now(UTC).replace(microsecond=0)
                    + timedelta(days=int(raw_days))
                    if raw_days is not None
                    else None
                )
                assignments.extend(("due_at = %s", "manual_due = FALSE"))
                params.append(reopened_due_at)
            elif due_at is not None:
                assignments.extend(("due_at = %s", "manual_due = TRUE"))
                params.append(due_at)
            updated = conn.execute(
                f"""
                UPDATE remediation_cases
                SET {", ".join(assignments)}
                WHERE case_id = %s
                RETURNING *
                """,
                (*params, case_id),
            ).fetchone()
            assert updated is not None
            changes = {
                "status": "in_progress",
                "assignee": assignee,
                "due_at": _iso(due_at),
            }
            conn.execute(
                """
                INSERT INTO remediation_case_events (
                    case_id, event_type, old_status, new_status,
                    changes_json, comment
                )
                VALUES (
                    %s, 'operator_update', %s, 'in_progress', %s::jsonb, %s
                )
                """,
                (
                    case_id,
                    current_status,
                    json.dumps(changes, default=str),
                    comment,
                ),
            )
        if case_id is None:
            raise LookupError("FINDING_NOT_FOUND")
        result = self.get(case_id)
        if not result:
            raise LookupError("FINDING_NOT_FOUND")
        return result

    def update(
        self, case_id: str, changes: dict[str, Any], *, expected_version: int, comment: str | None
    ) -> dict[str, Any] | None:
        allowed = {"status", "assignee", "due_at", "risk_reason", "risk_expires_at",
                   "exception_reason", "exception_expires_at"}
        clean = {key: value for key, value in changes.items() if key in allowed}
        assignments: list[str] = []
        params: list[Any] = []
        for key, value in clean.items():
            assignments.append(f"{key}=%s")
            params.append(value or None)
        if "due_at" in clean:
            assignments.append("manual_due=TRUE")
        if not assignments and not comment:
            return self.get(case_id)
        with connection.connect() as conn:
            old = conn.execute("SELECT * FROM remediation_cases WHERE case_id=%s FOR UPDATE", (case_id,)).fetchone()
            if not old:
                return None
            if int(old["version"]) != expected_version:
                raise RuntimeError("VERSION_CONFLICT")
            if assignments:
                row = conn.execute(
                    f"UPDATE remediation_cases SET {','.join(assignments)},version=version+1,updated_at=NOW() "
                    "WHERE case_id=%s RETURNING *",
                    (*params, case_id),
                ).fetchone()
            else:
                row = old
            assert row is not None
            conn.execute(
                """INSERT INTO remediation_case_events(case_id,event_type,old_status,new_status,changes_json,comment)
                   VALUES (%s,'operator_update',%s,%s,%s::jsonb,%s)""",
                (case_id, old["status"], row["status"], json.dumps(clean, default=str), comment),
            )
        return self.get(case_id)

    def summary(self) -> dict[str, Any]:
        self.expire_risk_acceptances()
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

    def resolution_stats(self, *, days: int, recent_limit: int = 10) -> dict[str, Any]:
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

    def reconcile_asset(self, asset_id: str, *, stale_days: int) -> dict[str, int]:
        now = datetime.now(UTC)
        selector = VULNERABILITY_SELECTOR_SQL
        with connection.connect() as conn:
            policy = conn.execute("SELECT * FROM remediation_sla_policy WHERE policy_id=1").fetchone()
            card = conn.execute("SELECT * FROM asset_cards WHERE asset_id=%s", (asset_id,)).fetchone()
            if not card or not policy:
                return {"created": 0, "reopened": 0, "resolved": 0}
            rows = conn.execute(
                f"""SELECT DISTINCT ON ({selector}) {selector} AS vulnerability_key, finding.name AS title,
                   finding.cve_name AS cve, CASE WHEN LOWER(TRIM(COALESCE(finding.severity,''))) IN
                   ('critical','high','medium','low') THEN LOWER(TRIM(finding.severity)) ELSE 'unknown' END severity,
                   finding.cvss_score, link.passport_internal_id
                   FROM asset_card_vulnerabilities finding
                   JOIN asset_card_vulnerability_groups vulnerability_group ON vulnerability_group.id=finding.group_id
                   LEFT JOIN asset_card_vulnerability_passports link ON link.asset_vulnerability_id=finding.id
                   WHERE finding.asset_id=%s ORDER BY {selector}, finding.cvss_score DESC NULLS LAST, link.passport_internal_id""",
                (asset_id,),
            ).fetchall()
            existing_rows = conn.execute(
                "SELECT * FROM remediation_cases WHERE asset_id=%s FOR UPDATE", (asset_id,)
            ).fetchall()
            existing = {row["vulnerability_key"]: row for row in existing_rows}
            current_keys: set[str] = set()
            created = reopened = resolved = 0
            existing_updates: list[tuple[Any, ...]] = []
            new_cases: list[tuple[Any, ...]] = []
            reopened_case_ids: list[str] = []
            for finding in rows:
                key = finding["vulnerability_key"]
                current_keys.add(key)
                old = existing.get(key)
                if old:
                    # Written below in bulk: one statement per asset instead of one
                    # per finding (an asset can own thousands of findings, and the
                    # startup walk visits every asset).
                    existing_updates.append(
                        (
                            old["case_id"],
                            finding["title"],
                            finding["cve"],
                            finding["severity"],
                            None if finding["cvss_score"] is None else str(finding["cvss_score"]),
                            finding["passport_internal_id"],
                        )
                    )
                    if old["status"] == "resolved":
                        reopened += 1
                        reopened_case_ids.append(old["case_id"])
                    continue
                severity = finding["severity"]
                raw_days = policy.get(f"{severity}_days") if severity != "unknown" else None
                days = int(raw_days) if raw_days is not None else None
                due_at = now.replace(microsecond=0) if days is not None else None
                if due_at is not None:
                    from datetime import timedelta

                    assert days is not None
                    due_at += timedelta(days=days)
                case_id = __import__("hashlib").md5(f"{asset_id}\x1f{key}".encode(), usedforsecurity=False).hexdigest()
                new_cases.append(
                    (
                        case_id,
                        asset_id,
                        key,
                        finding["title"],
                        finding["cve"],
                        severity,
                        None if finding["cvss_score"] is None else str(finding["cvss_score"]),
                        finding["passport_internal_id"],
                        due_at,
                    ),
                )
            created = len(new_cases)
            for offset in range(0, created, 5000):
                columns = [list(column) for column in zip(*new_cases[offset : offset + 5000], strict=True)]
                conn.execute(
                    """WITH inserted AS (
                           INSERT INTO remediation_cases(case_id,asset_id,vulnerability_key,title,cve,severity,
                                                         cvss_score,passport_internal_id,due_at)
                           SELECT * FROM unnest(%s::text[],%s::text[],%s::text[],%s::text[],%s::text[],
                                                %s::text[],%s::numeric[],%s::text[],%s::timestamptz[])
                           RETURNING case_id
                       )
                       INSERT INTO remediation_case_events(case_id,event_type,new_status)
                       SELECT case_id,'finding_created','open' FROM inserted""",
                    columns,
                )
            # Sorted so concurrent writers lock the rows in the same order.
            existing_updates.sort(key=lambda item: item[0])
            for offset in range(0, len(existing_updates), 5000):
                columns = [list(column) for column in zip(*existing_updates[offset : offset + 5000], strict=True)]
                conn.execute(
                    """UPDATE remediation_cases AS target SET title=incoming.title,cve=incoming.cve,
                       severity=incoming.severity,cvss_score=incoming.cvss_score::numeric,
                       passport_internal_id=incoming.passport_internal_id,last_seen_at=NOW(),
                       status=CASE WHEN target.status='resolved' THEN 'open' ELSE target.status END,
                       resolved_at=CASE WHEN target.status='resolved' THEN NULL ELSE target.resolved_at END,
                       reopened_at=CASE WHEN target.status='resolved' THEN NOW() ELSE target.reopened_at END,
                       due_at=CASE WHEN target.status='resolved' THEN NOW()+CASE incoming.severity
                         WHEN 'critical' THEN (%s||' days')::interval
                         WHEN 'high' THEN (%s||' days')::interval WHEN 'medium' THEN (%s||' days')::interval
                         WHEN 'low' THEN (%s||' days')::interval END ELSE target.due_at END,
                       version=target.version+1,updated_at=NOW()
                       FROM unnest(%s::text[],%s::text[],%s::text[],%s::text[],%s::text[],%s::text[])
                         AS incoming(case_id,title,cve,severity,cvss_score,passport_internal_id)
                       WHERE target.case_id=incoming.case_id""",
                    (
                        policy["critical_days"],
                        policy["high_days"],
                        policy["medium_days"],
                        policy["low_days"],
                        *columns,
                    ),
                )
            if reopened_case_ids:
                conn.execute(
                    """INSERT INTO remediation_case_events(case_id,event_type,old_status,new_status)
                       SELECT unnest(%s::text[]),'finding_reappeared','resolved','open'""",
                    (reopened_case_ids,),
                )
            truncated = conn.execute(
                "SELECT EXISTS(SELECT 1 FROM asset_card_vulnerability_groups WHERE asset_id=%s AND truncated) AS value",
                (asset_id,),
            ).fetchone()
            last_seen = datetime.fromisoformat(str(card["last_seen"]).replace("Z", "+00:00"))
            complete = (
                not bool(truncated["value"] if truncated else True)
                and (now - last_seen.astimezone(UTC)).days < stale_days
            )
            if complete:
                absent = [
                    old["case_id"] for key, old in existing.items()
                    if key not in current_keys and old["status"] not in {"resolved", "false_positive"}
                ]
                # The earlier SELECT FOR UPDATE holds these rows until the event snapshot is saved.
                for offset in range(0, len(absent), 5000):
                    result = conn.execute(
                        """WITH previous AS MATERIALIZED (
                               SELECT case_id,status,severity,cve,title,asset_id FROM remediation_cases
                               WHERE case_id=ANY(%s::text[])
                           ), closed AS (
                               UPDATE remediation_cases c SET status='resolved',resolved_at=NOW(),
                                      version=c.version+1,updated_at=NOW()
                               FROM previous p WHERE c.case_id=p.case_id
                               RETURNING c.case_id,p.status,p.severity,p.cve,p.title,p.asset_id
                           )
                           INSERT INTO remediation_case_events(case_id,event_type,old_status,new_status,changes_json)
                           SELECT case_id,'finding_absent',status,'resolved',
                                  jsonb_build_object('severity',severity,'cve',cve,'title',title,'asset_id',asset_id)
                           FROM closed""",
                        (absent[offset : offset + 5000],),
                    )
                    resolved += result.rowcount
        return {"created": created, "reopened": reopened, "resolved": resolved}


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
