from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

from ..persistence import connection
from . import remediation_reconcile, remediation_reporting, remediation_sla
from .remediation_coverage import CoverageRepository as CoverageRepository
from .remediation_records import _case, _iso, _snapshot_revision
from .vulnerabilities import VULNERABILITY_SELECTOR_SQL

STATUSES = {"open", "in_progress", "risk_accepted", "false_positive", "resolved"}
SEVERITIES = {"critical", "high", "medium", "low", "unknown"}


class RemediationRepository:
    def snapshot_revision(self) -> int:
        return _snapshot_revision("remediation")

    def asset_ids(self) -> list[str]:
        return list(self.iter_asset_ids())

    def iter_asset_ids(self, *, limit: int = 100) -> Iterator[str]:
        """Bound each read and release the pool connection before reconciliation."""
        limit = max(1, min(500, limit))
        with connection.connect() as conn:
            row = conn.execute("SELECT max(asset_id) AS ceiling FROM asset_cards").fetchone()
        ceiling = row["ceiling"] if row else None
        after = ""
        while ceiling:
            with connection.connect() as conn:
                page = conn.execute("""
                    SELECT asset_id FROM asset_cards WHERE asset_id>%s AND asset_id<=%s ORDER BY asset_id LIMIT %s
                """, (after, ceiling, limit)).fetchall()
            if not page:
                break
            for item in page:
                after = str(item["asset_id"])
                yield after
            if len(page) < limit or after == ceiling:
                break

    def ensure_daily_digest(self, *, webhook_enabled: bool, summary: dict[str, Any] | None = None) -> bool:
        return remediation_reporting.ensure_daily_digest(webhook_enabled=webhook_enabled, summary=summary or self.summary())

    def policy(self) -> dict[str, Any]:
        return remediation_sla.policy()

    def update_policy(self, values: dict[str, int], *, apply_to_open: bool) -> dict[str, Any]:
        return remediation_sla.update_policy(values, apply_to_open=apply_to_open)

    def expire_risk_acceptances(self) -> int:
        return remediation_sla.expire_risk_acceptances()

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
        return remediation_reporting.read_summary()

    def resolution_stats(self, *, days: int, recent_limit: int = 10) -> dict[str, Any]:
        return remediation_reporting.resolution_stats(days=days, recent_limit=recent_limit)

    def reconcile_asset(
        self, asset_id: str, *, stale_days: int, replay: bool = False, job: dict[str, Any] | None = None,
    ) -> dict[str, int]:
        return remediation_reconcile.reconcile_asset(asset_id, stale_days=stale_days, replay=replay, job=job)
