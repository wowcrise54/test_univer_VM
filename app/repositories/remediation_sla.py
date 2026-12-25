from __future__ import annotations

from typing import Any

from ..persistence import connection
from .remediation_records import _iso


def policy() -> dict[str, Any]:
    with connection.connect() as conn:
        row = conn.execute("SELECT * FROM remediation_sla_policy WHERE policy_id=1").fetchone()
    assert row is not None
    result = dict(row)
    result["updated_at"] = _iso(result.get("updated_at"))
    return result


def update_policy(values: dict[str, int], *, apply_to_open: bool) -> dict[str, Any]:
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


def expire_risk_acceptances() -> int:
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
