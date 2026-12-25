from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from .. import tracing
from ..persistence import codecs, connection
from . import jobs
from .vulnerabilities import VULNERABILITY_SELECTOR_SQL


class LeaseLost(RuntimeError):
    """Reconciliation and its checkpoint must commit together."""


def reconcile_asset(
    asset_id: str, *, stale_days: int, replay: bool = False, job: dict[str, Any] | None = None,
) -> dict[str, int]:
    now = datetime.now(UTC)
    selector = VULNERABILITY_SELECTOR_SQL
    with connection.connect() as conn:
        if parent := tracing.header():
            conn.execute("SELECT set_config('mpvm.traceparent',%s,true)", (parent,))
        policy = conn.execute("SELECT * FROM remediation_sla_policy WHERE policy_id=1").fetchone()
        # Serialize immediate and outbox consumers with replacement of the
        # inventory. The same observation may arrive in either order.
        card = conn.execute(
            "SELECT last_seen,stats_json FROM asset_cards WHERE asset_id=%s FOR UPDATE", (asset_id,),
        ).fetchone()
        if not card or not policy:
            if job and not jobs.checkpoint_asset(conn, job, asset_id):
                raise LeaseLost()
            return {"created": 0, "reopened": 0, "resolved": 0}
        last_seen = datetime.fromisoformat(str(card["last_seen"]).replace("Z", "+00:00"))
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
                if (
                    replay and old["status"] != "resolved"
                    and old["last_seen_at"] >= last_seen
                    and all(old[key] == finding[key] for key in (
                        "title", "cve", "severity", "cvss_score", "passport_internal_id",
                    ))
                ):
                    continue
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
        complete = (
            not bool(truncated["value"] if truncated else True)
            and codecs.json_loads(card["stats_json"], {}).get("complete") is not False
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
        if job and not jobs.checkpoint_asset(conn, job, asset_id):
            raise LeaseLost()
    return {"created": created, "reopened": reopened, "resolved": resolved}
