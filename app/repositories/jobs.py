"""PostgreSQL queue. Claim, renewal and settlement use short independent transactions."""

from contextlib import nullcontext
from os import getenv
from typing import Any
from uuid import uuid4

from psycopg import Connection
from psycopg.types.json import Jsonb

from .. import tracing
from ..domain.workflows import settle_attempt
from ..job_settings import TIMING
from ..modules.vulnerabilities.projections import DEFAULT_RECOVERY, ProjectionRecovery, Publication
from ..persistence.connection import connect
from . import remediation_batches

Row = dict[str, Any]
MAX_ATTEMPTS = 5

# The counters and their drill-downs must use the same predicates, before
# pagination. Only fixed SQL fragments are selected here.
_JOB_ALERTS = {
    "failed": "state='failed' AND finished_at>=now()-interval '24 hours'",
    "stalled": "state='running' AND lease_until<=now()",
    "recovering": """(state='queued' OR state='running')
        AND ((state='queued' AND attempts>0) OR (lease_until>now() AND attempts>1))
        AND errors->-1->>'error'='lease_expired'""",
}
_ACTIVITY_ALERTS = {
    "operations": ["failed", "interrupted", "completed_with_errors", "needs_attention"],
    "automations": ["failed", "warning", "completed_with_warnings"],
}


def alert_counts(*, operations: bool, automations: bool, since: str) -> Row:
    with connect() as conn:
        counts = conn.execute(f"""
            SELECT count(*) FILTER (WHERE {_JOB_ALERTS["failed"]}) AS failed,
                   count(*) FILTER (WHERE {_JOB_ALERTS["stalled"]}) AS stalled,
                   count(*) FILTER (WHERE {_JOB_ALERTS["recovering"]}) AS recovering
            FROM runtime_jobs
            -- Match the separate partial indexes for queued and running jobs.
            WHERE state='queued' OR state='running' OR ({_JOB_ALERTS["failed"]})
        """).fetchone()
        assert counts is not None
        if operations:
            row = conn.execute("""
                SELECT count(*) AS total FROM operations WHERE cleared_at IS NULL AND updated_at >= %s
                AND status = ANY(%s::text[])
            """, (since, _ACTIVITY_ALERTS["operations"])).fetchone()
            assert row is not None
            counts["operations"] = row["total"]
        if automations:
            row = conn.execute("""
                SELECT count(*) AS total FROM automation_runs WHERE updated_at >= %s
                AND status = ANY(%s::text[])
            """, (since, _ACTIVITY_ALERTS["automations"])).fetchone()
            assert row is not None
            counts["automations"] = row["total"]
        return counts


def activity(source: str, status: str | None, offset: int, *, alert_since: str | None = None) -> Row:
    alert_filter = "AND updated_at >= %s AND status = ANY(%s::text[])" if alert_since else ""
    params = (alert_since, _ACTIVITY_ALERTS[source]) if alert_since else ()
    with connect() as conn:
        if source == "operations":
            counts = conn.execute(f"""
                SELECT status, count(*) AS total FROM operations WHERE cleared_at IS NULL {alert_filter} GROUP BY status
            """, params).fetchall()
            rows = conn.execute(f"""
                SELECT operation_id AS id, kind, status, progress_percent AS progress, updated_at
                FROM operations WHERE cleared_at IS NULL {alert_filter} AND (%s::text IS NULL OR status=%s)
                ORDER BY created_at DESC, operation_id DESC LIMIT 51 OFFSET %s
            """, (*params, status, status, offset)).fetchall()
        else:
            counts = conn.execute(f"""
                SELECT status, count(*) AS total FROM automation_runs WHERE TRUE {alert_filter} GROUP BY status
            """, params).fetchall()
            rows = conn.execute(f"""
                SELECT a.run_id AS id, r.name AS kind, a.status, a.current_step, a.dry_run, a.updated_at
                FROM (SELECT * FROM automation_runs WHERE TRUE {alert_filter}) a
                JOIN automation_runbooks r USING (runbook_id)
                WHERE (%s::text IS NULL OR a.status=%s)
                ORDER BY a.created_at DESC, a.run_id DESC LIMIT 51 OFFSET %s
            """, (*params, status, status, offset)).fetchall()
    return {"counts": {r["status"]: r["total"] for r in counts}, "rows": rows[:50], "more": len(rows) > 50}


def dashboard(state: str | None, before: int | None, *, alert: str | None = None) -> Row:
    condition = _JOB_ALERTS[alert] if alert else "TRUE"
    with connect() as conn:
        lag = conn.execute("""
            SELECT count(*) AS pending, coalesce(extract(epoch FROM now()-min(created_at)),0)::bigint AS oldest_seconds,
                (SELECT count(*) FROM external_operations WHERE state='unknown'
                    OR (state='submitted' AND (checks>=24 OR endpoint IS NULL))) AS manual_reviews,
                (SELECT count(*) FROM scan_postprocess_runs WHERE worker_id IS NOT NULL
                    AND lease_until<=now()) AS expired_scans
            FROM runtime_outbox WHERE dispatched_at IS NULL
        """).fetchone()
        counts = conn.execute(f"SELECT state,count(*) AS total FROM runtime_jobs WHERE {condition} GROUP BY state").fetchall()
        rows = conn.execute(f"""
            SELECT id,kind,state,attempts,progress,finished_at,depends_on,
                   CASE WHEN kind='remediation_batch' THEN (payload->>'parent')::bigint END AS parent_id,
                   CASE WHEN kind='remediation' AND state='queued' AND payload ? 'planned'
                        THEN 'waiting_for_batches' END AS phase,
                   coalesce(md5(owner::text),xmin::text) AS version,
                   CASE WHEN state='queued' AND NOT payload ? 'planned' THEN available_at END AS available_at,
                   CASE WHEN state='running' THEN lease_until <= now() END AS expired,
                   CASE WHEN state IN ('failed','queued') THEN CASE errors->-1->>'error'
                       WHEN 'lease_expired' THEN 'Истекло время аренды'
                       WHEN 'progress_timeout' THEN 'Нет прогресса'
                       WHEN 'heartbeat_failed' THEN 'Потеря связи с обработчиком'
                       WHEN 'batch_failed' THEN 'Часть пакетов не обработана'
                       ELSE CASE WHEN jsonb_array_length(errors)>0 THEN 'Ошибка обработки' END
                   END END AS last_error
            FROM runtime_jobs WHERE {condition} AND (%s::text IS NULL OR state=%s) AND (%s::bigint IS NULL OR id<%s)
            ORDER BY id DESC LIMIT 51
        """, (state, state, before, before)).fetchall()
    return {"outbox": lag, "counts": {r["state"]: r["total"] for r in counts}, "rows": rows[:50], "more": len(rows) > 50}


def control(job_id: int, action: str, version: str) -> bool:
    with connect() as conn:
        if action == "cancel":
            return _cancel(conn, job_id, version)
        if action != "retry":
            return False
        parent = remediation_batches.lock_parent(conn, job_id)
        row = conn.execute(
            "SELECT kind,payload FROM runtime_jobs WHERE id=%s AND xmin::text=%s AND state='failed' FOR UPDATE",
            (job_id, version),
        ).fetchone()
        if not row:
            return False
        conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))", ("runtime:" + row["kind"],))
        accepted = bool(conn.execute("""
            UPDATE runtime_jobs j SET state='queued',attempts=0,progress=0,finished_at=NULL,available_at=now(),
                queued_at=now(), claimed_at=NULL
            WHERE j.id=%s AND (depends_on IS NULL OR EXISTS (
                SELECT FROM runtime_jobs p WHERE p.id=j.depends_on AND p.state='done'))
            AND NOT EXISTS (SELECT FROM runtime_jobs a WHERE a.kind=j.kind AND a.state IN ('queued','running')
                AND (j.kind NOT IN ('assessment','remediation_batch') OR a.payload=j.payload))
        """, (job_id,)).rowcount)
        if accepted and row["kind"] == "remediation" and row["payload"].get("planned"):
            remediation_batches.retry_failed(conn, job_id)
        elif accepted and parent is not None:
            remediation_batches.refresh(conn, parent)
        return accepted


def inventory_updated(conn: Connection[Row], asset_id: str) -> None:
    conn.execute("INSERT INTO runtime_outbox(topic,asset_id,traceparent) VALUES ('AssetInventoryUpdated',%s,%s)",
                 (asset_id, tracing.header()))


def enqueue(
    conn: Connection[Row], kind: str, key: str, payload: Row, *, priority: int = 0, depends_on: int | None = None,
    parent: str | None = None,
) -> int:
    row = conn.execute(
        """
        INSERT INTO runtime_jobs(kind,dedup_key,payload,priority,depends_on,traceparent)
        VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT(kind,dedup_key) DO NOTHING RETURNING id
    """,
        (kind, key, Jsonb(payload), priority, depends_on, parent or tracing.header()),
    ).fetchone()
    if row is None:
        row = conn.execute("SELECT id FROM runtime_jobs WHERE kind=%s AND dedup_key=%s", (kind, key)).fetchone()
    if row is None:
        raise RuntimeError("Job expired during enqueue")
    return int(row["id"])


def submit_singleton(kind: str, payload: Row) -> int:
    """One outstanding maintenance run per kind across concurrent API requests."""
    with connect() as conn:
        conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))", ("runtime:" + kind,))
        active = conn.execute(
            "SELECT id FROM runtime_jobs WHERE kind=%s AND state IN ('queued','running') LIMIT 1",
            (kind,),
        ).fetchone()
        return int(active["id"]) if active else enqueue(conn, kind, str(uuid4()), payload)


def schedule_assessments(key: str, ids: list[str]) -> None:
    with connect() as conn:
        conn.execute("""
            INSERT INTO runtime_jobs(kind,dedup_key,payload,traceparent)
            SELECT 'assessment', %s || asset, jsonb_build_object('asset_id',asset), %s
            FROM unnest(%s::text[]) AS assets(asset)
            WHERE NOT EXISTS (
                SELECT FROM runtime_jobs WHERE kind='assessment' AND state IN ('queued','running')
                AND payload->>'asset_id'=asset
            ) ON CONFLICT(kind,dedup_key) DO NOTHING
        """, ("sweep:" + key + ":", tracing.header(), ids))


def schedule_projection(
    conn: Connection[Row], kind: str, key: str, priority: int, parent: str | None,
    policy: ProjectionRecovery = DEFAULT_RECOVERY,
) -> None:
    def lookup(candidate: str) -> Publication | None:
        row = conn.execute("""
            SELECT state,finished_at<=now()-make_interval(mins=>%s) AS cooled,payload_version
            FROM runtime_jobs WHERE kind=%s AND dedup_key=%s
        """, (policy.cooldown_minutes, kind, candidate)).fetchone()
        return Publication(**row) if row else None

    if candidate := policy.next_key(key, lookup):
        enqueue(conn, kind, candidate, {}, priority=priority, parent=parent)


def schedule_operations(conn: Connection[Row]) -> None:
    """The scheduler holds the leader row. Workers own outbox consumption."""
    row = conn.execute("""
        SELECT id,traceparent
        FROM runtime_outbox WHERE topic='OperationChanged' AND payload_version=1 AND dispatched_at IS NULL
          AND NOT EXISTS (SELECT FROM runtime_jobs WHERE kind='operations_projection' AND state IN ('queued','running'))
        ORDER BY id LIMIT 1
    """).fetchone()
    if row:
        schedule_projection(conn, "operations_projection", str(row["id"]), 4, row["traceparent"])


def dispatch(connection: Connection[Row] | None = None) -> int:
    with (nullcontext(connection) if connection is not None else connect()) as conn:
        events = conn.execute("""
            SELECT id,asset_id,topic,traceparent FROM runtime_outbox WHERE dispatched_at IS NULL AND payload_version=1
            AND topic IN ('AssetInventoryUpdated','PassportCatalogUpdated') ORDER BY id LIMIT 100 FOR UPDATE SKIP LOCKED
        """).fetchall()
        catalog = [event for event in events if event["topic"] == "PassportCatalogUpdated"]
        if catalog:
            enqueue(conn, "analytics", f"catalog:{catalog[-1]['id']}", {}, priority=1, parent=catalog[-1]["traceparent"])
        # An assessment reads the current committed inventory. Multiple writes
        # for the same host in this batch therefore need just one fresh read.
        assets = {event["asset_id"]: event for event in events if event["topic"] == "AssetInventoryUpdated"}
        for event in assets.values():
            enqueue(conn, "assessment", f"inventory:{event['id']}", {"asset_id": event["asset_id"]},
                    priority=1, parent=event["traceparent"])
        if assets:
            # The same inventory event durably fans out to both consumers.
            # This also repairs a crash before the immediate reconciliation.
            groups: dict[str | None, list[str]] = {}
            for key, event in assets.items():
                groups.setdefault(event["traceparent"], []).append(key)
            for parent, keys in groups.items():
                enqueue(conn, "remediation_batch", f"inventory:{max(assets[k]['id'] for k in keys)}",
                        {"ids": sorted(keys)}, priority=1, parent=parent)
        if events:
            conn.execute(
                "UPDATE runtime_outbox SET dispatched_at=now() WHERE id=ANY(%s)", ([event["id"] for event in events],)
            )
        return len(events)


def plan_remediation_batch(job: Row, limit: int) -> bool:
    """Commit a keyset page and its checkpoint together. No cursor in worker memory."""
    with connect() as conn:
        run = conn.execute("""
            SELECT payload,coalesce(payload->>'ceiling',(SELECT max(asset_id) FROM asset_cards)) AS ceiling
            FROM runtime_jobs WHERE id=%s AND owner=%s AND state='running'
                AND lease_until>clock_timestamp() FOR UPDATE
        """, (job["id"], job["owner"])).fetchone()
        if not run:
            return False
        payload = run["payload"]
        rows = conn.execute("""
            SELECT asset_id FROM asset_cards WHERE asset_id>%s AND asset_id<=%s ORDER BY asset_id LIMIT %s
        """, (payload.get("after", ""), run["ceiling"], limit)).fetchall()
        if not rows:
            return False
        ids = [row["asset_id"] for row in rows]
        enqueue(conn, "remediation_batch", f"run:{job['id']}:{ids[-1]}",
                {"ids": ids, "stale_days": payload["stale_days"], "parent": job["id"]})
        updated = conn.execute("""
            UPDATE runtime_jobs SET payload=payload||%s WHERE id=%s AND owner=%s
            AND state='running' AND lease_until>clock_timestamp()
        """, (Jsonb({"after": ids[-1], "ceiling": run["ceiling"]}), job["id"], job["owner"]))
        if not updated.rowcount:
            raise RuntimeError("Lost remediation lease")
        return True


def checkpoint_asset(conn: Connection[Row], job: Row, asset_id: str) -> bool:
    """Retain failed and unvisited assets across retries, including manual retries."""
    return bool(conn.execute("""
            UPDATE runtime_jobs SET payload=jsonb_set(payload,'{ids}',(payload->'ids')-%s::text)
                    ||jsonb_build_object('completed',coalesce((payload->>'completed')::int,0)+1),
                progress=least(99,100*(1+coalesce((payload->>'completed')::int,0))/
                    greatest(1,jsonb_array_length(payload->'ids')+coalesce((payload->>'completed')::int,0)))
            WHERE id=%s AND owner=%s AND state='running' AND lease_until>clock_timestamp()
              AND (payload->'ids') ? %s
        """, (asset_id, job["id"], job["owner"], asset_id)).rowcount)


def maintain(connection: Connection[Row] | None = None, *, cleanup: bool = True) -> None:
    with (nullcontext(connection) if connection is not None else connect()) as conn:
        conn.execute(
            """
            UPDATE runtime_jobs SET state=CASE WHEN attempts >= %s THEN 'failed' ELSE 'queued' END,
                finished_at=CASE WHEN attempts >= %s THEN now() END, owner=NULL, lease_until=NULL,queued_at=now(),
                errors=errors || jsonb_build_object('at',now(),'error','lease_expired')
            WHERE state='running' AND lease_until <= now()
        """,
            (MAX_ATTEMPTS, MAX_ATTEMPTS),
        )
        conn.execute("""
            UPDATE runtime_jobs j SET state='cancelled',finished_at=now()
            FROM runtime_jobs parent WHERE j.depends_on=parent.id AND j.state='queued'
            AND parent.state IN ('failed','cancelled')
        """)
        remediation_batches.repair(conn)
        if not cleanup:
            return
        conn.execute("DELETE FROM runtime_nodes WHERE seen_at < now()-interval '1 day'")
        conn.execute("DELETE FROM runtime_outbox WHERE dispatched_at < now()-interval '7 days'")
        conn.execute("""DELETE FROM runtime_jobs j WHERE finished_at < now()-interval '30 days'
            AND NOT EXISTS (SELECT FROM runtime_jobs p WHERE j.kind='remediation_batch'
                AND p.id=(j.payload->>'parent')::bigint AND p.state IN ('queued','running'))
            AND NOT EXISTS (SELECT FROM runtime_jobs child WHERE child.depends_on=j.id)""")


def claim(kinds: list[str], *, universal: bool = False, versions: list[int] | None = None) -> Row | None:
    # Separate indexable probes avoid sorting an entire backlog on every claim.
    if versions is None and getenv("MPVM_ROLLING_UPGRADE") == "1":
        versions = [1]
    eligible = """
        SELECT j.id FROM runtime_jobs j
        WHERE j.kind=ANY(%s) AND j.state='queued' AND j.available_at<=now()
        AND NOT (j.kind='remediation' AND j.payload ? 'planned')
        AND (%s::integer[] IS NULL OR j.payload_version=ANY(%s::integer[]))
        AND (NOT %s OR j.available_at<=now()-%s*interval '1 second' OR NOT EXISTS (
            SELECT FROM runtime_nodes n WHERE n.role='worker' AND j.kind=ANY(n.kinds)
            AND n.seen_at>now()-%s*interval '1 second'))
        AND (j.depends_on IS NULL OR EXISTS (
            SELECT FROM runtime_jobs p WHERE p.id=j.depends_on AND p.state='done'))
    """
    args = (kinds, versions, versions, universal, TIMING.warning, TIMING.warning)
    with connect() as conn:
        return conn.execute(
            f"""
            WITH aged AS (
                {eligible} AND j.available_at<=now()-interval '5 minutes'
                ORDER BY available_at,id LIMIT 1 FOR UPDATE SKIP LOCKED
            ), normal AS (
                {eligible} AND NOT EXISTS (SELECT FROM aged)
                ORDER BY priority DESC, available_at, id LIMIT 1 FOR UPDATE SKIP LOCKED
            ), candidate AS (
                SELECT id FROM aged UNION ALL SELECT id FROM normal
            )
            UPDATE runtime_jobs j SET state='running',owner=%s,attempts=attempts+1,claimed_at=clock_timestamp(),
                lease_until=now()+%s*interval '1 second',progress=0
            FROM candidate WHERE j.id=candidate.id RETURNING j.*
        """,
            (*args, *args, uuid4(), TIMING.lease),
        ).fetchone()


def renew(job: Row, progress: int | None = None) -> bool:
    with connect() as conn:
        return bool(
            conn.execute(
                """
            UPDATE runtime_jobs SET lease_until=now()+%s*interval '1 second',progress=coalesce(%s,progress)
            WHERE id=%s AND owner=%s AND state='running' AND lease_until>now()
        """,
                (TIMING.lease, progress, job["id"], job["owner"]),
            ).rowcount
        )


def cancel(job_id: int) -> bool:
    with connect() as conn:
        return _cancel(conn, job_id, None)


def _cancel(conn: Connection[Row], job_id: int, version: str | None) -> bool:
    # A heartbeat changes xmin but the claim UUID stays stable until ownership changes.
    parent = remediation_batches.lock_parent(conn, job_id)
    row = conn.execute("""
        UPDATE runtime_jobs SET state='cancelled',owner=NULL,lease_until=NULL,finished_at=now()
        WHERE id=%s AND state IN ('queued','running')
        AND (%s::text IS NULL OR coalesce(md5(owner::text),xmin::text)=%s)
        RETURNING kind
    """, (job_id, version, version)).fetchone()
    if not row:
        return False
    if row["kind"] == "remediation":
        remediation_batches.stop_children(conn, job_id)
    elif parent is not None:
        remediation_batches.refresh(conn, parent)
    return True


def settle(job: Row, error: str | None = None, *, interrupted: bool = False, retryable: bool = True) -> bool:
    outcome = settle_attempt(
        job["attempts"], MAX_ATTEMPTS, error=error, interrupted=interrupted, retryable=retryable,
    )
    state = outcome.state
    with connect() as conn:
        parent = remediation_batches.lock_parent(conn, job["id"]) if job.get("kind") == "remediation_batch" else None
        accepted = bool(
            conn.execute(
                """
            UPDATE runtime_jobs SET state=%s,owner=NULL,lease_until=NULL,
                attempts=attempts-%s, available_at=now()+%s*interval '1 second',
                queued_at=CASE WHEN %s THEN now() ELSE queued_at END,
                progress=CASE WHEN %s THEN 100 ELSE progress END,
                finished_at=CASE WHEN %s THEN now() END,
                errors=errors || %s
            WHERE id=%s AND owner=%s AND state='running' AND lease_until>now()
        """,
                (
                    state,
                    int(outcome.restore_attempt),
                    outcome.delay,
                    state == "queued",
                    state == "done",
                    state != "queued",
                    Jsonb([{"attempt": job["attempts"], "error": error}] if error else []),
                    job["id"],
                    job["owner"],
                ),
            ).rowcount
        )
        if accepted and parent is not None:
            remediation_batches.refresh(conn, parent)
        if accepted and state == "done" and job.get("kind") == "remediation":
            remediation_batches.refresh(conn, job["id"], planned=True)
        return accepted
