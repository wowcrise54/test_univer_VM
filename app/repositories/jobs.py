"""PostgreSQL queue. Claim, renewal and settlement use short independent transactions."""

from contextlib import nullcontext
from typing import Any
from uuid import uuid4

from psycopg import Connection
from psycopg.types.json import Jsonb

from ..domain.workflows import settle_attempt
from ..job_settings import TIMING
from ..persistence.connection import connect

Row = dict[str, Any]
MAX_ATTEMPTS = 5


def alert_counts(*, operations: bool, automations: bool, since: str) -> Row:
    with connect() as conn:
        counts = conn.execute("""
            SELECT count(*) FILTER (WHERE state='failed') AS failed,
                   count(*) FILTER (WHERE state='running' AND lease_until<=now()) AS stalled,
                   count(*) FILTER (WHERE state IN ('queued','running')
                       AND ((state='queued' AND attempts>0) OR (lease_until>now() AND attempts>1))
                       AND errors->-1->>'error'='lease_expired') AS recovering
            FROM runtime_jobs
            WHERE state IN ('queued','running') OR (state='failed' AND finished_at>=now()-interval '24 hours')
        """).fetchone()
        assert counts is not None
        if operations:
            row = conn.execute("""
                SELECT count(*) AS total FROM operations WHERE cleared_at IS NULL AND updated_at >= %s
                AND status IN ('failed','interrupted','completed_with_errors','needs_attention')
            """, (since,)).fetchone()
            assert row is not None
            counts["operations"] = row["total"]
        if automations:
            row = conn.execute("""
                SELECT count(*) AS total FROM automation_runs WHERE updated_at >= %s
                AND status IN ('failed','warning','completed_with_warnings')
            """, (since,)).fetchone()
            assert row is not None
            counts["automations"] = row["total"]
        return counts


def activity(source: str, status: str | None, offset: int) -> Row:
    with connect() as conn:
        if source == "operations":
            counts = conn.execute("""
                SELECT status, count(*) AS total FROM operations WHERE cleared_at IS NULL GROUP BY status
            """).fetchall()
            rows = conn.execute("""
                SELECT operation_id AS id, kind, status, progress_percent AS progress, updated_at
                FROM operations WHERE cleared_at IS NULL AND (%s::text IS NULL OR status=%s)
                ORDER BY created_at DESC, operation_id DESC LIMIT 51 OFFSET %s
            """, (status, status, offset)).fetchall()
        else:
            counts = conn.execute("SELECT status, count(*) AS total FROM automation_runs GROUP BY status").fetchall()
            rows = conn.execute("""
                SELECT a.run_id AS id, r.name AS kind, a.status, a.current_step, a.dry_run, a.updated_at
                FROM automation_runs a JOIN automation_runbooks r USING (runbook_id)
                WHERE %s::text IS NULL OR a.status=%s
                ORDER BY a.created_at DESC, a.run_id DESC LIMIT 51 OFFSET %s
            """, (status, status, offset)).fetchall()
    return {"counts": {r["status"]: r["total"] for r in counts}, "rows": rows[:50], "more": len(rows) > 50}


def dashboard(state: str | None, before: int | None) -> Row:
    with connect() as conn:
        lag = conn.execute("""
            SELECT count(*) AS pending, coalesce(extract(epoch FROM now()-min(created_at)),0)::bigint AS oldest_seconds,
                (SELECT count(*) FROM external_operations WHERE state='unknown'
                    OR (state='submitted' AND (checks>=24 OR endpoint IS NULL))) AS manual_reviews,
                (SELECT count(*) FROM scan_postprocess_runs WHERE worker_id IS NOT NULL
                    AND lease_until<=now()) AS expired_scans
            FROM runtime_outbox WHERE dispatched_at IS NULL
        """).fetchone()
        counts = conn.execute("SELECT state,count(*) AS total FROM runtime_jobs GROUP BY state").fetchall()
        rows = conn.execute("""
            SELECT id,kind,state,attempts,progress,finished_at,depends_on,
                   coalesce(md5(owner::text),xmin::text) AS version,
                   CASE WHEN state='queued' THEN available_at END AS available_at,
                   CASE WHEN state='running' THEN lease_until <= now() END AS expired,
                   CASE WHEN state IN ('failed','queued') THEN CASE errors->-1->>'error'
                       WHEN 'lease_expired' THEN 'Истекло время аренды'
                       WHEN 'progress_timeout' THEN 'Нет прогресса'
                       WHEN 'heartbeat_failed' THEN 'Потеря связи с обработчиком'
                       ELSE CASE WHEN jsonb_array_length(errors)>0 THEN 'Ошибка обработки' END
                   END END AS last_error
            FROM runtime_jobs WHERE (%s::text IS NULL OR state=%s) AND (%s::bigint IS NULL OR id<%s)
            ORDER BY id DESC LIMIT 51
        """, (state, state, before, before)).fetchall()
    return {"outbox": lag, "counts": {r["state"]: r["total"] for r in counts}, "rows": rows[:50], "more": len(rows) > 50}


def control(job_id: int, action: str, version: str) -> bool:
    with connect() as conn:
        if action == "cancel":
            return _cancel(conn, job_id, version)
        if action != "retry":
            return False
        row = conn.execute(
            "SELECT kind FROM runtime_jobs WHERE id=%s AND xmin::text=%s AND state='failed' FOR UPDATE",
            (job_id, version),
        ).fetchone()
        if not row:
            return False
        conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))", ("runtime:" + row["kind"],))
        return bool(conn.execute("""
            UPDATE runtime_jobs j SET state='queued',attempts=0,progress=0,finished_at=NULL,available_at=now(),
                queued_at=now(), claimed_at=NULL
            WHERE j.id=%s AND (depends_on IS NULL OR EXISTS (
                SELECT FROM runtime_jobs p WHERE p.id=j.depends_on AND p.state='done'))
            AND NOT EXISTS (SELECT FROM runtime_jobs a WHERE a.kind=j.kind AND a.state IN ('queued','running')
                AND (j.kind <> 'assessment' OR a.payload=j.payload))
        """, (job_id,)).rowcount)


def inventory_updated(conn: Connection[Row], asset_id: str) -> None:
    conn.execute("INSERT INTO runtime_outbox(topic,asset_id) VALUES ('AssetInventoryUpdated',%s)", (asset_id,))


def enqueue(
    conn: Connection[Row], kind: str, key: str, payload: Row, *, priority: int = 0, depends_on: int | None = None
) -> int:
    row = conn.execute(
        """
        INSERT INTO runtime_jobs(kind,dedup_key,payload,priority,depends_on)
        VALUES (%s,%s,%s,%s,%s) ON CONFLICT(kind,dedup_key) DO NOTHING RETURNING id
    """,
        (kind, key, Jsonb(payload), priority, depends_on),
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
            INSERT INTO runtime_jobs(kind,dedup_key,payload)
            SELECT 'assessment', %s || asset, jsonb_build_object('asset_id',asset)
            FROM unnest(%s::text[]) AS assets(asset)
            WHERE NOT EXISTS (
                SELECT FROM runtime_jobs WHERE kind='assessment' AND state IN ('queued','running')
                AND payload->>'asset_id'=asset
            ) ON CONFLICT(kind,dedup_key) DO NOTHING
        """, ("sweep:" + key + ":", ids))


def dispatch(connection: Connection[Row] | None = None) -> int:
    with (nullcontext(connection) if connection is not None else connect()) as conn:
        events = conn.execute("""
            SELECT id,asset_id,topic FROM runtime_outbox WHERE dispatched_at IS NULL AND payload_version=1
            AND topic IN ('AssetInventoryUpdated','PassportCatalogUpdated') ORDER BY id LIMIT 100 FOR UPDATE SKIP LOCKED
        """).fetchall()
        catalog = [event["id"] for event in events if event["topic"] == "PassportCatalogUpdated"]
        if catalog:
            enqueue(conn, "analytics", f"catalog:{max(catalog)}", {}, priority=1)
        # An assessment reads the current committed inventory. Multiple writes
        # for the same host in this batch therefore need just one fresh read.
        assets = {event["asset_id"]: event for event in events if event["topic"] == "AssetInventoryUpdated"}
        for event in assets.values():
            enqueue(conn, "assessment", f"inventory:{event['id']}", {"asset_id": event["asset_id"]}, priority=1)
        if events:
            conn.execute(
                "UPDATE runtime_outbox SET dispatched_at=now() WHERE id=ANY(%s)", ([event["id"] for event in events],)
            )
        return len(events)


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
        if not cleanup:
            return
        conn.execute("DELETE FROM runtime_nodes WHERE seen_at < now()-interval '1 day'")
        conn.execute("DELETE FROM runtime_outbox WHERE dispatched_at < now()-interval '7 days'")
        conn.execute("""DELETE FROM runtime_jobs j WHERE finished_at < now()-interval '30 days'
            AND NOT EXISTS (SELECT FROM runtime_jobs child WHERE child.depends_on=j.id)""")


def claim(kinds: list[str], *, universal: bool = False) -> Row | None:
    # Separate indexable probes avoid sorting an entire backlog on every claim.
    eligible = """
        SELECT j.id FROM runtime_jobs j
        WHERE j.kind=ANY(%s) AND j.state='queued' AND j.available_at<=now()
        AND (NOT %s OR j.available_at<=now()-%s*interval '1 second' OR NOT EXISTS (
            SELECT FROM runtime_nodes n WHERE n.role='worker' AND j.kind=ANY(n.kinds)
            AND n.seen_at>now()-%s*interval '1 second'))
        AND (j.depends_on IS NULL OR EXISTS (
            SELECT FROM runtime_jobs p WHERE p.id=j.depends_on AND p.state='done'))
    """
    args = (kinds, universal, TIMING.warning, TIMING.warning)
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
    return bool(conn.execute("""
        UPDATE runtime_jobs SET state='cancelled',owner=NULL,lease_until=NULL,finished_at=now()
        WHERE id=%s AND state IN ('queued','running')
        AND (%s::text IS NULL OR coalesce(md5(owner::text),xmin::text)=%s)
    """, (job_id, version, version)).rowcount)


def settle(job: Row, error: str | None = None, *, interrupted: bool = False, retryable: bool = True) -> bool:
    outcome = settle_attempt(
        job["attempts"], MAX_ATTEMPTS, error=error, interrupted=interrupted, retryable=retryable,
    )
    state = outcome.state
    with connect() as conn:
        return bool(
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
