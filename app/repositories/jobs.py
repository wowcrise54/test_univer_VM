"""PostgreSQL queue. Claim, renewal and settlement use short independent transactions."""

from contextlib import nullcontext
from typing import Any
from uuid import uuid4

from psycopg import Connection
from psycopg.types.json import Jsonb

from ..job_settings import TIMING
from ..persistence.connection import connect

Row = dict[str, Any]
MAX_ATTEMPTS = 5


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
            SELECT id,asset_id FROM runtime_outbox WHERE dispatched_at IS NULL
            AND topic='AssetInventoryUpdated' ORDER BY id LIMIT 100 FOR UPDATE SKIP LOCKED
        """).fetchall()
        for event in events:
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
                finished_at=CASE WHEN attempts >= %s THEN now() END, owner=NULL, lease_until=NULL,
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
    with connect() as conn:
        return conn.execute(
            """
            WITH candidate AS (
                SELECT j.id FROM runtime_jobs j
                WHERE j.kind=ANY(%s) AND j.state='queued' AND j.available_at<=now()
                AND (NOT %s OR j.available_at<=now()-%s*interval '1 second' OR NOT EXISTS (
                    SELECT FROM runtime_nodes n WHERE n.role='worker' AND j.kind=ANY(n.kinds)
                    AND n.seen_at>now()-%s*interval '1 second'))
                AND (j.depends_on IS NULL OR EXISTS (
                    SELECT FROM runtime_jobs p WHERE p.id=j.depends_on AND p.state='done'))
                ORDER BY priority DESC, available_at, id LIMIT 1 FOR UPDATE SKIP LOCKED
            )
            UPDATE runtime_jobs j SET state='running',owner=%s,attempts=attempts+1,
                lease_until=now()+%s*interval '1 second',progress=0
            FROM candidate WHERE j.id=candidate.id RETURNING j.*
        """,
            (kinds, universal, TIMING.warning, TIMING.warning, uuid4(), TIMING.lease),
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
        return bool(
            conn.execute(
                """
            UPDATE runtime_jobs SET state='cancelled',owner=NULL,lease_until=NULL,finished_at=now()
            WHERE id=%s AND state IN ('queued','running')
        """,
                (job_id,),
            ).rowcount
        )


def settle(job: Row, error: str | None = None, *, interrupted: bool = False) -> bool:
    state = "done"
    if interrupted:
        state = "queued"
    elif error:
        state = "failed" if job["attempts"] >= MAX_ATTEMPTS else "queued"
    with connect() as conn:
        return bool(
            conn.execute(
                """
            UPDATE runtime_jobs SET state=%s,owner=NULL,lease_until=NULL,
                attempts=attempts-%s, available_at=now()+%s*interval '1 second',
                progress=CASE WHEN %s THEN 100 ELSE progress END,
                finished_at=CASE WHEN %s THEN now() END,
                errors=errors || %s
            WHERE id=%s AND owner=%s AND state='running' AND lease_until>now()
        """,
                (
                    state,
                    int(interrupted),
                    2 ** job["attempts"] if error else 0,
                    state == "done",
                    state != "queued",
                    Jsonb([{"attempt": job["attempts"], "error": error}] if error else []),
                    job["id"],
                    job["owner"],
                ),
            ).rowcount
        )
