"""Join durable remediation batches without pinning a waiting worker."""
from typing import Any

from psycopg import Connection

Row = dict[str, Any]


def lock_parent(conn: Connection[Row], job_id: int) -> int | None:
    """Always lock parent before child, including cancellation and manual retry."""
    row = conn.execute("""
        SELECT parent.id FROM runtime_jobs child
        JOIN runtime_jobs parent ON parent.id=(child.payload->>'parent')::bigint
        WHERE child.id=%s AND child.kind='remediation_batch' AND parent.kind='remediation'
        FOR UPDATE OF parent
    """, (job_id,)).fetchone()
    return int(row["id"]) if row else None


def refresh(conn: Connection[Row], parent_id: int, *, planned: bool = False) -> None:
    """The parent row is already locked. Report success only when every child committed."""
    counts = conn.execute("""
        SELECT count(*) AS total,count(*) FILTER (WHERE state='done') AS done,
               count(*) FILTER (WHERE state IN ('queued','running')) AS pending,
               count(*) FILTER (WHERE state='failed') AS failed
        FROM runtime_jobs WHERE kind='remediation_batch' AND payload ? 'parent' AND payload->>'parent'=%s
    """, (str(parent_id),)).fetchone()
    if not counts or not counts["total"]:
        return
    if counts["pending"]:
        state = "queued"
    elif counts["failed"]:
        state = "failed"
    elif counts["done"] == counts["total"]:
        state = "done"
    else:
        state = "cancelled"
    progress = 100 * counts["done"] // counts["total"]
    conn.execute("""
        UPDATE runtime_jobs SET state=%s,progress=%s,
            payload=payload||'{"planned":true}'::jsonb,
            finished_at=CASE WHEN %s THEN NULL ELSE now() END,
            errors=CASE WHEN %s AND state<>'failed' THEN
                errors||jsonb_build_object('error','batch_failed','at',now()) ELSE errors END
        WHERE id=%s AND kind='remediation' AND state<>'cancelled'
          AND (%s OR payload @> '{"planned":true}')
          AND (state<>%s OR progress<>%s OR NOT payload ? 'planned')
    """, (state, progress, state == "queued", state == "failed", parent_id, planned, state, progress))


def stop_children(conn: Connection[Row], parent_id: int) -> None:
    conn.execute("""
        UPDATE runtime_jobs SET state='cancelled',owner=NULL,lease_until=NULL,finished_at=now()
        WHERE kind='remediation_batch' AND payload ? 'parent' AND payload->>'parent'=%s AND state IN ('queued','running')
    """, (str(parent_id),))


def retry_failed(conn: Connection[Row], parent_id: int) -> None:
    conn.execute("""
        UPDATE runtime_jobs SET state='queued',attempts=0,finished_at=NULL,available_at=now(),
            queued_at=now(),claimed_at=NULL
        WHERE kind='remediation_batch' AND payload ? 'parent' AND payload->>'parent'=%s AND state='failed'
    """, (str(parent_id),))
    refresh(conn, parent_id)


def repair(conn: Connection[Row]) -> None:
    """A child may have exhausted its lease while no worker was alive."""
    parents = conn.execute("""
        SELECT id FROM runtime_jobs WHERE kind='remediation' AND state='queued'
            AND payload @> '{"planned":true}' FOR UPDATE SKIP LOCKED
    """).fetchall()
    for parent in parents:
        refresh(conn, parent["id"])
