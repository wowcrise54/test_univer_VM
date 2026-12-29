"""Shared risk read model. A stale revision always falls back to the source query."""
from __future__ import annotations

from threading import Event
from typing import Any

from psycopg import Connection

from ..persistence.connection import connect
from . import jobs
from .risk_model import MODEL_VERSION, RISK_COUNTS, _risk_sql, queue_source

_LOCK = 530_951_729_318_349
_CHANGE_LIMIT = 256
_REVISION = """
    SELECT coalesce(sum(risk_inputs + risk_cases),0)::bigint AS source_revision,
           coalesce(sum(risk_inputs),0)::bigint AS dimensions
    FROM snapshot_revisions
"""
_SOURCE = f"""
    SELECT source_revision,dimensions,built_revision,dimension_revision,model,result,valid_until,
           (valid_until IS NOT NULL AND valid_until<=now()) AS expired
    FROM ({_REVISION}) sources LEFT JOIN risk_projection ON singleton
"""
_PENDING = "topic='RiskCasesChanged' AND dispatched_at IS NULL AND payload_version=1"
CURRENT_SQL = "built_revision=source_revision AND model=%s AND NOT expired"


def read() -> dict[str, Any] | None:
    with connect() as conn:
        row = conn.execute(f"""
            SELECT result FROM ({_SOURCE}) p
            WHERE {CURRENT_SQL}
        """, (MODEL_VERSION,)).fetchone()
        return row["result"] if row else None


def schedule(conn: Connection[jobs.Row]) -> None:
    """Called under scheduler leadership. Coalesce bursts into a single rebuild."""
    row = conn.execute(f"""
        SELECT p.*,(SELECT traceparent FROM runtime_outbox WHERE {_PENDING} ORDER BY id LIMIT 1) AS parent
        FROM ({_SOURCE}) p
        WHERE (built_revision IS DISTINCT FROM source_revision OR model IS DISTINCT FROM %s OR expired)
          AND (built_revision IS NOT NULL OR EXISTS (SELECT FROM remediation_cases)
               OR EXISTS (SELECT FROM runtime_outbox WHERE {_PENDING}))
          AND NOT EXISTS (SELECT FROM runtime_jobs WHERE kind='risk_projection' AND state IN ('queued','running'))
    """, (MODEL_VERSION,)).fetchone()
    if row:
        # A time boundary can change the result without a write to any input table.
        boundary = row["valid_until"].isoformat() if row["expired"] else "write"
        # The previous coverage-based revision can have the same number.
        key = f"{MODEL_VERSION}:inputs-v1:{row['source_revision']}:{boundary}"
        jobs.schedule_projection(conn, "risk_projection", key, 1, row["parent"])


def _changes(conn: Connection[jobs.Row]) -> list[str] | None:
    # Repeated changes to the same few cases count once, even in a long burst.
    events = conn.execute(f"""
        SELECT DISTINCT changed.key FROM runtime_outbox e
        CROSS JOIN LATERAL unnest(coalesce(e.changed_keys, ARRAY[NULL]::text[])) changed(key)
        WHERE {_PENDING} LIMIT %s
    """, (_CHANGE_LIMIT + 1,)).fetchall()
    if len(events) > _CHANGE_LIMIT or any(event["key"] is None for event in events):
        return None
    keys = {event["key"] for event in events}
    keys.update(row["vulnerability_key"] for row in conn.execute("""
        SELECT vulnerability_key FROM risk_projection_keys WHERE valid_until<=now() LIMIT %s
    """, (_CHANGE_LIMIT + 1,)))
    return sorted(keys) if len(keys) <= _CHANGE_LIMIT else None


def _rebuild_keys(conn: Connection[jobs.Row], keys: list[str] | None) -> None:
    if keys is None:
        conn.execute("DELETE FROM risk_projection_keys")
    else:
        conn.execute("DELETE FROM risk_projection_keys WHERE vulnerability_key=ANY(%s::text[])", (keys,))
    scope = "AND c.vulnerability_key=ANY(%s::text[])" if keys is not None else ""
    conn.execute(f"""
        INSERT INTO risk_projection_keys(vulnerability_key,urgent,high,medium,low,valid_until)
        SELECT vulnerability_key, {RISK_COUNTS}, min(next_change)
        FROM (
            SELECT c.vulnerability_key, {_risk_sql()} risk_score,
                   least(
                       CASE WHEN c.status IN ('open','in_progress') AND c.due_at>=now() THEN c.due_at END,
                       CASE WHEN c.first_seen_at>=now()-interval '30 days' THEN c.first_seen_at+interval '30 days'
                            WHEN c.first_seen_at>=now()-interval '90 days' THEN c.first_seen_at+interval '90 days' END
                   ) AS next_change
            {queue_source(restricted=keys is not None)}
            WHERE c.status<>'resolved' {scope} OFFSET 0
        ) scored GROUP BY vulnerability_key
    """, (keys, keys) if keys is not None else ())


class ProjectionInterrupted(RuntimeError):
    pass


def refresh(stop: Event, *, force: bool = False) -> str:
    """Publish counts and consume exactly the events visible in this MVCC snapshot."""
    with connect() as conn:
        conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        lock = conn.execute("SELECT pg_try_advisory_xact_lock(%s) AS locked", (_LOCK,)).fetchone()
        if not lock or not lock["locked"]:
            raise RuntimeError("Risk projection builder is busy")
        source = conn.execute(_SOURCE).fetchone()
        assert source is not None
        if not force and source["model"] == MODEL_VERSION and source["built_revision"] == source["source_revision"] and not source["expired"]:
            return "current"
        keys = None
        if not force and source["model"] == MODEL_VERSION and source["dimension_revision"] == source["dimensions"]:
            keys = _changes(conn)
        if stop.is_set():
            raise ProjectionInterrupted()
        mode = "full" if keys is None else "incremental"
        _rebuild_keys(conn, keys)
        conn.execute("""
            INSERT INTO risk_projection(singleton,built_revision,dimension_revision,model,built_at,valid_until,mode,result)
            SELECT true,%s,%s,%s,now(),min(valid_until),%s,
                jsonb_build_object('risk_model_version',%s::text,'urgent',coalesce(sum(urgent),0),
                    'high',coalesce(sum(high),0),'medium',coalesce(sum(medium),0),'low',coalesce(sum(low),0),
                    'total',coalesce(sum(urgent+high+medium+low),0))
            FROM risk_projection_keys
            ON CONFLICT(singleton) DO UPDATE SET built_revision=excluded.built_revision,
                dimension_revision=excluded.dimension_revision, model=excluded.model, result=excluded.result,
                built_at=excluded.built_at, valid_until=excluded.valid_until, mode=excluded.mode
        """, (source["source_revision"], source["dimensions"], MODEL_VERSION, mode, MODEL_VERSION))
        conn.execute(f"UPDATE runtime_outbox SET dispatched_at=now() WHERE {_PENDING}")
        if stop.is_set():
            raise ProjectionInterrupted()
    return mode
