"""All scheduler writes must share the transaction holding the leader row lock."""
from uuid import UUID

import psycopg
from psycopg import Connection
from psycopg.rows import DictRow as Row
from psycopg.types.json import Jsonb

from ..job_settings import TIMING
from ..persistence import connection
from ..persistence.connection import connect
from ..telemetry import snapshot
from . import database_budget


def heartbeat(
    node: UUID, role: str, kinds: list[str] | None = None, *, capacity: dict[str, int] | None = None,
) -> None:
    with connect() as conn:
        conn.execute("""
            INSERT INTO runtime_nodes(id,role,kinds,metrics) VALUES (%s,%s,%s,%s)
            ON CONFLICT(id) DO UPDATE SET seen_at=clock_timestamp(),kinds=excluded.kinds,metrics=excluded.metrics
        """, (node, role, kinds or [], Jsonb({**snapshot(), **(capacity or {})})))


def resign(node: UUID) -> None:
    with connect() as conn:
        conn.execute("UPDATE runtime_leader SET expires_at=now() WHERE owner=%s", (node,))
        conn.execute("DELETE FROM runtime_nodes WHERE id=%s", (node,))


def acquire(conn: Connection[Row], node: UUID) -> bool:
    return bool(conn.execute("""
        INSERT INTO runtime_leader(owner,expires_at)
        VALUES (%s,clock_timestamp()+%s*interval '1 second')
        ON CONFLICT(singleton) DO UPDATE SET owner=excluded.owner,
            expires_at=clock_timestamp()+%s*interval '1 second'
        WHERE runtime_leader.owner=excluded.owner OR runtime_leader.expires_at<=clock_timestamp()
        RETURNING owner
    """, (node, TIMING.warning, TIMING.warning)).fetchone())


def tick_due(conn: Connection[Row], seconds: int) -> bool:
    return bool(conn.execute("""
        UPDATE runtime_leader SET next_tick=now()+%s*interval '1 second'
        WHERE next_tick<=now() RETURNING owner
    """, (seconds,)).fetchone())


def healthy(node: UUID) -> bool:
    # A Docker probe runs once. Avoid pool and diagnostic listener threads,
    # but reserve the same shared connection slot as a regular worker.
    with psycopg.connect(
        connection.DATABASE_URL, connect_timeout=connection.DATABASE_CONNECT_TIMEOUT_SECONDS,
    ) as conn:
        database_budget.admit(conn)
        return bool(conn.execute("""
            SELECT 1 FROM runtime_nodes WHERE id=%s AND seen_at>now()-%s*interval '1 second'
        """, (node, TIMING.warning)).fetchone())


def execution_status() -> dict[str, Row]:
    with connect() as conn:
        rows = conn.execute("""
            SELECT role, max(seen_at) AS seen_at,
                   CASE WHEN max(seen_at)>now()-%s*interval '1 second' THEN 'ok'
                        WHEN max(seen_at)>now()-%s*interval '1 second' THEN 'delayed'
                        ELSE 'down' END AS state
            FROM runtime_nodes WHERE role IN ('remote-worker','automation-worker')
              AND coalesce((metrics->>'standby')::int,0)=0
            GROUP BY role
        """, (TIMING.warning, TIMING.recovery)).fetchall()
    return {row["role"]: row for row in rows}


def status() -> Row:
    with connect() as conn:
        row = conn.execute("""
            SELECT count(*) FILTER (WHERE role='worker') AS workers,
                   count(*) FILTER (WHERE role='scheduler') AS schedulers,
                   EXISTS (SELECT FROM runtime_leader WHERE expires_at>now()) AS leader
            FROM runtime_nodes WHERE seen_at>now()-%s*interval '1 second'
        """, (TIMING.warning,)).fetchone()
        assert row is not None
        return row
