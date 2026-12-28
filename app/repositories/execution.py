"""PostgreSQL ownership and durable work discovery for MP VM executors."""
from collections.abc import Callable
from typing import Any

import psycopg
from psycopg.types.json import Jsonb

from ..persistence.codecs import now_utc
from ..persistence.connection import DATABASE_URL, connect
from .database_budget import admit


def may_execute(user_id: int, binding: str, permission: str) -> bool:
    with connect() as conn:
        return bool(conn.execute("""
            SELECT 1 FROM mpvm_personal_sessions s
            JOIN app_users u ON u.id=s.user_id AND u.is_active
            JOIN app_user_roles ur ON ur.user_id=u.id
            JOIN app_role_permissions rp ON rp.role_id=ur.role_id
            WHERE s.user_id=%s AND s.binding=%s AND rp.permission_key=%s
            LIMIT 1
        """, (user_id, binding, permission)).fetchone())


REMOTE_ROLE_LOCK = (134783315, 1)
ROLE_LOCKS = {"remote": REMOTE_ROLE_LOCK, "automation": (134783315, 2)}


class RoleBusy(RuntimeError):
    """A healthy peer owns the session lock."""


def verify_leader(owner: psycopg.Connection[Any], role: str) -> None:
    # A probe must not re-acquire a released lock or increase its hold count.
    if not owner.execute("""
        SELECT 1 FROM pg_locks WHERE locktype='advisory' AND granted
          AND pid=pg_backend_pid() AND classid=%s AND objid=%s AND objsubid=2
    """, ROLE_LOCKS[role]).fetchone():
        raise RuntimeError("Execution leadership lost")


class EmbeddedOwner:
    """Hold the same session locks as dedicated workers until executors drain."""

    def __init__(self) -> None:
        self.connections: list[psycopg.Connection[Any]] = []

    def acquire(self) -> None:
        if self.connections:
            return
        try:
            for role in ("remote", "automation"):
                self.connections.append(leader(role))
        except BaseException:
            self.close()
            raise

    @property
    def remote(self) -> psycopg.Connection[Any]:
        if not self.connections:
            raise RuntimeError("Embedded executor is not active")
        return self.connections[0]

    def guard(self, probe: Callable[[], bool]) -> Callable[[], bool]:
        def check() -> bool:
            for conn in self.connections:
                conn.execute("SELECT 1")
            return probe()
        return check

    def close(self) -> None:
        for conn in self.connections:
            conn.close()
        self.connections.clear()


def leader(role: str) -> psycopg.Connection[Any]:
    # Never return a session lock to the shared connection pool.
    conn = psycopg.connect(DATABASE_URL, autocommit=True, connect_timeout=5)
    try:
        admit(conn)
        key = ROLE_LOCKS[role]
        row = conn.execute("SELECT pg_try_advisory_lock(%s::int, %s::int)", key).fetchone()
        if not row or not row[0]:
            raise RoleBusy("Execution role already active")
        return conn
    except BaseException:
        conn.close()
        raise


def recover_cards() -> None:
    stamp = now_utc()
    with connect() as conn:
        conn.execute("""
            UPDATE asset_card_build_jobs j SET status='interrupted', stage='interrupted',
                finished_at=%s, updated_at=%s
            WHERE status IN ('queued','running','cancelling') AND NOT EXISTS (
                SELECT FROM operations o WHERE o.operation_id=j.job_id AND o.execution_identity IS NOT NULL
            )
        """, (stamp, stamp))
        conn.execute("""
            UPDATE asset_card_build_jobs j SET status='queued', stage='queued', updated_at=%s
            WHERE status='running' AND EXISTS (
                SELECT FROM operations o WHERE o.operation_id=j.job_id AND o.execution_identity IS NOT NULL
            )
        """, (stamp,))


def freeze_selection(operation_id: str, assets: list[str]) -> list[str]:
    """The target index is part of each child's idempotency key."""
    with connect() as conn:
        row = conn.execute("""
            UPDATE operations SET worker_assets=COALESCE(worker_assets, %s)
            WHERE operation_id=%s AND kind='asset_card_bulk_refresh' AND execution_identity IS NOT NULL
            RETURNING worker_assets
        """, (Jsonb(assets), operation_id)).fetchone()
        if not row:
            raise RuntimeError("Missing bulk refresh operation")
        return row["worker_assets"]


def pending_cards(
    *, cards: int = 2, bulk: int = 1, active: tuple[str, ...] = (), previous: str | None = None,
) -> list[dict[str, Any]]:
    """Keep waiting work in Postgres. Cancellation has an independent budget."""
    with connect() as conn:
        return conn.execute("""
            WITH candidates AS (
                SELECT o.operation_id, o.kind, o.execution_identity, s.user_id, o.worker_cancel, o.traceparent,
                       j.cancel_requested, o.created_at, o.worker_cancel OR coalesce(j.cancel_requested,false) AS stopping,
                       o.operation_id=ANY(%s::text[]) AS active
                FROM operations o
                LEFT JOIN asset_card_build_jobs j ON j.job_id=o.operation_id
                LEFT JOIN mpvm_personal_sessions s ON s.binding=o.execution_identity
                WHERE o.execution_identity IS NOT NULL AND (
                    (o.kind='asset_card_build' AND j.status IN ('queued','running','cancelling')) OR
                    (o.kind='asset_card_bulk_refresh' AND o.status IN ('queued','running','cancelling'))
                )
            ), by_owner AS (
                SELECT *, row_number() OVER (
                    PARTITION BY kind, stopping, execution_identity ORDER BY created_at, operation_id
                ) AS position FROM candidates
                WHERE stopping OR (NOT active AND (user_id IS NOT NULL OR execution_identity='service'))
            ), ranked AS (
                SELECT *, row_number() OVER (
                    PARTITION BY kind, stopping ORDER BY active DESC, position,
                    execution_identity IS NOT DISTINCT FROM %s::text, created_at, operation_id
                ) AS rank FROM by_owner
            )
            SELECT operation_id, kind, execution_identity, user_id, worker_cancel, cancel_requested, traceparent
            FROM ranked WHERE rank <= CASE WHEN stopping THEN 32 WHEN kind='asset_card_build' THEN %s ELSE %s END
            ORDER BY stopping DESC, rank, kind
        """, (list(active), previous, cards, bulk)).fetchall()


def fail_operation(
    key: str, kind: str, *, message: str = "Ошибка исполнителя. Проверьте результат операции перед повтором.",
) -> None:
    """Settle an escaped exception once, without overwriting a committed result."""
    from .operations import ACTIVE_OPERATION_STATUSES, register_operation

    stamp = now_utc()
    with connect() as conn:
        row = conn.execute("""
            SELECT source_id FROM operations WHERE operation_id=%s AND kind=%s AND status=ANY(%s) FOR UPDATE
        """, (key, kind, list(ACTIVE_OPERATION_STATUSES))).fetchone()
        if not row:
            return
        if kind == "asset_card_build" and not conn.execute("""
            UPDATE asset_card_build_jobs SET status='failed', stage='failed', message=%s, finished_at=%s, updated_at=%s
            WHERE job_id=%s AND status IN ('queued','running','cancelling')
        """, (message, stamp, stamp, row["source_id"])).rowcount:
            return
        register_operation(
            key, kind=kind, source_id=row["source_id"], status="failed", stage="failed",
            message=message, finished_at=stamp, _conn=conn,
        )


def cancellations() -> list[dict[str, Any]]:
    with connect() as conn:
        return conn.execute("""
            SELECT run_id AS id, 'scan' AS kind FROM scan_postprocess_runs
                WHERE cancel_requested AND status='cancelling'
            UNION ALL SELECT job_id, 'asset-card' FROM asset_card_build_jobs
                WHERE cancel_requested AND status='cancelling'
            UNION ALL SELECT workflow_id::text, 'vm-workflow' FROM vm_workflow_runs
                WHERE cancel_requested AND status IN ('queued','running','cancelling')
        """).fetchall()
