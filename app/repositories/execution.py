"""PostgreSQL ownership and durable work discovery for MP VM executors."""
from collections.abc import Callable
from typing import Any

import psycopg
from psycopg.types.json import Jsonb

from ..persistence.codecs import now_utc
from ..persistence.connection import DATABASE_URL, connect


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
        key = {"remote": REMOTE_ROLE_LOCK, "automation": (134783315, 2)}[role]
        row = conn.execute("SELECT pg_try_advisory_lock(%s::int, %s::int)", key).fetchone()
        if not row or not row[0]:
            raise RuntimeError("Execution role already active")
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


def pending_cards() -> list[dict[str, Any]]:
    with connect() as conn:
        return conn.execute("""
            SELECT o.operation_id, o.kind, o.execution_identity, s.user_id, o.worker_cancel,
                   j.cancel_requested
            FROM operations o
            LEFT JOIN asset_card_build_jobs j ON j.job_id=o.operation_id
            LEFT JOIN mpvm_personal_sessions s ON s.binding=o.execution_identity
            WHERE o.execution_identity IS NOT NULL AND (
                (o.kind='asset_card_build' AND j.status IN ('queued','running','cancelling')) OR
                (o.kind='asset_card_bulk_refresh' AND o.status IN ('queued','running','cancelling'))
            ) ORDER BY o.created_at
        """).fetchall()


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
