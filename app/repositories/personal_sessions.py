from typing import Any
from uuid import UUID

from psycopg import Connection

from ..persistence.connection import connect


def revoke_in_transaction(conn: Connection[dict[str, Any]], user_id: int) -> None:
    conn.execute("DELETE FROM mpvm_personal_sessions WHERE user_id=%s", (user_id,))


def load(user_id: int) -> dict[str, Any] | None:
    with connect() as conn:
        return conn.execute("""
            SELECT s.binding,s.version,s.ciphertext FROM mpvm_personal_sessions s
            JOIN app_users u ON u.id=s.user_id WHERE s.user_id=%s AND u.is_active
        """, (user_id,)).fetchone()


def save(user_id: int, binding: str, version: UUID, ciphertext: bytes) -> None:
    with connect() as conn:
        conn.execute("""
            INSERT INTO mpvm_personal_sessions(user_id,binding,version,ciphertext)
            VALUES (%s,%s,%s,%s)
            ON CONFLICT(user_id) DO UPDATE SET binding=excluded.binding,version=excluded.version,
                ciphertext=excluded.ciphertext,updated_at=now()
        """, (user_id, binding, version, ciphertext))


def remove(user_id: int, version: UUID | None = None) -> None:
    with connect() as conn:
        conn.execute("""
            DELETE FROM mpvm_personal_sessions WHERE user_id=%s AND (%s::uuid IS NULL OR version=%s)
        """, (user_id, version, version))


def rotate(user_id: int, previous: UUID, version: UUID, ciphertext: bytes) -> bool:
    with connect() as conn:
        return bool(conn.execute("""
            UPDATE mpvm_personal_sessions SET version=%s,ciphertext=%s,updated_at=now()
            WHERE user_id=%s AND version=%s
        """, (version, ciphertext, user_id, previous)).rowcount)


def pending_owners(*, cleanup: bool = False, after: int = 0, limit: int | None = None) -> list[int]:
    with connect() as conn:
        return [r["user_id"] for r in conn.execute("""
            SELECT user_id FROM mpvm_personal_sessions s WHERE EXISTS (
                SELECT FROM scan_postprocess_runs WHERE execution_identity=s.binding
                AND (worker_id IS NULL OR lease_until<=clock_timestamp())
                AND status IN ('monitoring','resolving','processing','waiting','cancelling')
            ) OR EXISTS (
                SELECT FROM vm_workflow_runs WHERE execution_identity=s.binding
                AND status IN ('queued','running','cancelling')
            ) OR (%s AND EXISTS (
                SELECT FROM scan_postprocess_runs r WHERE r.execution_identity=s.binding
                  AND ((r.options_json::jsonb->>'auto_created_refresh_task'='true'
                        AND EXISTS (SELECT FROM scan_tasks t WHERE t.mp_task_id=r.mp_task_id))
                    OR (r.options_json::jsonb #>> '{docker_dynamic_group,cleanup_after}' IS NOT NULL
                        AND r.options_json::jsonb #>> '{docker_dynamic_group,removed_at}' IS NULL))
            ))
            ORDER BY (s.user_id<=%s),s.user_id LIMIT %s
        """, (cleanup, after, limit)).fetchall()]


def pause_scan(run_id: str, worker_id: str) -> None:
    with connect() as conn:
        conn.execute("""
            UPDATE scan_postprocess_runs SET worker_id=NULL,lease_until=NULL,stage='awaiting_auth',status='waiting'
            WHERE run_id=%s AND worker_id=%s AND lease_until>clock_timestamp()
        """, (run_id, worker_id))
