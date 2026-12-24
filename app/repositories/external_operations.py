"""Commit the intent independently before issuing an irreversible HTTP request."""

from typing import Any

from ..mpvm_identity import binding
from ..persistence.connection import connect
from .scan_tasks.postprocess import assert_owner


class ReviewRequired(RuntimeError):
    def __init__(self) -> None:
        super().__init__("Результат удаления в MP VM неизвестен. Требуется ручная сверка.")


def reserve(key: str, assets: list[str], *, resume_only: bool = False, endpoint: str | None = None) -> str | None:
    ids = sorted(set(assets))
    if not ids:
        raise ValueError("An asset is required")
    with connect() as conn:
        assert_owner(conn, removing=True)
        # Serialize overlapping batches only for this short transaction.
        conn.execute("""
            SELECT pg_advisory_xact_lock(k) FROM (
                SELECT DISTINCT hashtextextended(asset, 317) k
                FROM unnest(%s::text[]) asset ORDER BY k
            ) locks
        """, (ids,)).fetchall()
        row = conn.execute(
            "SELECT operation_id, asset_ids, execution_identity, endpoint FROM external_operations WHERE request_key=%s", (key,),
        ).fetchone()
        if row:
            if (row["asset_ids"] != ids or not row["operation_id"]
                    or row["execution_identity"] != binding() or row["endpoint"] != endpoint):
                raise ReviewRequired()
            return str(row["operation_id"])
        if conn.execute("""
            SELECT 1 FROM external_operations
            WHERE state IN ('unknown','submitted') AND asset_ids && %s::text[] LIMIT 1
        """, (ids,)).fetchone():
            raise ReviewRequired()
        conn.execute("""
            INSERT INTO external_operations(request_key,kind,asset_ids,state,execution_identity,endpoint,attempts)
            VALUES (%s,'remove_assets',%s,'unknown',%s,%s,1)
        """, (key, ids, binding(), endpoint))
    if resume_only:
        raise ReviewRequired()
    return None


def submitted(key: str, operation_id: str) -> None:
    with connect() as conn:
        if not operation_id or not conn.execute("""
            UPDATE external_operations SET state='submitted', operation_id=%s, updated_at=now(),
                version=version+1, check_after=now()+interval '5 minutes'
            WHERE request_key=%s AND state='unknown'
        """, (operation_id, key)).rowcount:
            raise ReviewRequired()


def finish(key: str, operation_id: str, ok: bool) -> None:
    with connect() as conn:
        conn.execute("""
            UPDATE external_operations SET state=%s, updated_at=now(), checked_at=now(), version=version+1, result=%s
            WHERE request_key=%s AND operation_id=%s AND state='submitted'
        """, ("completed" if ok else "failed", "confirmed" if ok else "remote_failure", key, operation_id))


def claim_checks() -> list[dict[str, Any]]:
    """Schedule bounded read-only polls. A crashed poll is eligible again after its delay."""
    with connect() as conn:
        return conn.execute("""
            WITH due AS (
                SELECT request_key FROM external_operations
                WHERE state='submitted' AND operation_id IS NOT NULL AND endpoint IS NOT NULL
                  AND execution_identity IS NOT NULL AND check_after<=now() AND checks<24
                ORDER BY check_after, request_key LIMIT 10 FOR UPDATE SKIP LOCKED
            )
            UPDATE external_operations e SET checks=checks+1, checked_at=now(), version=version+1,
                check_after=now()+least(checks+1,10)*interval '1 minute'
            FROM due WHERE e.request_key=due.request_key
            RETURNING e.request_key, e.operation_id, e.endpoint, e.execution_identity, e.version,
                (SELECT user_id FROM mpvm_personal_sessions s WHERE s.binding=e.execution_identity) AS user_id
        """).fetchall()


def checked(key: str, version: int, result: str) -> None:
    with connect() as conn:
        conn.execute("""
            UPDATE external_operations SET result=%s, updated_at=now(), version=version+1
            WHERE request_key=%s AND state='submitted' AND version=%s
        """, (result, key, version))


def recent() -> list[dict[str, Any]]:
    with connect() as conn:
        return conn.execute("""
            SELECT request_key, asset_ids, state, operation_id, checks, checked_at, result, created_at,
                (state='unknown' OR (state='submitted' AND (checks>=24 OR endpoint IS NULL))) AS manual_review
            FROM external_operations
            WHERE state IN ('unknown','submitted') OR checks>0
            ORDER BY (state='unknown') DESC, (state='submitted') DESC, updated_at DESC LIMIT 50
        """).fetchall()
