"""Commit the intent independently before issuing an irreversible HTTP request."""

from ..persistence.connection import connect
from .scan_tasks.postprocess import assert_owner


class ReviewRequired(RuntimeError):
    def __init__(self) -> None:
        super().__init__("Результат удаления в MP VM неизвестен. Требуется ручная сверка.")


def reserve(key: str, assets: list[str], *, resume_only: bool = False) -> str | None:
    ids = sorted(set(assets))
    if not ids:
        raise ValueError("An asset is required")
    with connect() as conn:
        assert_owner(conn)
        # Serialize overlapping batches only for this short transaction.
        conn.execute("""
            SELECT pg_advisory_xact_lock(k) FROM (
                SELECT DISTINCT hashtextextended(asset, 317) k
                FROM unnest(%s::text[]) asset ORDER BY k
            ) locks
        """, (ids,)).fetchall()
        row = conn.execute(
            "SELECT operation_id, asset_ids FROM external_operations WHERE request_key=%s", (key,),
        ).fetchone()
        if row:
            if row["asset_ids"] != ids or not row["operation_id"]:
                raise ReviewRequired()
            return str(row["operation_id"])
        if resume_only or conn.execute("""
            SELECT 1 FROM external_operations
            WHERE state IN ('unknown','submitted') AND asset_ids && %s::text[] LIMIT 1
        """, (ids,)).fetchone():
            raise ReviewRequired()
        conn.execute("""
            INSERT INTO external_operations(request_key,kind,asset_ids,state)
            VALUES (%s,'remove_assets',%s,'unknown')
        """, (key, ids))
    return None


def submitted(key: str, operation_id: str) -> None:
    with connect() as conn:
        if not operation_id or not conn.execute("""
            UPDATE external_operations SET state='submitted', operation_id=%s, updated_at=now()
            WHERE request_key=%s AND state='unknown'
        """, (operation_id, key)).rowcount:
            raise ReviewRequired()


def finish(key: str, operation_id: str, ok: bool) -> None:
    with connect() as conn:
        conn.execute("""
            UPDATE external_operations SET state=%s, updated_at=now()
            WHERE request_key=%s AND operation_id=%s AND state='submitted'
        """, ("completed" if ok else "failed", key, operation_id))
