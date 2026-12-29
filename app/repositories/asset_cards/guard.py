"""Cross-process ownership of a remote asset and any rebound local identity."""
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from threading import Event
from typing import Any

import psycopg

from ...persistence import connection

_owner: ContextVar[psycopg.Connection[dict[str, Any]] | None] = ContextVar("card_owner", default=None)


class SaveCancelled(RuntimeError):
    pass


class AssetBusy(RuntimeError):
    def __init__(self) -> None:
        super().__init__("Актив уже обрабатывается другим заданием.")


_held: ContextVar[frozenset[str]] = ContextVar("card_ids", default=frozenset())


def include(asset_ids: list[str]) -> None:
    """Extend the outer guard until removal finishes, without waiting on other owners."""
    conn = _owner.get()
    if conn is None:
        raise RuntimeError("Missing card ownership")
    missing = set(asset_ids) - _held.get()
    if not missing:
        verify()
        return
    rows = conn.execute("""
        SELECT pg_try_advisory_lock(1297106511, k) AS acquired FROM (
            SELECT DISTINCT hashtext(id) AS k FROM unnest(%s::text[]) id ORDER BY k
        ) keys
    """, (sorted(missing),)).fetchall()
    if not rows or not all(row["acquired"] for row in rows):
        raise AssetBusy()
    _held.set(_held.get() | missing)


@contextmanager
def hold(asset_ids: list[str]) -> Iterator[None]:
    if _owner.get() is not None:
        include(asset_ids)
        yield
        return
    # A dedicated session releases all its locks on close, including after a
    # worker crash. Never return session locks to the pool or hold an idle TX.
    with connection._connect_direct() as conn:
        conn.autocommit = True
        token = _owner.set(conn)
        ids = _held.set(frozenset())
        try:
            include(asset_ids)
            yield
        finally:
            _held.reset(ids)
            _owner.reset(token)


@contextmanager
def build_slot(cancel: Event | None = None) -> Iterator[None]:
    """Bound direct API builds together with jobs from all workers."""
    conn = _owner.get()
    if conn is None:
        raise RuntimeError("Missing card ownership")
    while True:
        for slot in (1, 2):
            row = conn.execute("SELECT pg_try_advisory_lock(1297106513, %s) AS ok", (slot,)).fetchone()
            if row and row["ok"]:
                try:
                    yield
                finally:
                    conn.execute("SELECT pg_advisory_unlock(1297106513, %s)", (slot,))
                return
        if cancel is None:
            raise AssetBusy()
        if cancel.wait(0.25):
            raise SaveCancelled()


def verify() -> None:
    conn = _owner.get()
    if conn is not None:
        conn.execute("SELECT 1")


def ensure_writable(conn: psycopg.Connection[dict[str, Any]], asset_ids: list[str]) -> None:
    # A worker may have died after submission. Its session lock is gone,
    # but the saved evidence must survive until the journal has a result.
    if not available(conn, asset_ids):
        raise AssetBusy()
    if conn.execute("""
        SELECT 1 FROM external_operations e
        WHERE e.state IN ('unknown','submitted') AND (
            e.asset_ids && %s::text[] OR e.asset_ids && ARRAY(
                SELECT c.stats_json::jsonb->>'remote_asset_id' FROM asset_cards c
                WHERE c.asset_id=ANY(%s::text[])
            )
        ) LIMIT 1
    """, (asset_ids, asset_ids)).fetchone() is not None:
        from ..external_operations import ReviewRequired

        raise ReviewRequired()


def available(conn: psycopg.Connection[dict[str, Any]], asset_ids: list[str]) -> bool:
    if _owner.get() is not None:
        include(asset_ids)
        return True
    return all(row["acquired"] for row in conn.execute("""
        SELECT pg_try_advisory_xact_lock(1297106511, hashtext(id)) AS acquired
        FROM unnest(%s::text[]) id
    """, (asset_ids,)))
