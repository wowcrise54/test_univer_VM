"""Process-local totals, fenced by the shared PostgreSQL catalog revision.

The memo is bounded: more distinct filters than :data:`_MAX_ENTRIES` clears
it, which is safe because a miss only costs one re-computed ``COUNT(*)``.
"""

from __future__ import annotations

from threading import Lock

_MAX_ENTRIES = 512

_lock = Lock()
_revision = 0


def observe_revision(value: int) -> None:
    global _revision
    with _lock:
        if value != _revision:
            _totals.clear()
            _revision = value


_totals: dict[tuple[str, str, str, int], int] = {}


def passport_total_key(
    q: str | None,
    severity: str | None,
    pdql_token: str | None,
    circl_revision: int = 0,
) -> tuple[str, str, str, int]:
    """Cache key for the list filters (q and severity are matched case-insensitively)."""
    return (
        q.casefold() if q else "",
        severity.casefold() if severity else "",
        pdql_token or "",
        circl_revision,
    )


def cached_passport_total(key: tuple[str, str, str, int]) -> int | None:
    with _lock:
        return _totals.get(key)


def remember_passport_total(key: tuple[str, str, str, int], total: int, revision: int | None = None) -> None:
    with _lock:
        if revision is not None and revision != _revision:
            return
        if key not in _totals and len(_totals) >= _MAX_ENTRIES:
            _totals.clear()
        _totals[key] = total


def invalidate_passport_totals() -> None:
    """Drop every cached total; call after any committed write to ``vulnerability_passports``."""
    with _lock:
        _totals.clear()
