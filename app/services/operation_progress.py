"""Fan out bounded, read-only progress signals without pinning a connection per tab."""
import asyncio
import json
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any

from ..diagnostics import log_event
from ..repositories.operations import progress_snapshot
from .snapshot_cache import SnapshotCache

_snapshot = SnapshotCache(name="operation-progress", ttl_seconds=1, max_stale_seconds=1)
Probe = Callable[[], Awaitable[bool]]


def current_progress() -> dict[str, Any]:
    value = _snapshot.get("progress", progress_snapshot)
    value.pop("snapshot", None)
    return value


async def progress_events(
    authorized: Probe, disconnected: Probe, *, load: Callable[[], dict[str, Any]] = current_progress,
    interval: float = 2,
) -> AsyncIterator[str]:
    previous = None
    tick = 0
    while not await disconnected():
        try:
            if tick % 5 == 0 and not await authorized():
                yield "event: revoked\ndata: {}\n\n"
                return
            sample = await asyncio.to_thread(load)
        except Exception as exc:
            log_event("runtime", "progress.unavailable", error=type(exc).__name__)
            return
        if sample != previous:
            public = {key: int(sample[key]) for key in ("active", "progress", "revision")}
            yield f"event: progress\ndata: {json.dumps(public)}\n\n"
            previous = sample
        elif tick % 5 == 0:
            yield "event: heartbeat\ndata: {}\n\n"
        tick += 1
        await asyncio.sleep(interval)
