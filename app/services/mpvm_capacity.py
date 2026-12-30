"""Shared admission control for HTTP calls, independent of the worker count."""
from collections.abc import Iterator
from contextlib import contextmanager
from os import getenv
from threading import Event, Lock, Thread
from time import monotonic, sleep
from urllib.parse import urlsplit
from uuid import UUID, uuid4
from weakref import WeakValueDictionary

import requests

from ..diagnostics import log_exception
from ..mpvm_lanes import lane
from ..repositories import mpvm_capacity as store
from ..telemetry import observe

# Interleave 6/6/5/3 turns. An idle lane never blocks another one.
ROTATION = ("interactive", "manual", "automation", "sync") * 3 + (
    "interactive", "manual", "automation", "interactive", "manual", "automation", "interactive", "manual",
)
CEILING = max(1, int(getenv("MPVM_GLOBAL_REQUEST_LIMIT", "20")))
WAIT_SECONDS = max(1, int(getenv("MPVM_ADMISSION_TIMEOUT_SECONDS", "60")))
SLOW_SECONDS = max(1, int(getenv("MPVM_SLOW_REQUEST_SECONDS", "15")))


def origin(url: str) -> str:
    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise requests.exceptions.InvalidURL("Invalid MP VM endpoint")
    host = parsed.hostname.lower().rstrip(".")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return f"{parsed.scheme}://{host}:{port}"


_RENEW_SECONDS = 25
_leases: dict[UUID, float] = {}
_lock = Lock()
_worker: Thread | None = None
_decisions: WeakValueDictionary[str, Lock] = WeakValueDictionary()
_waiters: dict[tuple[str, str], dict[UUID, Event]] = {}


def _renew() -> None:
    global _worker
    while True:
        sleep(_RENEW_SECONDS)
        with _lock:
            if not _leases:
                _worker = None
                return
            now = monotonic()
            due = [token for token, deadline in _leases.items() if deadline <= now]
            for token in due:
                _leases[token] = now + _RENEW_SECONDS
        try:
            if due:
                store.extend(due)
        except Exception:
            log_exception("runtime", "mpvm.permit.renew_failed")


def _track(token: UUID) -> None:
    global _worker
    with _lock:
        _leases[token] = monotonic() + _RENEW_SECONDS
        if _worker is None or not _worker.is_alive():
            _worker = Thread(target=_renew, daemon=True, name="mpvm-permit")
            _worker.start()


def feedback(response: requests.Response, elapsed: float) -> int:
    history = getattr(getattr(response.raw, "retries", None), "history", ()) or ()
    if (response.status_code in (429, 502, 503, 504) or elapsed >= SLOW_SECONDS
            or any(item.status in (429, 502, 503, 504) for item in history)):
        return -1
    return 1 if response.status_code < 400 else 0


def _acquire(endpoint: str, token: UUID, deadline: float) -> None:
    category = lane.get()
    key = (endpoint, category)
    with _lock:
        decision = _decisions.setdefault(endpoint, Lock())
    wake = None
    delay = 0.05
    try:
        while True:
            # Only one local connection needs to contend for the same PostgreSQL policy row.
            if not decision.acquire(timeout=max(0, deadline - monotonic())):
                raise requests.Timeout("MP VM request queue timeout")
            try:
                if store.acquire(endpoint, token, category, CEILING, ROTATION):
                    return
                if wake is None:
                    wake = Event()
                    with _lock:
                        _waiters.setdefault(key, {})[token] = wake
            finally:
                decision.release()
            remaining = deadline - monotonic()
            if remaining <= 0:
                raise requests.Timeout("MP VM request queue timeout")
            # Other processes cannot signal this event, so retain bounded polling.
            wake.wait(min(remaining, delay))
            wake.clear()
            if monotonic() >= deadline:
                raise requests.Timeout("MP VM request queue timeout")
            delay = min(0.5, delay * 1.5)
    finally:
        if wake is not None:
            with _lock:
                del _waiters[key][token]
                if not _waiters[key]:
                    del _waiters[key]


@contextmanager
def permit(url: str) -> Iterator[list[requests.Response]]:
    endpoint = origin(url)
    token = uuid4()
    waiting = monotonic()
    deadline = waiting + WAIT_SECONDS
    outcome = 0
    responses: list[requests.Response] = []
    try:
        _acquire(endpoint, token, deadline)
        _track(token)
        started = monotonic()
        observe("admission", started - waiting)
        try:
            yield responses
        except requests.Timeout:
            outcome = -1
            raise
        else:
            if responses:
                outcome = feedback(responses[0], monotonic() - started)
        finally:
            observe("request", monotonic() - started)
    finally:
        with _lock:
            _leases.pop(token, None)
        try:
            store.release(endpoint, token, CEILING, outcome)
        except Exception:
            # A completed remote mutation must not appear failed because of local cleanup.
            log_exception("runtime", "mpvm.permit.release_failed")
        else:
            # Wake the local head of each lane. PostgreSQL still decides the weighted turn.
            with _lock:
                for (target, _category), pending in _waiters.items():
                    if target == endpoint:
                        next(iter(pending.values())).set()
