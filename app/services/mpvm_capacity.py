"""Shared admission control for HTTP calls, independent of the worker count."""
from collections.abc import Iterator
from contextlib import contextmanager
from os import getenv
from threading import Event, Thread
from time import monotonic, sleep
from urllib.parse import urlsplit
from uuid import UUID, uuid4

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


def _renew(token: UUID, done: Event) -> None:
    while not done.wait(25):
        try:
            if not store.extend(token):
                return
        except Exception:
            log_exception("runtime", "mpvm.permit.renew_failed")


def feedback(response: requests.Response, elapsed: float) -> int:
    history = getattr(getattr(response.raw, "retries", None), "history", ()) or ()
    if (response.status_code in (429, 502, 503, 504) or elapsed >= SLOW_SECONDS
            or any(item.status in (429, 502, 503, 504) for item in history)):
        return -1
    return 1 if response.status_code < 400 else 0


@contextmanager
def permit(url: str) -> Iterator[list[requests.Response]]:
    endpoint = origin(url)
    token = uuid4()
    waiting = monotonic()
    deadline = waiting + WAIT_SECONDS
    done = Event()
    outcome = 0
    responses: list[requests.Response] = []
    try:
        delay = 0.05
        while not store.acquire(endpoint, token, lane.get(), CEILING, ROTATION):
            if monotonic() >= deadline:
                raise requests.Timeout("MP VM request queue timeout")
            sleep(delay)
            delay = min(0.5, delay * 1.5)
        Thread(target=_renew, args=(token, done), daemon=True, name="mpvm-permit").start()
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
        done.set()
        try:
            store.release(endpoint, token, CEILING, outcome)
        except Exception:
            # A completed remote mutation must not appear failed because of local cleanup.
            log_exception("runtime", "mpvm.permit.release_failed")
