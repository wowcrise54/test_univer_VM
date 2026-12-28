"""Execution of one leased, restartable workflow step.

Only handlers whose side effects can be replayed belong in the local registry.
External launches use their own journal and the shared recovery policy.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from os import getenv
from threading import Event, Thread
from time import monotonic
from typing import Any, Protocol

from .. import tracing
from ..diagnostics import diagnostic_context, log_event, log_exception
from ..domain.errors import DomainError
from ..job_settings import TIMING, JobTiming
from ..telemetry import observe, observe_wait, queue_name

Row = dict[str, Any]


class QueueStore(Protocol):
    def claim(self, kinds: list[str], *, universal: bool = False) -> Row | None: ...
    def renew(self, job: Row, progress: int | None = None) -> bool: ...
    def settle(
        self, job: Row, error: str | None = None, *, interrupted: bool = False, retryable: bool = True,
    ) -> bool: ...


class JobControl(Event):
    def __init__(self, clock: Callable[[], float] = monotonic) -> None:
        super().__init__()
        self.clock = clock
        self.last_progress = clock()

    def advance(self) -> None:
        self.last_progress = self.clock()


Handler = Callable[[Row, JobControl], None]


def stall_timeout(kind: str) -> int:
    try:
        return max(1, int(getenv(f"MPVM_STALL_{kind.upper()}_SECONDS", "1800")))
    except ValueError:
        log_event("runtime", "job.invalid_stall_timeout", kind=kind)
        return 1800


@dataclass(frozen=True, slots=True)
class WorkflowEngine:
    store: QueueStore
    handlers: Mapping[str, Handler]
    timing: JobTiming = TIMING
    clock: Callable[[], float] = monotonic
    timeout: Callable[[str], int] = stall_timeout

    def work_once(
        self, shutdown: Event, kinds: list[str] | None = None, *,
        announce: Callable[[], None] | None = None, terminate_worker: Callable[[], None] | None = None,
    ) -> bool:
        accepted = list(self.handlers) if kinds is None else kinds
        if not set(accepted).issubset(self.handlers):
            raise ValueError("Unregistered job kind")
        job = self.store.claim(accepted, universal=kinds is None)
        if job is None:
            return False
        if job.get("claimed_at") and job.get("queued_at"):
            observe_wait(job["kind"], (job["claimed_at"] - job["queued_at"]).total_seconds())
        started = self.clock()
        try:
            with tracing.span("job." + queue_name(job["kind"]), parent=job.get("traceparent"),
                              kind=tracing.SpanKind.CONSUMER), diagnostic_context(
                job_id=str(job["id"]), stage=job["kind"], trace_id=tracing.identifier(),
            ):
                self._execute(job, shutdown, announce, terminate_worker)
        finally:
            observe("workflow", self.clock() - started)
        return True

    def _execute(
        self, job: Row, shutdown: Event, announce: Callable[[], None] | None,
        terminate_worker: Callable[[], None] | None,
    ) -> None:
        stop = JobControl(self.clock)
        finished = Event()
        timeout = self.timeout(job["kind"])
        heartbeat_error: str | None = None

        def heartbeat() -> None:
            nonlocal heartbeat_error
            next_signal = 0.0
            while not finished.wait(min(2, self.timing.heartbeat)):
                try:
                    if self.clock() - stop.last_progress >= timeout:
                        heartbeat_error = "progress_timeout"
                        stop.set()
                        log_event("runtime", "job.stalled", job_id=job["id"])
                        if terminate_worker and not finished.wait(min(5, self.timing.lease / 2)):
                            terminate_worker()
                        return
                    if announce and self.clock() >= next_signal:
                        announce()
                        next_signal = self.clock() + self.timing.heartbeat
                    if shutdown.is_set() or not self.store.renew(job):
                        stop.set()
                        return
                except Exception:
                    heartbeat_error = "heartbeat_failed"
                    stop.set()
                    log_exception("runtime", "job.heartbeat.failed", job_id=job["id"])
                    return

        thread = Thread(target=heartbeat, daemon=True, name="workflow-heartbeat")
        thread.start()
        error = None
        retryable = True
        try:
            if shutdown.is_set() or not self.store.renew(job, 1):
                stop.set()
            elif job.get("payload_version", 1) != 1:
                error, retryable = "unsupported_payload_version", False
            else:
                self.handlers[job["kind"]](job, stop)
        except (MemoryError, SystemExit, KeyboardInterrupt):
            raise
        except Exception as exc:
            error = type(exc).__name__
            retryable = not isinstance(exc, DomainError) or exc.retryable
            log_event("runtime", "job.failed", error=error, job_id=job["id"], attempt=job["attempts"])
        finally:
            finished.set()
            thread.join()
        if heartbeat_error:
            error, retryable = heartbeat_error, True
        interrupted = stop.is_set() and shutdown.is_set() and not error
        if error:
            tracing.failed()
        if not self.store.settle(job, error, interrupted=interrupted, retryable=retryable):
            log_event("runtime", "job.ownership_lost", job_id=job["id"])
