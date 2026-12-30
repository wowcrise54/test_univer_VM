"""One renewable claim per running scan. Draining never means operator cancellation."""
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from threading import Event, Lock, Thread

from ..diagnostics import log_exception
from ..job_settings import TIMING
from ..repositories.scan_tasks import postprocess


class Interrupted(RuntimeError):
    pass


class Lease:
    def __init__(self, run_id: str, worker_id: str, wake: Event) -> None:
        self.run_id = run_id
        self.worker_id = worker_id
        self.wake = wake
        self.draining = Event()
        self.done = Event()
        self.renewing = Lock()

    def interrupt(self) -> None:
        self.draining.set()
        self.wake.set()

    def heartbeat(self) -> None:
        while not self.done.wait(TIMING.heartbeat):
            with self.renewing:
                if self.done.is_set():
                    return
                try:
                    if postprocess.renew_scan(self.run_id, self.worker_id):
                        self.wake.set()
                except Exception:
                    if not self.done.is_set():
                        self.interrupt()
                        log_exception("scan", "scan.renew.failed", run_id=self.run_id)
                    return


_active: set[Lease] = set()
_lock = Lock()
_current: ContextVar[Lease | None] = ContextVar("active_scan", default=None)


def drain() -> None:
    with _lock:
        for lease in _active:
            lease.interrupt()


def check() -> None:
    lease = _current.get()
    if lease is not None and lease.draining.is_set():
        raise Interrupted("The scan will resume from its last checkpoint")


def stop_heartbeat() -> None:
    """Drain any in-flight renewal before the owner clears its database claim."""
    lease = _current.get()
    if lease is not None:
        with lease.renewing:
            lease.done.set()


@contextmanager
def hold(run_id: str, worker_id: str, wake: Event) -> Iterator[None]:
    lease = Lease(run_id, worker_id, wake)
    thread = Thread(target=lease.heartbeat, name="scan-heartbeat", daemon=True)
    identity = postprocess.owner.set((run_id, worker_id))
    local = _current.set(lease)
    with _lock:
        _active.add(lease)
    try:
        thread.start()
        yield
    finally:
        lease.done.set()
        with _lock:
            _active.discard(lease)
        _current.reset(local)
        postprocess.owner.reset(identity)
        if thread.is_alive():
            thread.join(timeout=TIMING.heartbeat)
