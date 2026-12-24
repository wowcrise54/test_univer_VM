from __future__ import annotations

import os
import threading
from collections import Counter
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from concurrent.futures import wait as wait_for_futures
from typing import Any

from ..domain.errors import QueueFull
from ..mpvm_lanes import WorkloadExecutor, run_in_lane


class CancellationRegistry:
    """Thread-safe registry for cancellation tokens owned by active jobs."""

    def __init__(self) -> None:
        self._events: dict[tuple[str, str], threading.Event] = {}
        self._lock = threading.Lock()

    def register(self, kind: str, operation_id: str) -> threading.Event:
        token = threading.Event()
        with self._lock:
            self._events[(kind, operation_id)] = token
        return token

    def get(self, kind: str, operation_id: str) -> threading.Event | None:
        with self._lock:
            return self._events.get((kind, operation_id))

    def cancel(self, kind: str, operation_id: str) -> bool:
        token = self.get(kind, operation_id)
        if token is None:
            return False
        token.set()
        return True

    def remove(self, kind: str, operation_id: str) -> None:
        with self._lock:
            self._events.pop((kind, operation_id), None)

    def cancel_all(self) -> None:
        with self._lock:
            tokens = list(self._events.values())
            self._events.clear()
        for token in tokens:
            token.set()


class OperationRunner:
    """Lifecycle owner for named in-process executors and cancellation tokens."""

    def __init__(self, worker_limits: dict[str, int]) -> None:
        self._worker_limits = dict(worker_limits)
        self._executors: dict[str, ThreadPoolExecutor] = {}
        self._futures: set[Future[Any]] = set()
        self._outstanding: Counter[str] = Counter()
        self.rediscover = threading.Event()
        self._lock = threading.Lock()
        self.cancellations = CancellationRegistry()
        self._closed = False

    def start(self) -> None:
        with self._lock:
            if self._closed and any(not task.done() for task in self._futures):
                raise RuntimeError("Previous operations are still running")
            self._closed = False

    def available(self, queue: str) -> int:
        """A hint for SQL LIMIT. Admission is checked again under the lock."""
        with self._lock:
            return 0 if self._closed else max(0, self._worker_limits.get(queue, 1) - self._outstanding[queue])

    def has_room(self, queue: str) -> bool:
        with self._lock:
            return not self._closed and self._outstanding[queue] < 2 * max(1, self._worker_limits.get(queue, 1))

    def capacity(self, queues: tuple[str, ...]) -> dict[str, int]:
        with self._lock:
            return {
                "slots": sum(self._worker_limits.get(queue, 1) for queue in queues),
                "busy": sum(self._outstanding[queue] for queue in queues),
            }

    def try_submit(self, queue: str, function: Callable[..., Any], /, *args: Any, **kwargs: Any) -> Future[Any] | None:
        """Durable callers can leave work in PostgreSQL until a slot opens."""
        return self._submit(True, queue, function, args, kwargs)

    def submit(self, queue: str, function: Callable[..., Any], /, *args: Any, **kwargs: Any) -> Future[Any]:
        future = self._submit(False, queue, function, args, kwargs)
        assert future is not None
        return future

    def _submit(
        self, bounded: bool, queue: str, function: Callable[..., Any], args: tuple[Any, ...], kwargs: dict[str, Any],
    ) -> Future[Any] | None:
        with self._lock:
            if self._closed:
                raise RuntimeError("Operation runner is shutting down")
            workers = max(1, self._worker_limits.get(queue, 1))
            if bounded and self._outstanding[queue] >= workers:
                return None
            # At most one waiting call per worker in embedded mode. Do not
            # block here: callers may hold locks needed by a completing job.
            if self._outstanding[queue] >= 2 * workers:
                self.rediscover.set()
                raise QueueFull()
            executor = self._executors.get(queue)
            if executor is None:
                executor = WorkloadExecutor(max_workers=workers, thread_name_prefix=queue)
                self._executors[queue] = executor
            future = executor.submit(run_in_lane, queue, function, *args, **kwargs)
            self._futures.add(future)
            self._outstanding[queue] += 1
        future.add_done_callback(lambda task: self._forget(queue, task))
        return future

    def _forget(self, queue: str, future: Future[Any]) -> None:
        with self._lock:
            self._futures.discard(future)
            self._outstanding[queue] -= 1

    def active_count(self) -> int:
        with self._lock:
            return sum(not future.done() for future in self._futures)

    def shutdown(self, *, wait: bool = False, timeout: float | None = None) -> None:
        with self._lock:
            pending = tuple(self._futures)
            executors = list(self._executors.values())
            self._executors.clear()
            self._closed = True
        self.cancellations.cancel_all()
        for executor in executors:
            executor.shutdown(wait=wait and timeout is None, cancel_futures=True)
        if wait and timeout is not None:
            running = [task for task in pending if not task.done()]
            if running and wait_for_futures(running, timeout=timeout).not_done:
                raise TimeoutError("Operations still active, retaining database resources")


class EmbeddedJobs:
    """Single-process fallback using the same queue and handlers as external workers."""

    def __init__(self, runner: OperationRunner) -> None:
        self._runner = runner
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._futures: dict[str, Future[Any]] = {}

    def start(self) -> None:
        if os.getenv("MPVM_EXTERNAL_WORKERS") == "1":
            return
        from ..services.job_runtime import run

        with self._lock:
            if self._stop.is_set():
                self._stop = threading.Event()
                self._futures.clear()
            for role in ("scheduler", "worker"):
                task = self._futures.get(role)
                if task is None or task.done():
                    self._futures[role] = self._runner.submit(
                        f"runtime-{role}", run, role, self._stop
                    )

    def stop(self) -> None:
        with self._lock:
            self._stop.set()
