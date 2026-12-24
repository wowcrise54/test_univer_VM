"""Preserve the originating workload across nested background pools."""
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from contextvars import ContextVar, copy_context
from functools import wraps
from typing import Any, TypeVar

from .mpvm_identity import current

T = TypeVar("T")
lane: ContextVar[str] = ContextVar("mpvm_lane", default="interactive")


def run_in_lane[TResult](queue: str, function: Callable[..., TResult], /, *args: Any, **kwargs: Any) -> TResult:
    category = lane.get()
    if queue.startswith(("passport-sync", "runtime-", "docker-group-cleanup", "removal-recovery")):
        category = "sync"
    elif queue.startswith("automation-"):
        category = "automation"
    elif category == "interactive":
        category = "manual"
    token = lane.set(category)
    service = queue.startswith(("automation-", "passport-sync", "runtime-"))
    identity = current.set(None) if service else None
    try:
        return function(*args, **kwargs)
    finally:
        if identity is not None:
            current.reset(identity)
        lane.reset(token)


def background_call[**P, R](function: Callable[P, R]) -> Callable[P, R]:
    """FastAPI BackgroundTasks bypass OperationRunner but can inherit an automation lane."""
    @wraps(function)
    def wrapped(*args: P.args, **kwargs: P.kwargs) -> R:
        return run_in_lane("manual", function, *args, **kwargs)

    return wrapped


class WorkloadExecutor(ThreadPoolExecutor):
    def submit(self, fn: Callable[..., T], /, *args: Any, **kwargs: Any) -> Future[T]:
        return super().submit(copy_context().run, fn, *args, **kwargs)
