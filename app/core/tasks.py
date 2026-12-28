"""A task sink for request handlers and an ordered collector for local workflows."""
from __future__ import annotations

import asyncio
import inspect
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol


class TaskSink(Protocol):
    def add_task(self, func: Callable[..., Any], /, *args: Any, **kwargs: Any) -> None: ...


@dataclass(frozen=True, slots=True)
class PendingCall:
    func: Callable[..., Any]
    args: tuple[Any, ...]
    kwargs: dict[str, Any]


class PendingCalls:
    def __init__(self) -> None:
        self.tasks: list[PendingCall] = []

    def add_task(self, func: Callable[..., Any], /, *args: Any, **kwargs: Any) -> None:
        self.tasks.append(PendingCall(func, args, kwargs))

    async def __call__(self) -> None:
        for task in self.tasks:
            if inspect.iscoroutinefunction(task.func):
                await task.func(*task.args, **task.kwargs)
            else:
                await asyncio.to_thread(task.func, *task.args, **task.kwargs)
