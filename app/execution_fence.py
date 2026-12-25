"""Fail closed at the transport boundary if a dedicated executor loses its lock."""
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from os import getenv

_probe: Callable[[], None] | None = None


@contextmanager
def holding(probe: Callable[[], None]) -> Iterator[None]:
    # One role per process. Unlike a ContextVar this reaches the socket server
    # and all of the executor's independently created threads.
    global _probe
    if _probe is not None:
        raise RuntimeError("An execution role is already installed")
    probe()
    _probe = probe
    try:
        yield
    finally:
        _probe = None


def before_mutation(method: str) -> None:
    if method.upper() in {"GET", "HEAD", "OPTIONS"} or not getenv("MPVM_EXECUTION_ROLE"):
        return
    probe = _probe
    if probe is None:
        raise RuntimeError("Execution role is not active")
    probe()
