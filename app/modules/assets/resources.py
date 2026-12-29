"""Shared cache and admission controls of a single application."""
from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True, slots=True)
class AssetResources:
    semaphore: threading.BoundedSemaphore = field(default_factory=lambda: threading.BoundedSemaphore(1))
    cache: dict[tuple[str, str], tuple[float, dict[str, Any]]] = field(default_factory=dict)
    inflight: dict[tuple[str, str], threading.Event] = field(default_factory=dict)
    lock: threading.Lock = field(default_factory=threading.Lock)
    ttl: int = 3600
    client_factory: Callable[..., Any] | None = None
    empty_collections: str = "linux"
    verify_percent: int = 1
    full_node_types: frozenset[str] = frozenset({"auto"})
