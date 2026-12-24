"""Bounded numeric measurements. No endpoint, user, asset or operation labels."""
from collections import Counter, defaultdict
from threading import Lock
from typing import Literal

Metric = Literal["db_pool_wait", "request", "admission", "workflow"]
_lock = Lock()
_sums: defaultdict[str, float] = defaultdict(float)
_counts: Counter[str] = Counter()


def observe(metric: Metric, seconds: float) -> None:
    with _lock:
        _sums[metric] += max(0.0, seconds)
        _counts[metric] += 1


def snapshot() -> dict[str, float]:
    with _lock:
        return {
            **{f"{name}_seconds": round(value, 6) for name, value in _sums.items()},
            **{f"{name}_count": count for name, count in _counts.items()},
        }
