"""Bounded numeric measurements. No endpoint, user, asset or operation labels."""
from bisect import bisect_left
from collections import Counter, defaultdict
from secrets import randbits
from threading import Lock
from typing import Literal, get_args

Metric = Literal["db_pool_wait", "request", "admission", "workflow", "http"]
METRICS = get_args(Metric)
QUEUES = ("assessment", "analytics", "sweep", "audit_retention", "remediation", "remediation_batch",
          "backfill", "risk_projection", "operations_projection", "operations_repair", "other")
BOUNDS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10, 30, 60, 120, 300, 900, 3600)
PROCESS = randbits(48)
_lock = Lock()
_sums: defaultdict[str, float] = defaultdict(float)
_counts: Counter[str] = Counter()
_buckets: Counter[tuple[str, int]] = Counter()


def queue_name(value: str) -> str:
    return value if value in QUEUES else "other"


def observe_wait(queue: str, seconds: float) -> None:
    _observe("wait_" + queue_name(queue), seconds)


def observe(metric: Metric, seconds: float) -> None:
    _observe(metric, seconds)


def _observe(metric: str, seconds: float) -> None:
    seconds = max(0.0, seconds)
    with _lock:
        _sums[metric] += seconds
        _counts[metric] += 1
        _buckets[metric, bisect_left(BOUNDS, seconds)] += 1


def snapshot() -> dict[str, float]:
    with _lock:
        return {
            "process": PROCESS,
            **{f"{name}_bucket_{i}": value for (name, i), value in _buckets.items()},
            **{f"{name}_seconds": round(value, 6) for name, value in _sums.items()},
            **{f"{name}_count": count for name, count in _counts.items()},
        }
