from concurrent.futures import ThreadPoolExecutor
from threading import Event

import pytest

from app.core.runtime import OperationRunner
from app.services.snapshot_cache import SnapshotCache


def test_late_loader_cannot_overwrite_fresh_snapshot():
    cache = SnapshotCache(name="test")
    started, release = Event(), Event()

    def slow():
        started.set()
        assert release.wait(5)
        return {"value": "old"}

    with ThreadPoolExecutor(1) as pool:
        future = pool.submit(cache.get, "summary", slow)
        assert started.wait(5)
        try:
            cache.invalidate()
            assert cache.get("summary", lambda: {"value": "new"})["value"] == "new"
        finally:
            release.set()
        future.result()
    assert cache.get("summary", lambda: pytest.fail("lost fresh snapshot"))["value"] == "new"


def test_shutdown_rejects_late_submit_until_explicit_restart():
    runner = OperationRunner({"test": 1})
    runner.shutdown()
    with pytest.raises(RuntimeError, match="shutting down"):
        runner.submit("test", lambda: 1)
    runner.start()
    try:
        assert runner.submit("test", lambda: 2).result(timeout=2) == 2
    finally:
        runner.shutdown(wait=True, timeout=2)
