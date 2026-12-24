from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

import pytest

from app.job_settings import JobTiming
from app.persistence.connection import connect
from app.repositories import jobs, runtime_nodes
from app.services.job_runtime import scheduler_step


def test_timing_bounds():
    timing = JobTiming()
    assert timing.lease + timing.heartbeat == timing.recovery
    with pytest.raises(ValueError):
        JobTiming(10, 30, 35)


def test_leader_takeover_and_stale_scheduler(test_db):
    nodes = [uuid4(), uuid4()]
    for node in nodes:
        runtime_nodes.heartbeat(node, "scheduler")
    with ThreadPoolExecutor(2) as pool:
        list(pool.map(scheduler_step, nodes))
    with connect() as conn:
        old = conn.execute("SELECT owner FROM runtime_leader").fetchone()["owner"]
        assert conn.execute("SELECT count(*) AS n FROM runtime_jobs WHERE kind='sweep'").fetchone()["n"] == 1
        conn.execute("UPDATE runtime_leader SET expires_at=now()-interval '1 second'")
        jobs.inventory_updated(conn, "first")
    new = next(node for node in nodes if node != old)
    assert scheduler_step(new) == 1
    with connect() as conn:
        jobs.inventory_updated(conn, "second")
    assert scheduler_step(old) == 0
    runtime_nodes.resign(old)
    assert runtime_nodes.status() == {"workers": 0, "schedulers": 1, "leader": True}
    assert scheduler_step(new) == 1
    runtime_nodes.resign(new)
    assert not runtime_nodes.status()["leader"]


def test_recovery_between_periodic_ticks(test_db):
    leader, worker = uuid4(), uuid4()
    scheduler_step(leader)
    runtime_nodes.heartbeat(worker, "worker")
    assert runtime_nodes.status()["workers"] == 1
    jobs.submit_singleton("test", {})
    job = jobs.claim(["test"])
    with connect() as conn:
        conn.execute("UPDATE runtime_nodes SET seen_at=now()-interval '1 hour'")
        conn.execute("UPDATE runtime_jobs SET lease_until=now() WHERE id=%s", (job["id"],))
    assert runtime_nodes.status()["workers"] == 0
    scheduler_step(leader)
    retry = jobs.claim(["test"])
    assert job["id"] == retry["id"]
    assert not jobs.settle(job)
    assert jobs.settle(retry)


def test_embedded_health_does_not_require_external_executors(test_db, monkeypatch):
    from app.services.job_runtime import job_alerts, worker_status

    monkeypatch.delenv("MPVM_EXTERNAL_WORKERS", raising=False)
    monkeypatch.delenv("MPVM_EXTERNAL_EXECUTION", raising=False)
    leader = uuid4()
    runtime_nodes.heartbeat(leader, "scheduler")
    runtime_nodes.heartbeat(uuid4(), "worker")
    scheduler_step(leader)
    assert job_alerts(set())["unavailable"] == {}
    assert worker_status(True)["state"] == "ok"
    monkeypatch.setenv("MPVM_EXTERNAL_WORKERS", "1")
    monkeypatch.setenv("MPVM_EXTERNAL_EXECUTION", "1")
    assert worker_status(True)["state"] == "degraded"
    assert job_alerts(set())["unavailable"] == {"remote-worker": "down", "automation-worker": "down"}
