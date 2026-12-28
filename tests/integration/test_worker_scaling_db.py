from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Event
from uuid import uuid4

from app.api.health import RUNTIME_GAUGES, render_metrics
from app.persistence.connection import connect
from app.repositories import jobs, runtime_metrics, runtime_nodes
from app.services.workflow_engine import WorkflowEngine
from app.telemetry import observe


def test_multiple_workers_claim_once_and_do_not_starve_old_jobs(test_db):
    with connect() as conn:
        old = jobs.enqueue(conn, "sample", "old", {}, priority=0)
        conn.execute("UPDATE runtime_jobs SET available_at=now()-interval '6 minutes' WHERE id=%s", (old,))
        ids = [jobs.enqueue(conn, "sample", str(i), {}, priority=3) for i in range(60)]
    first = jobs.claim(["sample"])
    assert first["id"] == old
    assert jobs.settle(first)
    barrier = Barrier(4, timeout=10)
    calls = []

    def consume():
        received = []

        def handler(job, stop):
            if not received:
                barrier.wait()
            received.append(job["id"])
            calls.append(job["id"])

        engine = WorkflowEngine(jobs, {"sample": handler})
        while engine.work_once(Event()):
            pass
        return len(received)

    with ThreadPoolExecutor(4) as pool:
        workers = [pool.submit(consume) for _ in range(4)]
        assert all(worker.result(timeout=30) > 0 for worker in workers)
    assert Counter(calls) == Counter(ids)
    assert runtime_metrics.collect()["jobs_running"] == 0


def test_dispatch_coalesces_burst_but_keeps_newer_version_untouched(test_db):
    with connect() as conn:
        for _ in range(8):
            jobs.inventory_updated(conn, "private-host")
        conn.execute("INSERT INTO runtime_outbox(topic,asset_id,payload_version) VALUES ('AssetInventoryUpdated','x',2)")
    assert jobs.dispatch() == 8
    assert jobs.dispatch() == 0
    assert jobs.claim(["assessment"])["payload"] == {"asset_id": "private-host"}
    assert jobs.claim(["assessment"]) is None
    assert runtime_metrics.collect()["outbox_unsupported"] == 1


def test_metrics_are_numeric_and_ignore_expired_capacity_and_identifiers(test_db):
    node = uuid4()
    observe("request", 0.1)
    runtime_nodes.heartbeat(node, "remote-worker", capacity={"slots": 4, "busy": 2})
    with connect() as conn:
        jobs.enqueue(conn, "test", "unpublished-key", {"asset_id": "private-host"})
    values = runtime_metrics.collect()
    assert set(values) == set(RUNTIME_GAUGES)
    assert values["worker_capacity"] == 4 and values["worker_capacity_used"] == 2
    assert values["request_duration_seconds"] > 0
    body = render_metrics(database_ready=True, mpvm_connected=False, operations=None, runtime=values)
    assert "mpvm_jobs_queued 1" in body
    for private in (str(node), "private-host", "unpublished-key"):
        assert private not in body
    with connect() as conn:
        conn.execute("UPDATE runtime_nodes SET seen_at=now()-interval '10 minutes'")
    assert runtime_metrics.collect()["worker_capacity"] == 0
