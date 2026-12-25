"""Synthetic CI budgets. No network calls, wall-clock gates only for the dedicated CI run."""
import os
from concurrent.futures import ThreadPoolExecutor
from statistics import median, quantiles
from threading import Barrier, Event
from time import perf_counter

from app.persistence.connection import connect
from app.repositories import jobs, operations
from app.services.workflow_engine import WorkflowEngine


def test_operation_burst_and_parallel_claim_regression(test_db):
    count = 600
    with connect() as conn:
        conn.execute("""
            INSERT INTO import_runs(source,started_at)
            SELECT 'load',now()::text FROM generate_series(1,%s)
        """, (count,))
        conn.execute("UPDATE import_runs SET status='completed',finished_at=clock_timestamp()::text")
    start = perf_counter()
    signals = 0
    while True:
        with connect() as conn:
            size = operations.project_pending(conn)
        if not size:
            break
        signals += size
    projection = perf_counter() - start
    assert signals == 1200
    repo = operations.OperationsRepository()
    assert repo.summary()["by_status"] == {"completed": 600}
    with connect() as conn:
        assert conn.execute("SELECT COUNT(*) AS n FROM operation_events").fetchone()["n"] == 600
        conn.execute("""
            INSERT INTO runtime_jobs(kind,dedup_key,payload)
            SELECT 'load_probe',n::text,'{}'::jsonb FROM generate_series(1,%s) n
        """, (count,))

    barrier = Barrier(8, timeout=15)

    def consume():
        accepted = []
        engine = WorkflowEngine(jobs, {"load_probe": lambda job, stop: accepted.append(job["id"])})
        barrier.wait()
        while engine.work_once(Event()):
            pass
        return accepted

    def read():
        latencies = []
        barrier.wait()
        for index in range(20):
            started = perf_counter()
            assert repo.list(limit=25, offset=index * 25)["total"] == 600
            assert repo.summary()["active"] == 0
            latencies.append(perf_counter() - started)
        return latencies

    started = perf_counter()
    with ThreadPoolExecutor(8) as pool:
        consumers = [pool.submit(consume) for _ in range(4)]
        readers = [pool.submit(read) for _ in range(4)]
        results = [future.result(timeout=60) for future in consumers]
        latencies = [value for future in readers for value in future.result(timeout=60)]
    elapsed = perf_counter() - started
    assert sum(map(len, results)) == len({key for batch in results for key in batch}) == 600
    assert all(results)
    p95 = quantiles(latencies, n=100, method="inclusive")[94]
    print(f"\nProjected {signals} signals in {projection:.3f}s. Queue {count/elapsed:.1f} jobs/s, "
          f"80 read pairs p50={median(latencies)*1000:.2f}ms p95={p95*1000:.2f}ms.")
    if os.getenv("MPVM_ENFORCE_PERFORMANCE") == "1":
        assert projection < 15, f"Slow projection: {projection:.3f}s"
        assert p95 < 0.75, f"Slow read p95: {p95:.3f}s"
        assert count / elapsed >= 20, f"Insufficient execution throughput: {count/elapsed:.1f}/s"
