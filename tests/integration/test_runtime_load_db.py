"""Opt-in process benchmark. Only synthetic local handlers and disposable PostgreSQL."""
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from uuid import uuid4

import pytest

from app.persistence.connection import connect
from app.repositories import jobs, runtime_nodes
from app.services.job_runtime import job_alerts

pytestmark = pytest.mark.skipif(os.getenv("MPVM_RUNTIME_LOAD") != "1", reason="opt-in load trial")

CHILD = """
import sys
from pathlib import Path
from threading import Event
from time import sleep
from uuid import UUID
from app.services.job_runtime import HANDLERS, run

role, identity, gate = sys.argv[1:]
node = UUID(identity)
def trial(job, stop):
    # Hold a known pair in flight until the test kills both processes.
    hold = Path(gate).name == "outage" and job["dedup_key"] in ("2", "3")
    stop.wait(120 if hold else job["payload"]["delay"])

HANDLERS["trial"] = trial
Path(gate, identity).touch()
while not Path(gate, "go").exists():
    sleep(0.005)
run(role, Event(), node, ["trial"] if role == "worker" else None)
"""


def wait_for(predicate, seconds=45):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.05)
    pytest.fail("Load trial timed out")


@contextmanager
def cluster(directory, workers, *, accelerated=False, schedulers=2):
    directory.mkdir()
    env = os.environ.copy()
    if accelerated:
        env.update(MPVM_RUNTIME_HEARTBEAT_SECONDS="1", MPVM_RUNTIME_WARNING_SECONDS="3",
                   MPVM_RUNTIME_RECOVERY_SECONDS="9")
    children = {}
    try:
        for role in ["scheduler"] * schedulers + ["worker"] * workers:
            node = uuid4()
            children[node] = subprocess.Popen(
                [sys.executable, "-c", CHILD, role, str(node), str(directory)], env=env,
            )
        wait_for(lambda: all((directory / str(node)).exists() for node in children))
        yield children
    finally:
        for process in children.values():
            if process.poll() is None:
                process.kill()
            process.wait(timeout=10)


def submit(first, count, delay):
    with connect() as conn:
        return [jobs.enqueue(conn, "trial", str(i), {"delay": delay}) for i in range(first, first + count)]


def completed(total):
    with connect() as conn:
        return conn.execute("""
            SELECT count(*) AS n FROM runtime_jobs WHERE kind='trial' AND state='done'
        """).fetchone()["n"] == total


@pytest.mark.parametrize("workers", [1, 2, 4])
def test_backlog(test_db, tmp_path, workers):
    gate = tmp_path / "backlog"
    with cluster(gate, workers) as children:
        # Four producers replay the same batch while there are no consumers.
        with ThreadPoolExecutor(4) as pool:
            batches = list(pool.map(lambda _: submit(0, 500, 0.01), range(4)))
        assert all(batch == batches[0] for batch in batches)
        assert jobs.dashboard("queued", None)["counts"]["queued"] == 500
        with connect() as conn:
            start = conn.execute("SELECT clock_timestamp() AS t").fetchone()["t"]
        (gate / "go").touch()
        wait_for(lambda: completed(500))
        assert all(p.poll() is None for p in children.values())
        assert runtime_nodes.status() == {"workers": workers, "schedulers": 2, "leader": True}
        with connect() as conn:
            stats = conn.execute("""
                SELECT count(*) AS total, sum(attempts) AS attempts,
                       max(finished_at)-%s AS elapsed,
                       percentile_cont(0.95) WITHIN GROUP (ORDER BY finished_at-%s) AS p95
                FROM runtime_jobs WHERE kind='trial'
            """, (start, start)).fetchone()
        assert stats["total"] == stats["attempts"] == 500
        elapsed = stats["elapsed"].total_seconds()
        print(f"\nBacklog workers={workers} elapsed={elapsed:.3f}s rate={500 / elapsed:.2f}/s "
              f"completion_p95={stats['p95'].total_seconds():.3f}s")


def test_outage_during_backlog(test_db, tmp_path):
    gate = tmp_path / "outage"
    with cluster(gate, 2, accelerated=True) as children:
        submit(0, 100, 0.1)
        (gate / "go").touch()

        def in_flight():
            with connect() as conn:
                held = conn.execute("""
                    SELECT count(*) AS n FROM runtime_jobs
                    WHERE kind='trial' AND state='running' AND dedup_key IN ('2','3')
                """).fetchone()["n"]
            status = runtime_nodes.status()
            return held == 2 and status["workers"] == status["schedulers"] == 2 and status["leader"]

        wait_for(in_flight)
        with connect() as conn:
            leader = conn.execute("SELECT owner FROM runtime_leader").fetchone()["owner"]
            workers = conn.execute("SELECT id FROM runtime_nodes WHERE role='worker'").fetchall()
        started = time.monotonic()
        for node in [leader, *(row["id"] for row in workers)]:
            children[node].kill()
            children[node].wait(timeout=10)
        with connect() as conn:
            lost = conn.execute("SELECT * FROM runtime_jobs WHERE kind='trial' AND state='running'").fetchall()
        assert len(lost) == 2
        submit(100, 100, 0.01)
        assert jobs.dashboard("queued", None)["counts"]["queued"] >= 100

        def recovered():
            with connect() as conn:
                return conn.execute("""
                    SELECT 1 FROM runtime_leader WHERE owner<>%s AND expires_at>now() AND NOT EXISTS (
                        SELECT FROM runtime_jobs WHERE kind='trial' AND state='running')
                """, (leader,)).fetchone()

        wait_for(recovered, 12)
        elapsed = time.monotonic() - started
        assert elapsed <= 9
        assert job_alerts(set())["counts"]["recovering"] == len(lost)
        assert all(not jobs.settle(job) for job in lost)
        # Keep the surviving scheduler and bring up two replacement workers.
        replacement = tmp_path / "replacement"
        with cluster(replacement, 2, accelerated=True, schedulers=0):
            (replacement / "go").touch()
            wait_for(lambda: completed(200))
            with connect() as conn:
                rows = conn.execute("SELECT id, attempts FROM runtime_jobs WHERE kind='trial'").fetchall()
            assert len(rows) == 200
            lost_ids = {job["id"] for job in lost}
            assert all(row["attempts"] == (2 if row["id"] in lost_ids else 1) for row in rows)
            assert not any(job_alerts(set())["counts"].values())
            print(f"\nOutage recovered={elapsed:.2f}s lost_leases={len(lost)} "
                  f"drained={time.monotonic() - started:.2f}s completed=200")
