"""Exercise abrupt process loss on the disposable integration database."""
import os
import subprocess
import sys
import time
from uuid import uuid4

import pytest

from app.persistence.connection import connect
from app.repositories import jobs, runtime_nodes
from app.services.job_runtime import worker_status


def test_specialist_preference_and_timeout(test_db):
    node = uuid4()
    runtime_nodes.heartbeat(node, "worker", ["test"])
    assert runtime_nodes.healthy(node)
    jobs.submit_singleton("test", {})
    assert jobs.claim(["test"], universal=True) is None
    assert jobs.claim(["test"])
    with connect() as conn:
        key = jobs.enqueue(conn, "test", "late", {})
        conn.execute("UPDATE runtime_jobs SET available_at=now()-interval '1 hour' WHERE id=%s", (key,))
    assert jobs.claim(["test"], universal=True)["id"] == key
    runtime_nodes.resign(node)
    assert not runtime_nodes.healthy(node)
    assert worker_status(True)["state"] == "down"


def wait_until(predicate, seconds=25):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.2)
    pytest.fail("Runtime did not reach expected state")


def test_stalled_local_process_exits_before_reclaim(test_db):
    key = jobs.submit_singleton("test", {})
    code = """
import os
import time
from threading import Event
from app.services.job_runtime import HANDLERS, work_once
HANDLERS['test'] = lambda job, stop: time.sleep(120)
work_once(Event(), kinds=['test'], terminate_worker=lambda: os._exit(70))
"""
    result = subprocess.run(
        [sys.executable, "-c", code], timeout=30, check=False,
        env=dict(os.environ, MPVM_STALL_TEST_SECONDS="1"),
    )
    assert result.returncode == 70
    with connect() as conn:
        conn.execute("UPDATE runtime_jobs SET lease_until=now() WHERE id=%s", (key,))
    jobs.maintain()
    retry = jobs.claim(["test"])
    assert retry["id"] == key
    assert retry["attempts"] == 2


@pytest.mark.parametrize("heartbeat,warning,recovery", [(1, 3, 9), (10, 30, 60)])
def test_process_failover(test_db, heartbeat, warning, recovery):
    env = dict(os.environ, MPVM_RUNTIME_HEARTBEAT_SECONDS=str(heartbeat),
               MPVM_RUNTIME_WARNING_SECONDS=str(warning), MPVM_RUNTIME_RECOVERY_SECONDS=str(recovery))
    nodes = [uuid4(), uuid4(), uuid4()]
    processes = {}
    code = """
import sys
from threading import Event
from uuid import UUID
from app.services.job_runtime import HANDLERS, run
HANDLERS['test'] = lambda job, stop: stop.wait(120)
run(sys.argv[1], Event(), UUID(sys.argv[2]), ['test'] if sys.argv[1]=='worker' else None)
"""
    def leader():
        with connect() as conn:
            row = conn.execute("SELECT owner FROM runtime_leader WHERE expires_at>now()").fetchone()
            return row and row["owner"]

    def state():
        with connect() as conn:
            return conn.execute("SELECT state FROM runtime_jobs WHERE id=%s", (key,)).fetchone()["state"]

    key = jobs.submit_singleton("test", {})
    try:
        for node, role in zip(nodes, ("scheduler", "scheduler", "worker"), strict=True):
            processes[node] = subprocess.Popen([sys.executable, "-c", code, role, str(node)], env=env)
        wait_until(lambda: worker_status(True)["state"] == "ok" and state() == "running")
        old = leader()
        started = time.monotonic()
        processes[old].kill()
        processes[nodes[2]].kill()
        wait_until(lambda: leader() in set(nodes[:2]) - {old}, warning + 4)
        takeover = time.monotonic() - started
        wait_until(lambda: state() == "queued", recovery)
        recovered = time.monotonic() - started
        print(f"\nFailover {heartbeat}/{warning}/{recovery}: leader={takeover:.2f}s requeued={recovered:.2f}s")
        assert time.monotonic() - started <= recovery
        retry = jobs.claim(["test"])
        assert retry["attempts"] == 2
        assert jobs.settle(retry)
        with connect() as conn:
            assert conn.execute("SELECT count(*) AS n FROM runtime_jobs WHERE kind='audit_retention'").fetchone()["n"] == 1
    finally:
        for process in processes.values():
            if process.poll() is None:
                process.kill()
            process.wait(timeout=10)
