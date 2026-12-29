from contextlib import contextmanager
from threading import Event
from uuid import uuid4

import psycopg
import pytest

from app import worker_health
from app.job_settings import TIMING
from app.persistence.connection import connect
from app.repositories import jobs, runtime_nodes
from app.services import job_runtime


def test_database_health_checks_only_the_requested_node(test_db):
    node = uuid4()
    runtime_nodes.heartbeat(uuid4(), "worker")
    assert not runtime_nodes.healthy(node)
    runtime_nodes.heartbeat(node, "worker")
    assert runtime_nodes.healthy(node)
    with connect() as conn:
        conn.execute("UPDATE runtime_nodes SET seen_at=now()-interval '1 hour' WHERE id=%s", (node,))
    assert not runtime_nodes.healthy(node)


def test_failed_transaction_does_not_refresh_local_health(test_db, monkeypatch, tmp_path):
    node = uuid4()
    marker = tmp_path / "ready"
    monkeypatch.setattr(worker_health, "BACKGROUND_HEARTBEAT", marker)

    def publish():
        worker_health.publish_background_heartbeat(str(node), TIMING.warning)

    @contextmanager
    def failing_commit():
        with connect() as conn:
            yield conn
            raise psycopg.OperationalError("rollback heartbeat")

    with monkeypatch.context() as patch:
        patch.setattr(runtime_nodes, "connect", failing_commit)
        with pytest.raises(psycopg.OperationalError):
            job_runtime._heartbeat(node, "worker", None, publish)
        assert not marker.exists()
    assert not runtime_nodes.healthy(node)

    job_runtime._heartbeat(node, "worker", None, publish)
    assert runtime_nodes.healthy(node)
    previous = marker.read_bytes()
    monkeypatch.setattr(runtime_nodes, "connect", failing_commit)
    with pytest.raises(psycopg.OperationalError):
        job_runtime._heartbeat(node, "worker", None, publish)
    assert marker.read_bytes() == previous


@pytest.mark.parametrize("role", ["worker", "scheduler"])
def test_idle_process_publishes_only_after_commit(test_db, role):
    stop = Event()
    node = uuid4()
    observations = []

    def published():
        stop.set()
        observations.append(runtime_nodes.healthy(node))

    job_runtime.run(role, stop, node, on_heartbeat=published)
    assert observations == [True]
    assert not runtime_nodes.healthy(node)


def test_active_job_confirms_node_even_before_poll_loop_resumes(test_db, monkeypatch):
    node = uuid4()
    announced = Event()
    observations = []

    def handler(job, stop):
        observations.append(announced.wait(10) and runtime_nodes.healthy(node))

    monkeypatch.setitem(job_runtime.HANDLERS, "test", handler)
    jobs.submit_singleton("test", {})
    assert job_runtime.work_once(Event(), node, ["test"], on_heartbeat=announced.set)
    assert observations == [True]
