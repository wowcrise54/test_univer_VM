"""Only disposable PostgreSQL, fake local worker commands and synthetic sessions."""
import os
import subprocess
import sys
import time
from uuid import uuid4

import psycopg
import pytest
from fastapi.testclient import TestClient

from app.api import execution as socket_api
from app.persistence import connection
from app.repositories import database_budget, execution, runtime_nodes


def test_unknown_protocol_cannot_execute_and_adjacent_versions_work(monkeypatch):
    client = TestClient(socket_api.app)
    executed = []
    monkeypatch.setattr(socket_api, "read", lambda principal: True)
    monkeypatch.setattr(socket_api, "build_asset_card_endpoint",
                        lambda payload: executed.append(payload.asset_id) or {"asset": payload.asset_id})
    cmd = {"user_id": 1, "binding": "synthetic", "target": "", "key": None, "trace": None,
           "payload": {"asset_id": "sample"}}
    for extra in ({}, {"protocol_version": 1}, {"protocol_version": 2}):
        assert client.post("/build", json={**cmd, **extra}).json() == {"asset": "sample"}
    assert client.post("/build", json={**cmd, "protocol_version": 99}).status_code == 422
    assert executed == ["sample"] * 3


def test_cluster_budget_is_shared_by_sessions_and_released_by_disconnect(test_db):
    with psycopg.connect(connection.DATABASE_URL, autocommit=True) as a, psycopg.connect(
        connection.DATABASE_URL, autocommit=True
    ) as b, psycopg.connect(connection.DATABASE_URL, autocommit=True) as c:
        database_budget.reserve(a, 2)
        database_budget.reserve(b, 2)
        with pytest.raises(connection.BudgetFull):
            database_budget.reserve(c, 2)
        a.close()
        database_budget.reserve(c, 2)
        assert c.execute("SELECT 1").fetchone() == (1,)


def test_lost_leader_is_fenced_even_with_a_live_database_socket(test_db):
    with execution.leader("remote") as owner:
        execution.verify_leader(owner, "remote")
        owner.execute("SELECT pg_advisory_unlock_all()")
        with execution.leader("remote") as other:
            with pytest.raises(RuntimeError):
                execution.verify_leader(owner, "remote")
            execution.verify_leader(other, "remote")


def test_admission_applies_to_pool_and_direct_sessions_without_opening_circuit(test_db, monkeypatch):
    from app.persistence import circuit_breaker

    connection.close_connection_pool()
    monkeypatch.setenv("MPVM_DATABASE_CONNECTION_BUDGET", "2")
    monkeypatch.setattr(connection, "DATABASE_POOL_MIN_SIZE", 0)
    monkeypatch.setattr(connection, "DATABASE_POOL_MAX_SIZE", 2)
    database_budget.install()
    try:
        with connection.connect() as a, connection.connect() as b:
            assert a.info.backend_pid != b.info.backend_pid
            with pytest.raises(connection.BudgetFull):
                connection._connect_direct()
        assert not circuit_breaker.database_circuit_status()["open"]
        connection.close_connection_pool()
        with connection._connect_direct() as direct:
            assert direct.execute("SELECT 1 AS n").fetchone()["n"] == 1
    finally:
        connection.close_connection_pool()


def test_fence_runs_after_admission_before_transport(monkeypatch):
    from contextlib import nullcontext

    from app import execution_fence
    from app.diagnostics import DiagnosticSession
    from app.mpvm.transport import LimitedSession
    from app.services import mpvm_capacity, personal_sessions

    monkeypatch.setenv("MPVM_EXECUTION_ROLE", "remote")
    monkeypatch.setattr(mpvm_capacity, "permit", lambda _: nullcontext([]))
    monkeypatch.setattr(personal_sessions, "check_request", lambda *_: None)
    monkeypatch.setattr(DiagnosticSession, "_send_request", lambda *_args, **_kw: pytest.fail("stale worker sent request"))
    active = True

    def verify():
        if not active:
            raise RuntimeError("lease lost")

    with LimitedSession() as session:
        with execution_fence.holding(verify):
            active = False
            with pytest.raises(RuntimeError, match="lease lost"):
                session._attempt("POST", "https://fixture.invalid/action")
        with pytest.raises(RuntimeError, match="role is not active"):
            session._attempt("DELETE", "https://fixture.invalid/action")


def test_warm_spare_promotes_after_kill_without_starting_two_consumers(test_db, tmp_path):
    code = """
import sys
from pathlib import Path
from app import execution_worker as worker
from app.services import execution_mode, mpvm_session
from app.mpvm.transport import LimitedSession
execution_mode.SOCKET = sys.argv[1]
worker.HEARTBEAT = Path(sys.argv[2])
def offline(*args, **kwargs):
    raise AssertionError("This worker must never contact MP VM")
LimitedSession._send_request = offline
mpvm_session.configure_session_from_env = lambda: None
worker.Consumer.remote = lambda self: Path(sys.argv[3]).touch()
worker.run("remote")
"""
    def start(index):
        return subprocess.Popen(
            [sys.executable, "-c", code, str(tmp_path / "test.sock"), str(tmp_path / f"beat-{index}"),
             str(tmp_path / f"active-{index}")],
            env=dict(os.environ, MPVM_EXTERNAL_EXECUTION="1", MPVM_EXTERNAL_WORKERS="1",
                     MPVM_SESSION_KEY_FILE=str(tmp_path / "test.key")),
        )

    def until(check, process, timeout=30):
        deadline = time.monotonic() + timeout
        while not check() and time.monotonic() < deadline:
            assert process.poll() is None, "worker exited before reaching the expected state"
            time.sleep(0.1)
        assert check()

    processes = []
    try:
        processes.append(first := start(1))
        until(lambda: (tmp_path / "active-1").exists(), first)
        processes.append(second := start(2))
        until(lambda: (tmp_path / "beat-2").exists(), second)
        # The consumer can run before the socket is ready. Only the first
        # heartbeat confirms that the active worker has registered in PostgreSQL.
        until(lambda: (tmp_path / "beat-1").exists(), first)
        assert not (tmp_path / "active-2").exists()
        assert "remote-worker" in runtime_nodes.execution_status()
        first.kill()
        first.wait(timeout=8)
        until(lambda: (tmp_path / "active-2").exists(), second, timeout=15)
        with pytest.raises(RuntimeError):
            execution.leader("remote")
    finally:
        for process in processes:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=15)


def test_old_consumer_cannot_claim_future_payloads(test_db):
    from app.repositories import jobs

    with connection.connect() as conn:
        old = jobs.enqueue(conn, "assessment", str(uuid4()), {"asset_id": "x"})
        new = jobs.enqueue(conn, "assessment", str(uuid4()), {"asset_id": "y"})
        conn.execute("UPDATE runtime_jobs SET payload_version=2 WHERE id=%s", (new,))
    assert jobs.claim(["assessment"])["id"] == old
    # In a rolling deploy the previous reader can be held to its supported versions.
    assert jobs.claim(["assessment"], versions=[1]) is None
    assert jobs.claim(["assessment"], versions=[1, 2])["id"] == new
