"""Local loopback HTTP only. No MP VM credentials or remote calls."""
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Event, Lock, Thread
from uuid import uuid4

import pytest
import requests

from app.core.runtime import OperationRunner
from app.mpvm.transport import build_session
from app.mpvm_lanes import WorkloadExecutor, background_call, lane
from app.persistence.connection import connect
from app.repositories import mpvm_capacity as store
from app.services import mpvm_capacity as gate


def test_lanes_are_propagated_and_reset():
    runner = OperationRunner({"automation-run": 1})
    @background_call
    def nested():
        with WorkloadExecutor(1) as pool:
            return pool.submit(lane.get).result()
    try:
        assert nested() == "manual"
        assert runner.submit("automation-run", nested).result() == "automation"
        assert runner.submit("scan-postprocess", nested).result() == "manual"
        assert runner.submit("passport-sync-scheduler", nested).result() == "sync"
        assert lane.get() == "interactive"
    finally:
        runner.shutdown(wait=True)


def test_permits_share_one_renewal_worker_and_do_not_revive_expired_leases(test_db):
    url = "https://lease.example"
    with gate.permit(url), gate.permit(url):
        worker = gate._worker
        assert worker and worker.is_alive()
        with gate.permit(url):
            assert gate._worker is worker
        with gate._lock:
            tokens = list(gate._leases)
        assert len(tokens) == 2
        with connect() as conn:
            conn.execute("UPDATE mpvm_permits SET expires_at=now() WHERE id=%s", (tokens[0],))
            conn.execute("UPDATE mpvm_permits SET expires_at=now()+interval '10 seconds' WHERE id=%s", (tokens[1],))
        assert store.extend(tokens)
        with connect() as conn:
            active = conn.execute("SELECT id FROM mpvm_permits WHERE expires_at>now()+interval '60 seconds'").fetchall()
            assert active == [{"id": tokens[1]}]
    with gate._lock:
        assert not gate._leases
    assert not store.extend(tokens)


def test_renew_only_batches_due_permits(monkeypatch):
    due, later = uuid4(), uuid4()
    leases = {due: 1.0, later: 30.0}
    batches = []
    monkeypatch.setattr(gate, "_leases", leases)
    monkeypatch.setattr(gate, "_worker", None)
    monkeypatch.setattr(gate, "monotonic", lambda: 25.0)
    monkeypatch.setattr(gate, "sleep", lambda _: leases.clear() if batches else None)
    monkeypatch.setattr(store, "extend", batches.append)
    gate._renew()
    assert batches == [[due]]


def test_polling_preserves_the_queue_row_until_renewal(test_db):
    endpoint = "https://queue.example:443"
    first, waiting, later = uuid4(), uuid4(), uuid4()

    def take(token):
        return store.acquire(endpoint, token, "manual", 1, gate.ROTATION)

    def lease():
        with connect() as conn:
            return conn.execute(
                "SELECT requested_at, expires_at, xmin::text FROM mpvm_permits WHERE id=%s", (waiting,),
            ).fetchone()

    assert take(first)
    assert not take(waiting)
    original = lease()
    assert not take(later)
    assert not take(waiting)
    assert lease() == original
    with connect() as conn:
        conn.execute("UPDATE mpvm_permits SET expires_at=now()+interval '1 second' WHERE id=%s", (waiting,))
    assert not take(waiting)
    renewed = lease()
    assert renewed["requested_at"] == original["requested_at"]
    assert renewed["expires_at"] > original["expires_at"]
    store.release(endpoint, first, 1, 1)
    assert not take(later)
    assert take(waiting)
    store.release(endpoint, waiting, 1, 1)
    assert take(later)


def test_uncontended_grants_wrap_rotation_and_reclaim_expired_slots(test_db):
    endpoint = "https://single.example:443"
    first, second = uuid4(), uuid4()
    assert store.acquire(endpoint, first, "manual", 1, gate.ROTATION)
    with connect() as conn:
        assert conn.execute("SELECT turn FROM mpvm_capacity WHERE endpoint=%s", (endpoint,)).fetchone()["turn"] == 2
        conn.execute("UPDATE mpvm_capacity SET turn=19 WHERE endpoint=%s", (endpoint,))
        conn.execute("UPDATE mpvm_permits SET expires_at=now() WHERE id=%s", (first,))
    assert store.acquire(endpoint, second, "sync", 1, gate.ROTATION)
    assert not store.extend(first)
    with connect() as conn:
        assert conn.execute("SELECT turn FROM mpvm_capacity WHERE endpoint=%s", (endpoint,)).fetchone()["turn"] == 4
        assert conn.execute("SELECT id,running FROM mpvm_permits WHERE endpoint=%s", (endpoint,)).fetchall() == [
            {"id": second, "running": True},
        ]


def test_saturated_lanes_share_twenty_turns(test_db):
    endpoint = "https://saturated.example:443"
    lanes = ("sync", "automation", "manual", "interactive")
    pending = {name: uuid4() for name in lanes}
    counts = dict.fromkeys(lanes, 0)
    blocker = uuid4()
    assert store.acquire(endpoint, blocker, "interactive", 1, gate.ROTATION)
    for name in lanes:
        assert not store.acquire(endpoint, pending[name], name, 1, gate.ROTATION)
    store.release(endpoint, blocker, 1)
    for _ in range(20):
        for name in lanes:
            if store.acquire(endpoint, pending[name], name, 1, gate.ROTATION):
                counts[name] += 1
                previous = pending[name]
                pending[name] = uuid4()
                assert not store.acquire(endpoint, pending[name], name, 1, gate.ROTATION)
                store.release(endpoint, previous, 1)
                break
        else:
            pytest.fail("No eligible category despite available capacity")
    assert counts == {"interactive": 6, "manual": 6, "automation": 5, "sync": 3}


def test_weighted_turns_and_dead_waiters(test_db):
    endpoint = "https://vm.example:443"
    assert gate.origin("https://VM.Example./api?q=private") == endpoint
    def take(token, category):
        return store.acquire(endpoint, token, category, 1, gate.ROTATION)
    first, manual, sync, second = [uuid4() for _ in range(4)]
    assert take(first, "interactive")
    assert not take(sync, "sync")
    assert not take(manual, "manual")
    assert not take(second, "manual")
    assert store.extend(first)
    store.release(endpoint, first, 1)
    assert not take(sync, "sync")
    assert not take(second, "manual")
    assert take(manual, "manual")
    with connect() as conn:
        conn.execute("UPDATE mpvm_permits SET expires_at=now() WHERE id=%s", (manual,))
    assert take(sync, "sync")
    assert not store.extend(manual)
    store.release(endpoint, manual, 1)
    assert not take(second, "manual")
    store.release(endpoint, sync, 1)
    assert take(second, "manual")


@pytest.fixture
def local_server(test_db):
    lock = Lock()
    state = {"active": 0, "peak": 0, "total": 0}
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            with lock:
                state["active"] += 1
                state["total"] += 1
                state["peak"] = max(state["peak"], state["active"])
            try:
                time.sleep(0.15)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")
            finally:
                with lock:
                    state["active"] -= 1

        def do_POST(self):
            self.send_response(429)
            self.end_headers()

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}", state
        finally:
            server.shutdown()
            thread.join()


def test_process_limit(local_server):
    url, state = local_server
    code = """
import sys
from concurrent.futures import ThreadPoolExecutor
from app.mpvm.transport import build_session
from app.services import mpvm_capacity
mpvm_capacity.CEILING = 2
def send(_):
    with build_session(verify_tls=True) as session:
        assert session.get(sys.argv[1], timeout=4).content == b'ok'
with ThreadPoolExecutor(4) as pool:
    list(pool.map(send, range(6)))
"""
    def call(_):
        subprocess.run([sys.executable, "-c", code, url], timeout=45, check=True)
    with ThreadPoolExecutor(2) as pool:
        list(pool.map(call, range(2)))
    assert state == {"active": 0, "peak": 2, "total": 12}


def test_overload_recovery_and_stream_lifetime(local_server, monkeypatch):
    url, _ = local_server
    monkeypatch.setattr(gate, "CEILING", 4)
    def capacity():
        with connect() as conn:
            return conn.execute("SELECT capacity FROM mpvm_capacity WHERE endpoint=%s", (url,)).fetchone()["capacity"]
    with build_session(verify_tls=True) as session:
        assert session.post(url, timeout=3).status_code == 429
        assert capacity() == 2
        assert session.post(url, timeout=3).status_code == 429
        assert capacity() == 2
        with connect() as conn:
            conn.execute("UPDATE mpvm_capacity SET changed_at=now()-interval '31 seconds'")
        with session.get(url, timeout=3, stream=True) as response:
            with connect() as conn:
                assert conn.execute("SELECT count(*) AS n FROM mpvm_permits WHERE running").fetchone()["n"] == 1
            assert response.content == b"ok"
        assert capacity() == 3
        with connect() as conn:
            assert not conn.execute("SELECT 1 FROM mpvm_permits").fetchone()


def test_timeout_and_independent_endpoints(test_db, monkeypatch):
    monkeypatch.setattr(gate, "CEILING", 1)
    monkeypatch.setattr(gate, "WAIT_SECONDS", 0)
    with gate.permit("https://a.example"):
        with gate.permit("https://b.example"):
            with pytest.raises(requests.Timeout):
                with gate.permit("https://a.example/path"):
                    pytest.fail("over limit")
    with connect() as conn:
        assert not conn.execute("SELECT 1 FROM mpvm_permits").fetchone()
    assert not gate._waiters


def test_local_release_wakes_waiter_before_poll_and_rechecks_in_postgres(test_db, monkeypatch):
    parked = Event()
    url = "https://local-release.example"

    class WaitForSignal(Event):
        def wait(self, timeout=None):
            parked.set()
            assert super().wait(3), "local release did not wake the waiter"
            return True

    def queued_request():
        with gate.permit(url):
            with connect() as conn:
                return conn.execute("SELECT running FROM mpvm_permits").fetchall()

    monkeypatch.setattr(gate, "CEILING", 1)
    monkeypatch.setattr(gate, "Event", WaitForSignal)
    with ThreadPoolExecutor(1) as pool:
        with gate.permit(url):
            pending = pool.submit(queued_request)
            assert parked.wait(3)
            with gate.permit("https://another.example"):
                pass
            with gate._lock:
                assert not next(iter(gate._waiters[(gate.origin(url), lane.get())].values())).is_set()
        assert pending.result(timeout=5) == [{"running": True}]
    assert not gate._waiters
