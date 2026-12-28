import os
import subprocess
import sys
import time
from uuid import uuid4

import pytest

from app import worker_health


def test_execution_heartbeat_fresh_missing_and_expired(tmp_path, monkeypatch):
    beat = tmp_path / "ready"
    monkeypatch.setattr(worker_health, "HEARTBEAT", beat)
    assert not worker_health.execution_healthy()
    beat.touch()
    assert worker_health.execution_healthy()
    expired = time.time() - 60
    os.utime(beat, (expired, expired))
    assert not worker_health.execution_healthy()


def test_background_requires_a_valid_node_id(background_files):
    node, _ = background_files
    worker_health.publish_background_heartbeat("invalid", 30)
    assert not worker_health.background_healthy()
    node.write_text("invalid\n", encoding="ascii")
    assert not worker_health.background_healthy()


@pytest.fixture
def background_files(tmp_path, monkeypatch):
    node = tmp_path / "node"
    ready = tmp_path / "ready"
    monkeypatch.setattr(worker_health, "NODE_FILE", node)
    monkeypatch.setattr(worker_health, "BACKGROUND_HEARTBEAT", ready)
    return node, ready


def test_background_requires_matching_confirmation_and_valid_window(background_files):
    node, ready = background_files
    owner = str(uuid4())
    node.write_text(owner + "\n", encoding="ascii")
    assert not worker_health.background_healthy()
    worker_health.publish_background_heartbeat(str(uuid4()), 17)
    assert not worker_health.background_healthy()
    worker_health.publish_background_heartbeat(owner, 17)
    assert worker_health.background_healthy()
    _, confirmed, expires = ready.read_text().split()
    assert int(expires) - int(confirmed) == 17_000_000_000
    now = time.time_ns()
    for window in ("", "broken", "1 2", f"{now - 1000} {now}", f"{now + 10**10} {now + 2 * 10**10}"):
        ready.write_text(f"{owner} {window}\n", encoding="ascii")
        assert not worker_health.background_healthy()
    worker_health.publish_background_heartbeat(owner, 17)
    node.unlink()
    assert not worker_health.background_healthy()


def test_background_probe_has_no_database_or_worker_imports(background_files):
    node, ready = background_files
    owner = str(uuid4())
    node.write_text(owner + "\n", encoding="ascii")
    worker_health.publish_background_heartbeat(owner, 30)
    code = """
import sys
from pathlib import Path
from app import worker_health

worker_health.NODE_FILE, worker_health.BACKGROUND_HEARTBEAT = map(Path, sys.argv[1:])
assert worker_health.background_healthy()
for module in ("psycopg", "psycopg_pool", "app.diagnostics", "app.repositories", "app.services", "app.bootstrap", "fastapi"):
    assert module not in sys.modules, module
"""
    subprocess.run([sys.executable, "-S", "-c", code, node, ready], check=True, timeout=10)


def test_background_clears_previous_start_and_shutdown(background_files, monkeypatch):
    from app import background
    from app.job_settings import TIMING
    from app.repositories import database_budget
    from app.services import job_runtime

    node_file, ready = background_files
    old = str(uuid4())
    node_file.write_text(old + "\n", encoding="ascii")
    worker_health.publish_background_heartbeat(old, TIMING.warning)
    assert worker_health.background_healthy()

    def run(role, stop, node, kinds, *, on_heartbeat, terminate_worker):
        assert not ready.exists() and str(node) != old
        assert not worker_health.background_healthy()
        on_heartbeat()
        assert worker_health.background_healthy()

    monkeypatch.setattr(job_runtime, "run", run)
    monkeypatch.setattr(database_budget, "install", lambda: None)
    monkeypatch.setattr(background.signal, "signal", lambda *_: None)
    monkeypatch.setattr(sys, "argv", ["app.background", "worker"])
    background.main()
    assert not ready.exists()


def test_local_write_error_does_not_abort_lease_renewal(monkeypatch):
    from app.services import job_runtime

    def fail():
        raise OSError("read-only filesystem")

    errors = []
    monkeypatch.setattr(job_runtime.runtime_nodes, "heartbeat", lambda *_: None)
    monkeypatch.setattr(job_runtime, "log_exception", lambda *args, **kw: errors.append(args))
    job_runtime._heartbeat(uuid4(), "worker", None, fail)
    assert errors == [("runtime", "node.local_heartbeat.failed")]


def test_execution_probe_needs_only_the_standard_library():
    subprocess.run(
        [sys.executable, "-S", "-c", "from app.worker_health import execution_healthy; execution_healthy()"],
        check=True, timeout=10,
    )
