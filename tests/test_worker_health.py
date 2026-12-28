import os
import subprocess
import sys
import time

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


def test_background_requires_a_valid_node_id(tmp_path, monkeypatch):
    node = tmp_path / "node"
    monkeypatch.setattr(worker_health, "NODE_FILE", node)
    assert not worker_health.background_healthy()
    node.write_text("invalid", encoding="ascii")
    assert not worker_health.background_healthy()


def test_execution_probe_needs_only_the_standard_library():
    subprocess.run(
        [sys.executable, "-S", "-c", "from app.worker_health import execution_healthy; execution_healthy()"],
        check=True, timeout=10,
    )
