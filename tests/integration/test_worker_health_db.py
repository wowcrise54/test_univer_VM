import subprocess
import sys
from uuid import uuid4

from app.persistence.connection import connect
from app.repositories import runtime_nodes


def test_background_probe_checks_only_its_node_without_loading_workers(test_db, tmp_path):
    node = uuid4()
    node_file = tmp_path / "node"
    node_file.write_text(str(node), encoding="ascii")
    code = """
import sys
from pathlib import Path
from app import diagnostics, worker_health

worker_health.NODE_FILE = Path(sys.argv[1])
healthy = worker_health.background_healthy()
assert diagnostics._LISTENER is None
for module in ("app.repositories.bundle", "app.repositories.jobs", "app.services", "app.bootstrap", "fastapi"):
    assert module not in sys.modules, module
print(healthy)
"""

    def probe():
        return subprocess.check_output(
            [sys.executable, "-c", code, str(node_file)], text=True, timeout=15,
        ).strip()

    runtime_nodes.heartbeat(uuid4(), "worker")
    assert probe() == "False"
    runtime_nodes.heartbeat(node, "worker")
    assert probe() == "True"
    with connect() as conn:
        conn.execute("UPDATE runtime_nodes SET seen_at=now()-interval '1 hour' WHERE id=%s", (node,))
    assert probe() == "False"
