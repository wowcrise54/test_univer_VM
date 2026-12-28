"""One-shot Docker probes. Keep worker entry points and handlers out of this process."""
import sys
import time
from pathlib import Path

HEARTBEAT = Path("/tmp/mpvm-execution-ready")
NODE_FILE = Path("/tmp/mpvm-runtime-node")


def execution_healthy() -> bool:
    try:
        return time.time() - HEARTBEAT.stat().st_mtime < 60
    except OSError:
        return False


def background_healthy() -> bool:
    from uuid import UUID

    try:
        node = UUID(NODE_FILE.read_text(encoding="ascii"))
    except (OSError, ValueError):
        return False

    import psycopg

    from .repositories import runtime_nodes

    try:
        return runtime_nodes.healthy(node)
    except psycopg.Error:
        return False


if __name__ == "__main__":
    if sys.argv[1:] == ["execution"]:
        sys.exit(0 if execution_healthy() else 1)
    if sys.argv[1:] == ["background"]:
        sys.exit(0 if background_healthy() else 1)
    sys.exit("usage: python -m app.worker_health {execution|background}")
