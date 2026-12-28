"""One-shot Docker probes. Keep worker entry points and handlers out of this process."""
import sys
import time
from pathlib import Path

HEARTBEAT = Path("/tmp/mpvm-execution-ready")
NODE_FILE = Path("/tmp/mpvm-runtime-node")
BACKGROUND_HEARTBEAT = Path("/tmp/mpvm-background-ready")


def execution_healthy() -> bool:
    try:
        return time.time() - HEARTBEAT.stat().st_mtime < 60
    except OSError:
        return False


def publish_background_heartbeat(node: str, warning: int) -> None:
    # Publish a complete record after commit. Readers see either the previous
    # confirmation or the new one, never a partially written timestamp.
    now = time.time_ns()
    temporary = BACKGROUND_HEARTBEAT.with_suffix(".tmp")
    temporary.write_text(f"{node} {now} {now + warning * 1_000_000_000}\n", encoding="ascii")
    temporary.replace(BACKGROUND_HEARTBEAT)


def background_healthy() -> bool:
    # Keep both legacy Python entry points on the same probe as Compose.
    import subprocess

    try:
        return subprocess.run(
            ["sh", Path(__file__).with_name("background_health.sh"), NODE_FILE, BACKGROUND_HEARTBEAT],
            check=False,
        ).returncode == 0
    except OSError:
        return False


if __name__ == "__main__":
    if sys.argv[1:] == ["execution"]:
        sys.exit(0 if execution_healthy() else 1)
    if sys.argv[1:] == ["background"]:
        sys.exit(0 if background_healthy() else 1)
    sys.exit("usage: python -m app.worker_health {execution|background}")
