"""Run one scheduler or one bounded worker per process."""

import argparse
import os
import signal
from pathlib import Path
from threading import Event
from uuid import UUID, uuid4

from .persistence.connection import close_connection_pool
from .repositories import database_budget
from .repositories.runtime_nodes import healthy
from .services.job_runtime import HANDLERS, run

NODE_FILE = Path("/tmp/mpvm-runtime-node")


def main() -> None:
    database_budget.install()
    parser = argparse.ArgumentParser()
    parser.add_argument("role", choices=("scheduler", "worker", "health"))
    parser.add_argument("--kinds", nargs="+", choices=sorted(HANDLERS))
    args = parser.parse_args()
    if args.role == "health":
        raise SystemExit(0 if NODE_FILE.exists() and healthy(UUID(NODE_FILE.read_text())) else 1)
    if args.kinds and args.role != "worker":
        parser.error("--kinds requires worker")
    node = uuid4()
    NODE_FILE.write_text(str(node))
    stop = Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    try:
        # Only this single-job process may exit on a non-cooperative local handler.
        run(args.role, stop, node, args.kinds, terminate_worker=lambda: os._exit(70))
    finally:
        close_connection_pool()


if __name__ == "__main__":
    main()
