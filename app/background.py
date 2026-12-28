"""Run one scheduler or one bounded worker per process."""

import argparse
import os
import signal
from threading import Event
from uuid import uuid4

from .persistence.connection import close_connection_pool
from .repositories import database_budget
from .services.job_runtime import HANDLERS, run
from .worker_health import NODE_FILE, background_healthy


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("role", choices=("scheduler", "worker", "health"))
    parser.add_argument("--kinds", nargs="+", choices=sorted(HANDLERS))
    args = parser.parse_args()
    if args.role == "health":
        raise SystemExit(0 if background_healthy() else 1)
    if args.kinds and args.role != "worker":
        parser.error("--kinds requires worker")
    database_budget.install()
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
