"""Run one scheduler or one bounded worker per process."""

import argparse
import os
import signal
from threading import Event
from uuid import uuid4

from . import worker_health


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("role", choices=("scheduler", "worker", "health"))
    parser.add_argument("--kinds", nargs="+", metavar="KIND")
    args = parser.parse_args()
    if args.role == "health":
        raise SystemExit(0 if worker_health.background_healthy() else 1)
    if args.kinds and args.role != "worker":
        parser.error("--kinds requires worker")

    # Invalidate the previous process before loading the worker and its handlers.
    worker_health.BACKGROUND_HEARTBEAT.unlink(missing_ok=True)
    from .job_settings import TIMING
    from .persistence.connection import close_connection_pool
    from .repositories import database_budget
    from .services.job_runtime import HANDLERS, run

    if args.kinds and not set(args.kinds).issubset(HANDLERS):
        parser.error(f"--kinds must be selected from {sorted(HANDLERS)}")
    database_budget.install()
    node = uuid4()
    worker_health.NODE_FILE.write_text(f"{node}\n", encoding="ascii")
    stop = Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    try:
        # Only this single-job process may exit on a non-cooperative local handler.
        run(
            args.role, stop, node, args.kinds, terminate_worker=lambda: os._exit(70),
            on_heartbeat=lambda: worker_health.publish_background_heartbeat(str(node), TIMING.warning),
        )
    finally:
        try:
            worker_health.BACKGROUND_HEARTBEAT.unlink(missing_ok=True)
        finally:
            close_connection_pool()


if __name__ == "__main__":
    main()
