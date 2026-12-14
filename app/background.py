"""Run one scheduler or one bounded worker per process."""

import argparse
import signal
from threading import Event

from .persistence.connection import close_connection_pool
from .services.job_runtime import run


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("role", choices=("scheduler", "worker"))
    args = parser.parse_args()
    stop = Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    try:
        run(args.role, stop)
    finally:
        close_connection_pool()


if __name__ == "__main__":
    main()
