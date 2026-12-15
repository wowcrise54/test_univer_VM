"""Singleton MP VM consumers. No credentials or Python callables cross processes."""
import os
import signal
import sys
import time
from concurrent.futures import Future
from pathlib import Path
from threading import Event
from typing import Any

from .mpvm_identity import Principal, current
from .repositories import execution
from .services import personal_sessions
from .services.asset_card_refresh import run_asset_card_bulk_refresh_operation
from .services.scan_postprocess import scan_postprocess_cancel_event

HEARTBEAT = Path("/tmp/mpvm-execution-ready")


class Consumer:
    def __init__(self, runtime: Any) -> None:
        self.runtime = runtime
        self.runner = runtime.CONTAINER.operation_runner
        self.active: dict[str, Future[Any]] = {}
        self.next_cleanup = 0.0

    def reap(self) -> None:
        for key, task in list(self.active.items()):
            if task.done():
                del self.active[key]
                task.result()

    def automation(self) -> None:
        service = self.runtime.get_automation_service()

        def dispatch(key: str) -> None:
            self.active[key] = self.runner.submit("automation-run", service.execute_run, key)

        service.resume_runs(dispatch=dispatch, active=set(self.active))

    def remote(self) -> None:
        for item in execution.cancellations():
            if item["kind"] == "scan":
                event = scan_postprocess_cancel_event(item["id"])
                if event:
                    event.set()
            else:
                self.runner.cancellations.cancel(item["kind"], item["id"])
        for row in execution.pending_cards():
            key = row["operation_id"]
            bulk = row["kind"] == "asset_card_bulk_refresh"
            queue = "asset-card-bulk-refresh" if bulk else "asset-card"
            if key in self.active:
                if row["worker_cancel"] or row["cancel_requested"]:
                    self.runner.cancellations.cancel(queue, key)
                continue
            if row["worker_cancel"] or row["cancel_requested"]:
                if bulk:
                    self.runtime.db.register_operation(
                        key, kind=row["kind"], source_id=key, status="cancelled", stage="cancelled",
                    )
                else:
                    self.runtime.db.finish_asset_card_build_job(
                        key, status="cancelled", stage="cancelled", message="Cancelled before start.",
                    )
                continue
            if row["execution_identity"] != "service" and row["user_id"] is None:
                continue
            self.active[key] = self.runner.submit(queue, self.card, row, queue, bulk)

        def resume() -> None:
            self.runtime.resume_scan_postprocess_runs(cleanup=False)
            self.runtime.CONTAINER.services.vm_workflows.resume()

        resume()
        personal_sessions.resume_personal(resume)
        if time.monotonic() >= self.next_cleanup and "cleanup" not in self.active:
            self.next_cleanup = time.monotonic() + 300
            self.active["cleanup"] = self.runner.submit("scan-cleanup", self.cleanup)

    def cleanup(self) -> None:
        self.runtime.resume_scan_postprocess_runs()
        personal_sessions.resume_personal(self.runtime.resume_scan_postprocess_runs, cleanup=True)

    def card(self, row: dict[str, Any], queue: str, bulk: bool) -> None:
        key = row["operation_id"]
        principal = None if row["execution_identity"] == "service" else Principal(
            row["user_id"], row["execution_identity"],
        )
        handle = current.set(principal)
        event = self.runner.cancellations.register(queue, key)
        try:
            op = self.runtime.db.get_operation(key)
            if not op or op["status"] not in {"queued", "running", "cancelling", "recovering"}:
                return
            try:
                client, token = self.runtime.require_mpvm()
            except personal_sessions.ReconnectRequired:
                return
            if bulk:
                run_asset_card_bulk_refresh_operation(operation_id=key, config=op["request"], cancel_event=event)
            else:
                self.runtime.run_asset_card_build_job(
                    job_id=key, auth=client.auth, token=token, request=op["request"],
                    cancel_event=event, trace_id=op["trace_id"],
                )
        finally:
            self.runner.cancellations.remove(queue, key)
            current.reset(handle)


def run(role: str) -> None:
    os.environ["MPVM_EXECUTION_ROLE"] = role
    os.environ["MPVM_EXTERNAL_EXECUTION"] = "1"
    from . import main
    from .api.execution import serve

    stop = Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    main.db.init_db()
    with execution.leader(role) as owner:
        main.CONTAINER.start()
        consumer = Consumer(main)
        server = None
        listener = None
        main.configure_session_from_env()
        if role == "remote":
            execution.recover_cards()
            main.db.release_scan_postprocess_leases()
            main.db.sync_operations_from_sources()
            server, listener = serve()
        else:
            main.get_automation_service().start_scheduler()
        started = time.monotonic()
        while not stop.is_set():
            owner.execute("SELECT 1")
            consumer.reap()
            if role == "remote":
                consumer.remote()
            else:
                consumer.automation()
            if listener and not listener.is_alive():
                raise RuntimeError("Execution socket stopped")
            if not server or server.started:
                HEARTBEAT.touch()
            elif time.monotonic() - started > 30:
                raise RuntimeError("Execution socket did not start")
            stop.wait(2)
        # Keep the leadership lock until all process-local executors stop.
        if server:
            server.should_exit = True
        if role == "automation":
            main.get_automation_service().stop_scheduler()
        # A deployment is not a request to cancel scans. Leave unfinished
        # records resumable if the Compose grace period is about to expire.
        deadline = time.monotonic() + 35
        while consumer.runner.active_count() or (listener and listener.is_alive()):
            if time.monotonic() >= deadline:
                os._exit(0)
            owner.execute("SELECT 1")
            time.sleep(0.25)
        consumer.runner.shutdown(wait=True)


if __name__ == "__main__":
    if sys.argv[1] == "health":
        sys.exit(0 if HEARTBEAT.exists() and time.time() - HEARTBEAT.stat().st_mtime < 60 else 1)
    try:
        run(sys.argv[1])
    except BaseException as exc:
        print(f"Execution worker stopped ({type(exc).__name__})", file=sys.stderr, flush=True)
        # A lost leader connection must also terminate its executor threads.
        os._exit(1)
