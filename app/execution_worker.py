"""Singleton MP VM consumers. No credentials or Python callables cross processes."""
import logging
import os
import signal
import sys
import time
from collections.abc import Callable
from concurrent.futures import BrokenExecutor, Future
from functools import partial
from pathlib import Path
from threading import Event
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from pydantic import ValidationError

from . import execution_fence, tracing
from .contracts import VulnerabilityPassportQueryRequest
from .diagnostics import diagnostic_context, log_event
from .domain.errors import ServiceError
from .job_settings import TIMING
from .mpvm_identity import Principal, current
from .persistence.schema import init_db
from .repositories import execution, operations, passport_refresh, runtime_nodes
from .repositories.asset_cards.build_jobs import finish_asset_card_build_job
from .repositories.passports.detail_jobs import interrupt_active_vulnerability_passport_detail_jobs
from .repositories.scan_tasks.postprocess import release_scan_postprocess_leases
from .services import personal_sessions, removal_recovery, scan_lease
from .services.asset_card_build_jobs import run_asset_card_build_job
from .services.asset_card_refresh import run_asset_card_bulk_refresh_operation
from .services.mpvm_session import require_mpvm
from .services.scan_postprocess import resume_scan_postprocess_runs, scan_postprocess_cancel_event
from .services.vulnerability_passport_jobs import run_vulnerability_passport_refresh_job

if TYPE_CHECKING:
    from .automations import AutomationService
    from .core.container import AppContainer

HEARTBEAT = Path("/tmp/mpvm-execution-ready")


class Consumer:
    def __init__(self, container: AppContainer) -> None:
        self.workflows = container.services.vm_workflows
        self.runner = container.operation_runner
        self.active: dict[str, Future[Any]] = {}
        self.failures: dict[str, Callable[[], None]] = {}
        self.previous_owner: str | None = None
        self.owner_cursor = 0
        self.service_first = True
        self.next_cleanup = 0.0

    def dispatch(
        self, key: str, queue: str, action: Callable[..., Any], *args: Any,
        on_error: Callable[[], None] | None = None,
    ) -> bool:
        if key in self.active:
            return False
        with diagnostic_context(operation_id=key, stage=queue):
            task = self.runner.try_submit(queue, action, *args)
        if task is None:
            return False
        self.active[key] = task
        if on_error:
            self.failures[key] = on_error
        return True

    def reap(self) -> None:
        for key, task in list(self.active.items()):
            if not task.done():
                continue
            del self.active[key]
            on_error = self.failures.pop(key, None)
            try:
                task.result()
            except (BrokenExecutor, MemoryError):
                raise
            except Exception as exc:
                # Never log exception text from an external API. A failure to persist
                # the outcome is a runtime fault; the supervisor must recover it.
                log_event("runtime", "execution.failed", level=logging.ERROR, job_id=key, error=type(exc).__name__)
                if on_error:
                    on_error()

    def automation(self, service: AutomationService) -> None:
        def dispatch(key: str) -> None:
            self.dispatch(key, "automation-run", service.execute_run, key, on_error=lambda: service.execution_failed(key))

        service.resume_runs(dispatch=dispatch, active=set(self.active), limit=self.runner.available("automation-run"))

    def remote(self) -> None:
        for job in passport_refresh.pending(slots=self.runner.available("passport-refresh"), active=tuple(self.active)):
            identifier = job["operation_id"]
            if job["worker_cancel"]:
                if not self.runner.cancellations.cancel("passport-refresh", identifier) and identifier not in self.active:
                    passport_refresh.update(identifier, status="cancelled", stage="cancelled",
                                            percent=0, message="Обновление отменено до запуска.")
            elif job["user_id"] is not None and identifier not in self.active:
                self.dispatch(identifier, "passport-refresh", self.refresh, job,
                              on_error=partial(execution.fail_operation, identifier, passport_refresh.KIND))
        for item in execution.cancellations():
            if item["kind"] == "scan":
                event = scan_postprocess_cancel_event(item["id"])
                if event:
                    event.set()
            else:
                self.runner.cancellations.cancel(item["kind"], item["id"])
        for row in execution.pending_cards(
            cards=self.runner.available("asset-card"), bulk=self.runner.available("asset-card-bulk-refresh"),
            active=tuple(self.active), previous=self.previous_owner,
        ):
            key = row["operation_id"]
            bulk = row["kind"] == "asset_card_bulk_refresh"
            queue = "asset-card-bulk-refresh" if bulk else "asset-card"
            if key in self.active:
                if row["worker_cancel"] or row["cancel_requested"]:
                    self.runner.cancellations.cancel(queue, key)
                continue
            if row["worker_cancel"] or row["cancel_requested"]:
                if bulk:
                    operations.register_operation(
                        key, kind=row["kind"], source_id=key, status="cancelled", stage="cancelled",
                    )
                else:
                    finish_asset_card_build_job(
                        key, status="cancelled", stage="cancelled", message="Cancelled before start.",
                    )
                continue
            if row["execution_identity"] != "service" and row["user_id"] is None:
                continue
            if self.dispatch(key, queue, self.card, row, queue, bulk,
                             on_error=partial(execution.fail_operation, key, row["kind"])):
                self.previous_owner = row["execution_identity"]

        def has_capacity() -> bool:
            return bool(self.runner.available("scan-postprocess") or self.runner.available("vm-workflow"))

        def resume() -> None:
            if self.runner.available("scan-postprocess"):
                resume_scan_postprocess_runs(cleanup=False)
            if self.runner.available("vm-workflow"):
                self.workflows.resume()

        if has_capacity():
            if self.service_first:
                resume()
            if has_capacity():
                self.owner_cursor = personal_sessions.resume_personal(
                    resume, after=self.owner_cursor, has_capacity=has_capacity,
                )
            if not self.service_first:
                resume()
            self.service_first = not self.service_first
        if time.monotonic() >= self.next_cleanup and "cleanup" not in self.active:
            self.next_cleanup = time.monotonic() + 300
            self.dispatch("cleanup", "scan-cleanup", self.cleanup)

    def refresh(self, row: dict[str, Any]) -> None:
        key = row["operation_id"]
        principal = Principal(row["user_id"], row["execution_identity"])
        handle = current.set(principal)
        event = self.runner.cancellations.register("passport-refresh", key)
        try:
            job = passport_refresh.get(key)
            if not job or job["status"] not in passport_refresh.ACTIVE:
                return
            if job["status"] == "cancelling":
                event.set()
            if not execution.may_execute(principal.user_id, row["execution_identity"], "passports.manage"):
                passport_refresh.update(key, status="failed", stage="permission", percent=0,
                                        message="Право обновления паспортов или подключение больше не действует.")
                return
            try:
                if not personal_sessions.read(principal):
                    return
                payload = VulnerabilityPassportQueryRequest.model_validate(job["request"])
            except ServiceError:
                if job["stage"] != "awaiting_auth":
                    passport_refresh.update(key, status="queued", stage="awaiting_auth", percent=0,
                                            message="Ожидается восстановление личного подключения MP VM.")
                return
            except ValidationError:
                passport_refresh.update(key, status="failed", stage="validation", percent=0,
                                        message="Параметры обновления паспортов некорректны.")
                return
            run_vulnerability_passport_refresh_job(key, payload, event)
        finally:
            self.runner.cancellations.remove("passport-refresh", key)
            current.reset(handle)

    def cleanup(self) -> None:
        resume_scan_postprocess_runs()
        personal_sessions.resume_personal(resume_scan_postprocess_runs, cleanup=True)

    def card(self, row: dict[str, Any], queue: str, bulk: bool) -> None:
        key = row["operation_id"]
        principal = None if row["execution_identity"] == "service" else Principal(
            row["user_id"], row["execution_identity"],
        )
        handle = current.set(principal)
        event = self.runner.cancellations.register(queue, key)
        try:
            op = operations.get_operation(key)
            if not op or op["status"] not in {"queued", "running", "cancelling", "recovering"}:
                return
            if principal and not execution.may_execute(principal.user_id, row["execution_identity"], "asset_cards.build"):
                execution.fail_operation(key, row["kind"], message="Право сборки карточек больше не действует.")
                return
            try:
                client, token = require_mpvm()
            except personal_sessions.ReconnectRequired:
                return
            with tracing.span("executor.bulk_refresh" if bulk else "executor.card",
                              parent=row.get("traceparent"), kind=tracing.SpanKind.CONSUMER):
                if bulk:
                    run_asset_card_bulk_refresh_operation(operation_id=key, config=op["request"], cancel_event=event)
                else:
                    run_asset_card_build_job(
                        job_id=key, auth=client.auth, token=token, request=op["request"],
                        cancel_event=event, trace_id=op["trace_id"],
                    )
        finally:
            self.runner.cancellations.remove(queue, key)
            current.reset(handle)


def run(role: str) -> None:
    os.environ["MPVM_EXECUTION_ROLE"] = role
    os.environ["MPVM_EXTERNAL_EXECUTION"] = "1"
    from .api.execution import serve
    from .bootstrap import runtime
    from .diagnostics import configure_diagnostics
    from .services import mpvm_session

    configure_diagnostics()

    stop = Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    init_db()
    node = uuid4()
    while not stop.is_set():
        try:
            owner = execution.leader(role)
            break
        except execution.RoleBusy:
            runtime_nodes.heartbeat(node, f"{role}-worker", capacity={"standby": 1})
            HEARTBEAT.touch()
            stop.wait(2)
    else:
        runtime_nodes.resign(node)
        return
    with owner, execution_fence.holding(lambda: execution.verify_leader(owner, role)):
        runtime.CONTAINER.start()
        consumer = Consumer(runtime.CONTAINER)
        server = None
        listener = None
        mpvm_session.configure_session_from_env()
        if role == "remote":
            execution.recover_cards()
            interrupt_active_vulnerability_passport_detail_jobs(worker=True)
            passport_refresh.interrupt_active(worker=True)
            release_scan_postprocess_leases(owner)
            operations.sync_operations_from_sources()
            server, listener = serve()
            consumer.runner.submit("removal-recovery", removal_recovery.run, stop)
            runtime.PASSPORT_SYNC_SCHEDULER.start()
        else:
            runtime.get_automation_service().start_scheduler()
        started = next_heartbeat = time.monotonic()
        while not stop.is_set():
            execution.verify_leader(owner, role)
            consumer.reap()
            if role == "remote":
                consumer.remote()
            else:
                consumer.automation(runtime.get_automation_service())
            if listener and not listener.is_alive():
                raise RuntimeError("Execution socket stopped")
            if not server or server.started:
                if time.monotonic() >= next_heartbeat:
                    queues = ("automation-run",) if role == "automation" else (
                        "asset-card", "asset-card-bulk-refresh", "passport-refresh", "vm-workflow", "scan-postprocess",
                    )
                    runtime_nodes.heartbeat(node, f"{role}-worker", capacity=consumer.runner.capacity(queues))
                    next_heartbeat = time.monotonic() + TIMING.heartbeat
                HEARTBEAT.touch()
            elif time.monotonic() - started > 30:
                raise RuntimeError("Execution socket did not start")
            stop.wait(2)
        runtime_nodes.resign(node)
        # Keep the leadership lock until all process-local executors stop.
        if server:
            server.should_exit = True
            scan_lease.drain()
            runtime.PASSPORT_SYNC_SCHEDULER.stop()
        if role == "automation":
            runtime.get_automation_service().stop_scheduler()
        # A deployment is not a request to cancel scans. Leave unfinished
        # records resumable if the Compose grace period is about to expire.
        deadline = time.monotonic() + 35
        while consumer.runner.active_count() or (listener and listener.is_alive()):
            if time.monotonic() >= deadline:
                os._exit(0)
            execution.verify_leader(owner, role)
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
