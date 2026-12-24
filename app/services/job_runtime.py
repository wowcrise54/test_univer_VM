"""Local-only queue consumers. Never serialize MP VM sessions or credentials."""

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from os import getenv
from threading import Event, Thread
from time import monotonic
from uuid import UUID, uuid4

from psycopg import Connection

from .. import auth
from ..diagnostics import log_event, log_exception
from ..job_settings import TIMING
from ..persistence.connection import connect
from ..repositories import jobs, runtime_nodes
from ..repositories.asset_cards import wazuh_match
from ..repositories.remediation import RemediationRepository
from .asset_search_backfill import run_asset_search_backfill
from .wazuh_asset_match import reconcile_asset
from .wazuh_asset_scheduler import BATCH_SIZE, POLL_SECONDS, RECHECK_INTERVAL


def _periodic(conn: Connection[jobs.Row]) -> None:
    now = datetime.now(UTC)
    jobs.enqueue(conn, "audit_retention", now.date().isoformat(), {}, priority=3)
    jobs.enqueue(conn, "sweep", now.strftime("%Y%m%d%H%M"), {}, priority=2)


def schedule() -> None:
    with connect() as conn:
        jobs.maintain(conn)
        _periodic(conn)


def scheduler_step(node: UUID, *, recover: bool = True) -> int:
    with connect() as conn:
        if not runtime_nodes.acquire(conn, node):
            return 0
        due = runtime_nodes.tick_due(conn, POLL_SECONDS)
        if recover or due:
            jobs.maintain(conn, cleanup=due)
        if due:
            _periodic(conn)
        return jobs.dispatch(conn)


class JobControl(Event):
    def __init__(self) -> None:
        super().__init__()
        self.last_progress = monotonic()

    def advance(self) -> None:
        self.last_progress = monotonic()


def sweep(job: jobs.Row, stop: JobControl) -> None:
    cutoff = datetime.now(UTC) - RECHECK_INTERVAL
    after = ""
    while not stop.is_set():
        ids = wazuh_match.due_asset_ids(after, cutoff, BATCH_SIZE)
        if not ids:
            return
        jobs.schedule_assessments(job["dedup_key"], ids)
        stop.advance()
        after = ids[-1]


def assess(job: jobs.Row, stop: Event) -> None:
    reconcile_asset(job["payload"]["asset_id"], datetime.now(UTC) - RECHECK_INTERVAL, stop)


def cleanup(job: jobs.Row, stop: Event) -> None:
    if not stop.is_set():
        auth.cleanup_audit_events(365)


def backfill(job: jobs.Row, stop: JobControl) -> None:
    run_asset_search_backfill(operation_id=job["dedup_key"], stop=stop, on_batch=stop.advance)


def remediation(job: jobs.Row, stop: JobControl) -> None:
    repository = RemediationRepository()
    ids = repository.asset_ids()
    failed = False
    for index, asset_id in enumerate(ids):
        if stop.is_set():
            return
        if index % BATCH_SIZE == 0 and not jobs.renew(job, index * 100 // len(ids)):
            stop.set()
            return
        try:
            repository.reconcile_asset(asset_id, stale_days=job["payload"]["stale_days"])
            stop.advance()
        except Exception:
            failed = True
            log_exception("remediation", "case.reconcile.failed", asset_id=asset_id)
    if failed:
        raise RuntimeError("Incomplete remediation reconciliation")


def analytics(job: jobs.Row, stop: JobControl) -> None:
    from ..repositories.vulnerabilities import ROLLUP_ENABLED
    from ..repositories.vulnerability_dashboard import refresh_dashboard, refresh_primary

    if ROLLUP_ENABLED and not stop.is_set():
        refresh_primary()
        stop.advance()
        if not stop.is_set():
            refresh_dashboard(stop)


HANDLERS: dict[str, Callable[[jobs.Row, JobControl], None]] = {
    "analytics": analytics,
    "sweep": sweep,
    "assessment": assess,
    "audit_retention": cleanup,
    "backfill": backfill,
    "remediation": remediation,
}


def job_alerts(permissions: set[str]) -> jobs.Row:
    counts = jobs.alert_counts(
        operations="operations.read" in permissions,
        automations="automations.read" in permissions,
        since=(datetime.now(UTC) - timedelta(days=1)).isoformat(timespec="seconds"),
    )
    nodes = runtime_nodes.status()
    executors = runtime_nodes.execution_status()
    unavailable = {
        role: executors.get(role, {}).get("state", "down")
        for role in ("remote-worker", "automation-worker")
        if executors.get(role, {}).get("state") != "ok"
    }
    if not nodes["workers"]:
        unavailable["worker"] = "down"
    if not nodes["leader"]:
        unavailable["scheduler"] = "down"
    return {"counts": counts, "unavailable": unavailable}


def worker_status(ready: bool) -> jobs.Row:
    if not ready:
        return {"state": "down", "message": "Фоновые операции ожидают восстановления PostgreSQL."}
    try:
        counts = runtime_nodes.status()
    except Exception:
        log_exception("runtime", "node.status.failed")
        return {"state": "degraded", "message": "Не удалось проверить фоновые процессы."}
    if not counts["workers"]:
        return {**counts, "state": "down", "message": "Задания ожидают восстановления обработчиков."}
    if not counts["leader"]:
        return {**counts, "state": "degraded", "message": "Нет активного планировщика."}
    if counts["schedulers"] < 2:
        return {**counts, "state": "degraded", "message": "Резервный планировщик недоступен."}
    return {**counts, "state": "ok", "message": "Фоновые исполнители готовы."}


def work_once(
    shutdown: Event, node: UUID | None = None, kinds: list[str] | None = None,
    *, terminate_worker: Callable[[], None] | None = None,
) -> bool:
    job = jobs.claim(list(HANDLERS) if kinds is None else kinds, universal=kinds is None)
    if job is None:
        return False
    stop = JobControl()
    finished = Event()
    stalled = Event()
    try:
        timeout = max(1, int(getenv(f"MPVM_STALL_{job['kind'].upper()}_SECONDS", "1800")))
    except ValueError:
        log_event("runtime", "job.invalid_stall_timeout", kind=job["kind"])
        timeout = 1800
    heartbeat_failed = Event()

    def heartbeat() -> None:
        next_signal = 0.0
        while not finished.wait(min(2, TIMING.heartbeat)):
            try:
                if monotonic() - stop.last_progress >= timeout:
                    stalled.set()
                    stop.set()
                    log_event("runtime", "job.stalled", job_id=job["id"])
                    if terminate_worker and not finished.wait(min(5, TIMING.lease / 2)):
                        terminate_worker()
                    return
                if node is not None and monotonic() >= next_signal:
                    runtime_nodes.heartbeat(node, "worker", kinds)
                    next_signal = monotonic() + TIMING.heartbeat
                if shutdown.is_set() or not jobs.renew(job):
                    stop.set()
                    return
            except Exception:
                heartbeat_failed.set()
                stop.set()
                log_exception("runtime", "job.heartbeat.failed", job_id=job["id"])
                return

    thread = Thread(target=heartbeat, daemon=True)
    thread.start()
    error = None
    try:
        if shutdown.is_set() or not jobs.renew(job, 1):
            stop.set()
        else:
            HANDLERS[job["kind"]](job, stop)
    except Exception as exc:
        error = type(exc).__name__
        log_exception("runtime", "job.failed", job_id=job["id"])
    finally:
        finished.set()
        thread.join()
    if stalled.is_set():
        error = "progress_timeout"
    elif heartbeat_failed.is_set():
        error = "heartbeat_failed"
    if not jobs.settle(job, error, interrupted=stop.is_set() and shutdown.is_set() and not error):
        log_event("runtime", "job.ownership_lost", job_id=job["id"])
    return True


def run(
    role: str, stop: Event, node: UUID | None = None, kinds: list[str] | None = None,
    *, terminate_worker: Callable[[], None] | None = None,
) -> None:
    node = node or uuid4()
    # The lease leaves one heartbeat before the recovery deadline. Reserve
    # half of it for transaction and scheduling latency even at a 1s heartbeat.
    recovery_interval = TIMING.heartbeat / 2
    idle_wait = min(2, recovery_interval if role == "scheduler" else TIMING.heartbeat)
    next_signal = next_recovery = 0.0
    try:
        while not stop.is_set():
            try:
                if role == "scheduler":
                    recover = monotonic() >= next_recovery
                    count = scheduler_step(node, recover=recover)
                    if recover:
                        next_recovery = monotonic() + recovery_interval
                    busy = count == 100
                else:
                    busy = work_once(stop, node, kinds, terminate_worker=terminate_worker)
                if monotonic() >= next_signal:
                    runtime_nodes.heartbeat(node, role, kinds)
                    next_signal = monotonic() + TIMING.heartbeat
                if busy:
                    continue
                stop.wait(idle_wait)
            except Exception:
                log_exception("runtime", "queue.poll.failed", role=role)
                stop.wait(5)
    finally:
        try:
            runtime_nodes.resign(node)
        except Exception:
            log_exception("runtime", "node.resign.failed", role=role)
