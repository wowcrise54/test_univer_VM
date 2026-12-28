"""Local-only queue consumers. Never serialize MP VM sessions or credentials."""

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from os import getenv
from threading import Event
from time import monotonic
from uuid import UUID, uuid4

from psycopg import Connection

from .. import auth
from ..core.config import get_settings
from ..diagnostics import log_exception
from ..job_settings import TIMING
from ..persistence.connection import connect
from ..repositories import jobs, operations, risk_projection, runtime_nodes
from ..repositories.asset_cards import wazuh_match
from ..repositories.remediation import RemediationRepository
from ..repositories.remediation_reconcile import LeaseLost
from .asset_search_backfill import run_asset_search_backfill
from .execution_mode import external
from .wazuh_asset_match import reconcile_asset
from .wazuh_asset_scheduler import BATCH_SIZE, POLL_SECONDS, RECHECK_INTERVAL
from .workflow_engine import JobControl, WorkflowEngine


def _periodic(conn: Connection[jobs.Row]) -> None:
    now = datetime.now(UTC)
    jobs.enqueue(conn, "audit_retention", now.date().isoformat(), {}, priority=3)
    jobs.enqueue(conn, "sweep", now.strftime("%Y%m%d%H%M"), {}, priority=2)
    jobs.enqueue(conn, "operations_repair", str(int(now.timestamp()) // 300), {})
    risk_projection.schedule(conn)


def schedule() -> None:
    with connect() as conn:
        jobs.maintain(conn)
        _periodic(conn)
        jobs.schedule_operations(conn)


def scheduler_step(node: UUID, *, recover: bool = True) -> int:
    with connect() as conn:
        if not runtime_nodes.acquire(conn, node):
            return 0
        due = runtime_nodes.tick_due(conn, POLL_SECONDS)
        if recover or due:
            jobs.maintain(conn, cleanup=due)
        if due:
            _periodic(conn)
        jobs.schedule_operations(conn)
        return jobs.dispatch(conn)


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
    while not stop.is_set() and jobs.plan_remediation_batch(job, BATCH_SIZE):
        stop.advance()


def remediation_batch(job: jobs.Row, stop: JobControl) -> None:
    repository = RemediationRepository()
    stale_days = job["payload"].get("stale_days") or get_settings().coverage_stale_days
    failed = False
    for asset_id in job["payload"]["ids"]:
        if stop.is_set():
            return
        try:
            repository.reconcile_asset(asset_id, stale_days=stale_days, replay=True, job=job)
        except LeaseLost:
            stop.set()
            return
        except Exception:
            failed = True
            log_exception("remediation", "case.reconcile.failed", asset_id=asset_id)
        stop.advance()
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


def project_operations(job: jobs.Row, stop: JobControl) -> None:
    # Bound a single lease even while new events keep arriving.
    for _ in range(10):
        if stop.is_set():
            return
        with connect() as conn:
            count = operations.project_pending(conn)
        stop.advance()
        if count < 100:
            return


def repair_operations(job: jobs.Row, stop: JobControl) -> None:
    if not stop.is_set():
        operations.sync_operations_from_sources()
        stop.advance()
    if not stop.is_set():
        operations.interrupt_stale_operations()


def project_risk(job: jobs.Row, stop: JobControl) -> None:
    try:
        risk_projection.refresh(stop)
    except risk_projection.ProjectionInterrupted:
        if not stop.is_set():
            raise


HANDLERS: dict[str, Callable[[jobs.Row, JobControl], None]] = {
    "operations_projection": project_operations,
    "operations_repair": repair_operations,
    "risk_projection": project_risk,
    "analytics": analytics,
    "sweep": sweep,
    "assessment": assess,
    "audit_retention": cleanup,
    "backfill": backfill,
    "remediation": remediation,
    "remediation_batch": remediation_batch,
}


def _alert_since() -> str:
    return (datetime.now(UTC) - timedelta(days=1)).isoformat(timespec="seconds")


def alert_jobs(category: str, *, before: int | None = None, offset: int = 0) -> jobs.Row:
    if category in ("operations", "automations"):
        return jobs.activity(category, None, offset, alert_since=_alert_since())
    return jobs.dashboard(None, before, alert=category)


def job_alerts(permissions: set[str]) -> jobs.Row:
    counts = jobs.alert_counts(
        operations="operations.read" in permissions,
        automations="automations.read" in permissions,
        since=_alert_since(),
    )
    nodes = runtime_nodes.status()
    dedicated = external()
    executors = runtime_nodes.execution_status() if dedicated else {}
    unavailable = {
        role: executors.get(role, {}).get("state", "down")
        for role in ("remote-worker", "automation-worker")
        if dedicated and executors.get(role, {}).get("state") != "ok"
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
    if getenv("MPVM_EXTERNAL_WORKERS") == "1" and counts["schedulers"] < 2:
        return {**counts, "state": "degraded", "message": "Резервный планировщик недоступен."}
    return {**counts, "state": "ok", "message": "Фоновые исполнители готовы."}


def _heartbeat(
    node: UUID, role: str, kinds: list[str] | None, on_heartbeat: Callable[[], None] | None,
) -> None:
    runtime_nodes.heartbeat(node, role, kinds)
    if on_heartbeat is not None:
        try:
            on_heartbeat()
        except OSError:
            # Let the old confirmation expire without interrupting job lease renewal.
            log_exception("runtime", "node.local_heartbeat.failed", role=role)


def work_once(
    shutdown: Event, node: UUID | None = None, kinds: list[str] | None = None,
    *, terminate_worker: Callable[[], None] | None = None, on_heartbeat: Callable[[], None] | None = None,
) -> bool:
    def announce() -> None:
        if node is not None:
            _heartbeat(node, "worker", kinds, on_heartbeat)

    return WorkflowEngine(jobs, HANDLERS).work_once(
        shutdown, kinds, announce=announce, terminate_worker=terminate_worker,
    )


def run(
    role: str, stop: Event, node: UUID | None = None, kinds: list[str] | None = None,
    *, terminate_worker: Callable[[], None] | None = None, on_heartbeat: Callable[[], None] | None = None,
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
                    busy = work_once(
                        stop, node, kinds, terminate_worker=terminate_worker, on_heartbeat=on_heartbeat,
                    )
                if monotonic() >= next_signal:
                    _heartbeat(node, role, kinds, on_heartbeat)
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
