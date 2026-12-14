"""Local-only queue consumers. Never serialize MP VM sessions or credentials."""

from datetime import UTC, datetime
from threading import Event, Thread
from time import monotonic

from .. import auth
from ..diagnostics import log_exception
from ..persistence.connection import connect
from ..repositories import jobs
from ..repositories.asset_cards import wazuh_match
from ..repositories.remediation import RemediationRepository
from .asset_search_backfill import run_asset_search_backfill
from .wazuh_asset_match import reconcile_asset
from .wazuh_asset_scheduler import BATCH_SIZE, POLL_SECONDS, RECHECK_INTERVAL


def schedule() -> None:
    jobs.maintain()
    now = datetime.now(UTC)
    with connect() as conn:
        jobs.enqueue(conn, "audit_retention", now.date().isoformat(), {}, priority=3)
        jobs.enqueue(conn, "sweep", now.strftime("%Y%m%d%H%M"), {}, priority=2)


def sweep(job: jobs.Row, stop: Event) -> None:
    cutoff = datetime.now(UTC) - RECHECK_INTERVAL
    after = ""
    while not stop.is_set():
        ids = wazuh_match.due_asset_ids(after, cutoff, BATCH_SIZE)
        if not ids:
            return
        jobs.schedule_assessments(job["dedup_key"], ids)
        after = ids[-1]


def assess(job: jobs.Row, stop: Event) -> None:
    reconcile_asset(job["payload"]["asset_id"], datetime.now(UTC) - RECHECK_INTERVAL, stop)


def cleanup(job: jobs.Row, stop: Event) -> None:
    if not stop.is_set():
        auth.cleanup_audit_events(365)


def backfill(job: jobs.Row, stop: Event) -> None:
    run_asset_search_backfill(operation_id=job["dedup_key"], stop=stop)


def remediation(job: jobs.Row, stop: Event) -> None:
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
        except Exception:
            failed = True
            log_exception("remediation", "case.reconcile.failed", asset_id=asset_id)
    if failed:
        raise RuntimeError("Incomplete remediation reconciliation")


HANDLERS = {
    "sweep": sweep,
    "assessment": assess,
    "audit_retention": cleanup,
    "backfill": backfill,
    "remediation": remediation,
}


def work_once(shutdown: Event) -> bool:
    job = jobs.claim(list(HANDLERS))
    if job is None:
        return False
    stop = Event()
    finished = Event()

    def heartbeat() -> None:
        while not finished.wait(2):
            try:
                if shutdown.is_set() or not jobs.renew(job):
                    stop.set()
                    return
            except Exception:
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
    jobs.settle(job, error, interrupted=stop.is_set())
    return True


def run(role: str, stop: Event) -> None:
    next_tick = next_dispatch = 0.0
    while not stop.is_set():
        try:
            if role != "worker":
                if monotonic() >= next_tick:
                    schedule()
                    next_tick = monotonic() + POLL_SECONDS
                if monotonic() >= next_dispatch:
                    next_dispatch = monotonic() + (0 if jobs.dispatch() == 100 else 2)
            if role != "scheduler" and work_once(stop):
                continue
            stop.wait(2)
        except Exception:
            log_exception("runtime", "queue.poll.failed", role=role)
            stop.wait(5)
