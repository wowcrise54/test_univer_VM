from __future__ import annotations

import json
import logging
import re
import threading
import time
import uuid
from concurrent.futures import Future
from typing import TYPE_CHECKING, Any

import psycopg
import requests
from fastapi import HTTPException

from ..api.schemas import ASSET_CARD_MAX_DEPTH
from ..core import get_settings
from ..core.ports import Provider, ServicesScanPostprocessPorts, unbound
from ..diagnostics import log_event, new_trace_id, redact
from ..mpvm.common import as_dict
from ..mpvm.docker_vulnerabilities import docker_dynamic_group_from_options
from ..mpvm.scan_results import (
    normalize_scanned_asset_record,
    scanned_asset_record_is_current,
    successful_scan_target_jobs,
)
from ..mpvm_client import (
    DOCKER_VULNERABILITY_PDQL,
    AuthConfig,
    MpVmApiError,
    has_success_status,
    is_finished,
    is_host_discovery_profile,
    status_strings,
)
from ..mpvm_identity import current as current_principal
from ..mpvm_lanes import WorkloadExecutor as ThreadPoolExecutor
from ..persistence import codecs
from ..repositories.asset_cards import build_jobs as build_jobs_repo
from ..repositories.asset_cards import cards as cards_repo
from ..repositories.personal_sessions import pause_scan
from ..repositories.scan_tasks import evidence as evidence_repo
from ..repositories.scan_tasks import postprocess as postprocess_repo
from ..repositories.scan_tasks import tasks as tasks_repo
from . import asset_removal
from .execution_mode import external, owns
from .personal_sessions import ReconnectRequired
from .stale_scan_assets import cleanup_stale_scan_assets

ports: Provider[ServicesScanPostprocessPorts] = unbound


_DEFAULT_DOCKER_GROUP_ITERATIONS = min(10, get_settings().docker_dynamic_group_iterations)
_DEFAULT_DOCKER_GROUP_SETTLE_SECONDS = min(300, get_settings().docker_dynamic_group_settle_seconds)
_DEFAULT_DOCKER_GROUP_TIMEOUT_SECONDS = min(900, get_settings().docker_dynamic_group_timeout_seconds)
_DEFAULT_DOCKER_GROUP_POLL_SECONDS = min(60, get_settings().docker_dynamic_group_poll_seconds)


if TYPE_CHECKING:
    from ..mpvm_client import MpVmClient


SCAN_LOG = logging.getLogger("uvicorn.error")


class ScanPostprocessCancelled(RuntimeError):
    pass


def scan_log(level: int, event: str, **fields: Any) -> None:
    log_event("app", event, level=level, component="scan-postprocess", **fields)
    payload = {"event": event, **{key: value for key, value in fields.items() if value is not None}}
    SCAN_LOG.log(level, "[scan-postprocess] %s", json.dumps(redact(payload), ensure_ascii=False, default=str))


SCAN_POSTPROCESS_FUTURES: dict[str, Future[Any]] = {}


SCAN_POSTPROCESS_FUTURES_LOCK = threading.Lock()


SCAN_POSTPROCESS_CANCEL_EVENTS: dict[str, threading.Event] = {}


def cancel_scan_postprocess_run(run_id: str) -> dict[str, Any]:
    deps = ports()
    run = postprocess_repo.request_scan_postprocess_cancel(run_id)
    if not run:
        current = postprocess_repo.get_scan_postprocess_run(run_id)
        if current:
            return current
        raise HTTPException(status_code=404, detail="Scan post-processing run not found.")

    with SCAN_POSTPROCESS_FUTURES_LOCK:
        if not external() or run_id in SCAN_POSTPROCESS_CANCEL_EVENTS:
            SCAN_POSTPROCESS_CANCEL_EVENTS.setdefault(run_id, threading.Event()).set()

    # Stop both the remote scan and a currently running local card build. The
    # worker also observes the durable flag, so this remains safe across races
    # and application restarts.
    try:
        if not external():
            client, token = deps.require_mpvm()
            client.stop_scanner_task_best_effort(token, str(run["mp_task_id"]))
    except (HTTPException, MpVmApiError, requests.RequestException):
        scan_log(logging.WARNING, "cancel_remote_stop_deferred", postprocess_run_id=run_id)
    for item in postprocess_repo.list_scan_postprocess_items(run_id):
        build_job_id = str(item.get("build_job_id") or "").strip()
        if build_job_id:
            build_job = build_jobs_repo.get_asset_card_build_job(build_job_id)
            if build_job and build_job.get("status") in {"queued", "running", "cancelling"}:
                deps.cancel_asset_card_build_job(build_job_id)
    return postprocess_repo.get_scan_postprocess_run(run_id) or run


def schedule_scan_postprocess(run_id: str, auth: AuthConfig, token: str) -> None:
    if not owns("remote"):
        return
    with SCAN_POSTPROCESS_FUTURES_LOCK:
        current = SCAN_POSTPROCESS_FUTURES.get(run_id)
        if current and not current.done():
            scan_log(logging.DEBUG, "schedule_skipped_already_running", postprocess_run_id=run_id)
            return
        SCAN_POSTPROCESS_CANCEL_EVENTS.setdefault(run_id, threading.Event())
        future = ports().CONTAINER.operation_runner.submit(
            "scan-postprocess",
            run_scan_postprocess,
            run_id=run_id,
            auth=auth,
            token=token,
        )
        SCAN_POSTPROCESS_FUTURES[run_id] = future
        scan_log(logging.INFO, "scheduled", postprocess_run_id=run_id, api_url=auth.api_url)

    def forget(_future: Future[Any]) -> None:
        with SCAN_POSTPROCESS_FUTURES_LOCK:
            if SCAN_POSTPROCESS_FUTURES.get(run_id) is _future:
                SCAN_POSTPROCESS_FUTURES.pop(run_id, None)
            SCAN_POSTPROCESS_CANCEL_EVENTS.pop(run_id, None)

    future.add_done_callback(forget)


def resume_scan_postprocess_runs(*, strict: bool = False, cleanup: bool = True) -> None:
    if not owns("remote"):
        return
    deps = ports()
    if current_principal.get() is not None:
        client, token = deps.require_mpvm()
    else:
        client, token = deps.SESSION.client, deps.SESSION.access_token
    if not client or not token:
        scan_log(logging.DEBUG, "resume_skipped_no_session")
        return
    try:
        refresh_cleanup_runs = postprocess_repo.list_pending_asset_refresh_task_cleanups() if cleanup else []
        docker_cleanup_runs = postprocess_repo.list_pending_docker_group_cleanups() if cleanup else []
        runs = postprocess_repo.list_resumable_scan_postprocess_runs()
    except psycopg.Error:
        if strict:
            raise
        SCAN_LOG.exception("[scan-postprocess] failed to list resumable runs")
        return
    if not (runs or refresh_cleanup_runs or docker_cleanup_runs):
        return
    scan_log(logging.INFO, "refresh_task_cleanup_resume", pending_count=len(refresh_cleanup_runs))
    for cleanup_run in refresh_cleanup_runs:
        cleanup_auto_created_refresh_task(
            client=client,
            token=token,
            run_id=str(cleanup_run["run_id"]),
            task_id=str(cleanup_run["mp_task_id"]),
        )
    scan_log(logging.INFO, "docker_group_cleanup_resume", pending_count=len(docker_cleanup_runs))
    for cleanup_run in docker_cleanup_runs:
        deps.schedule_scan_docker_group_cleanup(
            run_id=str(cleanup_run["run_id"]),
            auth=client.auth,
            token=token,
            options=cleanup_run.get("options"),
        )
    scan_log(logging.INFO, "resume_scan", resumable_count=len(runs))
    for run in runs:
        deps.schedule_scan_postprocess(str(run["run_id"]), client.auth, token)


def run_scan_postprocess(*, run_id: str, auth: AuthConfig, token: str) -> None:
    with SCAN_POSTPROCESS_FUTURES_LOCK:
        SCAN_POSTPROCESS_CANCEL_EVENTS.setdefault(run_id, threading.Event())
    worker_id = str(uuid.uuid4())
    claimed = postprocess_repo.claim_scan_postprocess_run(run_id, worker_id)
    if not claimed:
        scan_log(logging.INFO, "claim_skipped", postprocess_run_id=run_id, worker_id=worker_id)
        return
    token_owner = postprocess_repo.owner.set((run_id, worker_id))
    try:
        _process_claimed(run_id, auth, token, claimed, worker_id)
    finally:
        postprocess_repo.owner.reset(token_owner)


def _process_claimed(
    run_id: str, auth: AuthConfig, token: str, claimed: dict[str, Any], worker_id: str,
) -> None:
    deps = ports()
    client = deps.MpVmClient(auth)
    task_id = str(claimed["mp_task_id"])
    options = as_dict(claimed.get("options"))
    started_from = str(claimed["started_from"])
    timeout_seconds = max(1.0, float(options.get("task_timeout_minutes") or 120) * 60)
    poll_seconds = max(1.0, float(options.get("task_poll_seconds") or 15))
    require_clean_jobs = bool(options.get("require_clean_jobs"))
    scan_finished_at: str | None = None
    paused = False
    scan_log(
        logging.INFO,
        "run_started",
        postprocess_run_id=run_id,
        task_id=task_id,
        worker_id=worker_id,
        started_from=started_from,
        timeout_seconds=timeout_seconds,
        poll_seconds=poll_seconds,
        require_clean_jobs=require_clean_jobs,
    )
    try:
        if claimed.get("cancel_requested"):
            raise ScanPostprocessCancelled("Scan post-processing was cancelled.")
        raise_if_scan_postprocess_cancelled(run_id)
        monitoring = monitor_successful_scan_jobs(
            client=client,
            auth=auth,
            token=token,
            task_id=task_id,
            started_from=started_from,
            timeout_seconds=timeout_seconds,
            poll_seconds=poll_seconds,
            postprocess_run_id=run_id,
            require_clean_jobs=require_clean_jobs,
            docker_group_options=options,
        )
        scan_finished_at = str(monitoring.get("scan_finished_at") or "") or None
        removed_count = cleanup_stale_scan_assets(
            client, token, run_id, monitoring, lambda: raise_if_scan_postprocess_cancelled(run_id),
            connection_check=as_dict(options.get("connection_check")),
        )
        cleanup_summary = f" Stale local assets removed: {removed_count}." if removed_count else ""
        if not monitoring["successful_job_count"]:
            scan_log(
                logging.ERROR,
                "no_successful_jobs",
                postprocess_run_id=run_id,
                task_id=task_id,
                total_job_count=monitoring["total_job_count"],
            )
            tasks_repo.update_scan_task_status(
                task_id,
                "postprocess_completed_with_errors",
                {"postprocess_run_id": run_id, "reason": "no successful targets"},
            )
            cleanup_deleted = (
                cleanup_auto_created_refresh_task(client=client, token=token, run_id=run_id, task_id=task_id)
                if options.get("auto_created_refresh_task")
                else None
            )
            cleanup_text = " Refresh task deleted." if cleanup_deleted else " Refresh task deletion is pending." if cleanup_deleted is False else ""
            deps.schedule_scan_docker_group_cleanup(
                run_id=run_id,
                auth=auth,
                token=token,
                options=options,
                scan_finished_at=scan_finished_at,
            )
            postprocess_repo.finish_scan_postprocess_run(
                run_id,
                status="completed_with_errors",
                stage="completed_with_errors",
                message=f"The scanner run has no jobs with errorStatus=success.{cleanup_text}{cleanup_summary}",
            )
            if removed_count:
                deps.capture_vulnerability_snapshot("scan_postprocess", run_id)
            return

        summary = postprocess_repo.refresh_scan_postprocess_counts(run_id) or {}
        failed_count = int(summary.get("failed_count") or 0)
        completed_count = int(summary.get("completed_count") or 0)
        if completed_count and scan_finished_at:
            evidence_repo.record_completed_scan_evidence(
                run_id,
                mp_task_id=task_id,
                scanned_at=scan_finished_at,
            )
        refresh_result = finalize_asset_card_refresh(run_id, options) if completed_count else None
        final_status = "completed_with_errors" if failed_count else "completed"
        message = f"Completed {completed_count} asset(s); failures: {failed_count}.{cleanup_summary}"
        if refresh_result:
            message += f" Asset card refreshed as {refresh_result['asset_id']}."
        tasks_repo.update_scan_task_status(
            task_id,
            "postprocess_completed_with_errors" if failed_count else "postprocess_completed",
            {"postprocess_run_id": run_id, "completed_count": completed_count, "failed_count": failed_count},
        )
        if options.get("auto_created_refresh_task"):
            cleanup_deleted = cleanup_auto_created_refresh_task(client=client, token=token, run_id=run_id, task_id=task_id)
            if cleanup_deleted:
                message += " Refresh task deleted."
            else:
                message += " Refresh task deletion is pending."
                if final_status == "completed":
                    final_status = "completed_with_errors"
        deps.schedule_scan_docker_group_cleanup(
            run_id=run_id,
            auth=auth,
            token=token,
            options=options,
            scan_finished_at=scan_finished_at,
        )
        postprocess_repo.finish_scan_postprocess_run(run_id, status=final_status, stage=final_status, message=message)
        if completed_count or removed_count:
            deps.capture_vulnerability_snapshot("scan_postprocess", run_id)
        scan_log(
            logging.INFO if final_status == "completed" else logging.ERROR,
            "run_finished",
            postprocess_run_id=run_id,
            task_id=task_id,
            status=final_status,
            completed_count=completed_count,
            failed_count=failed_count,
        )
    except ScanPostprocessCancelled:
        client.stop_scanner_task_best_effort(token, task_id)
        cleanup_deleted = (
            cleanup_auto_created_refresh_task(client=client, token=token, run_id=run_id, task_id=task_id)
            if options.get("auto_created_refresh_task")
            else None
        )
        cleanup_text = (
            " Refresh task deleted."
            if cleanup_deleted
            else " Refresh task deletion is pending."
            if cleanup_deleted is False
            else ""
        )
        tasks_repo.update_scan_task_status(task_id, "postprocess_cancelled", {"postprocess_run_id": run_id})
        deps.schedule_scan_docker_group_cleanup(
            run_id=run_id,
            auth=auth,
            token=token,
            options=options,
            scan_finished_at=scan_finished_at or codecs.now_utc(),
        )
        postprocess_repo.finish_scan_postprocess_run(
            run_id,
            status="cancelled",
            stage="cancelled",
            message=f"Scan post-processing cancelled.{cleanup_text}",
        )
        scan_log(logging.INFO, "run_cancelled", postprocess_run_id=run_id, task_id=task_id)
    except ReconnectRequired:
        paused = True
        pause_scan(run_id, worker_id)
        return
    except Exception as exc:
        error = str(exc)[:4000]
        SCAN_LOG.exception(
            "[scan-postprocess] unhandled failure postprocess_run_id=%s task_id=%s error_type=%s error=%s",
            run_id,
            task_id,
            type(exc).__name__,
            error,
        )
        try:
            partial_items = postprocess_repo.list_scan_postprocess_items(run_id)
        except Exception:
            partial_items = []
        final_status = "completed_with_errors" if partial_items else "failed"
        task_status = "postprocess_completed_with_errors" if partial_items else "postprocess_failed"
        tasks_repo.update_scan_task_status(task_id, task_status, {"postprocess_run_id": run_id, "error": error})
        cleanup_deleted = (
            cleanup_auto_created_refresh_task(client=client, token=token, run_id=run_id, task_id=task_id)
            if options.get("auto_created_refresh_task")
            else None
        )
        cleanup_text = " Refresh task deleted." if cleanup_deleted else " Refresh task deletion is pending." if cleanup_deleted is False else ""
        deps.schedule_scan_docker_group_cleanup(
            run_id=run_id,
            auth=auth,
            token=token,
            options=options,
            scan_finished_at=scan_finished_at or codecs.now_utc(),
        )
        postprocess_repo.finish_scan_postprocess_run(
            run_id,
            status=final_status,
            stage=final_status,
            message=(
                f"Scan post-processing completed with individual errors.{cleanup_text}"
                if partial_items
                else f"Scan post-processing failed before any result was saved.{cleanup_text}"
            ),
            error=error,
        )
    finally:
        if not paused:
            cleanup_finished_task_prechecks(client=client, token=token, task_id=task_id)
        client.session.close()
        with SCAN_POSTPROCESS_FUTURES_LOCK:
            SCAN_POSTPROCESS_CANCEL_EVENTS.pop(run_id, None)


def cleanup_finished_task_prechecks(*, client: MpVmClient, token: str, task_id: str) -> None:
    """The precheck tasks of a finished audit task are no longer needed in MP VM."""
    from .scanner_task_launch import cleanup_precheck_tasks

    try:
        cleanup_precheck_tasks(client=client, token=token, audit_task_id=task_id)
    except Exception:  # noqa: BLE001 - never let cleanup change the outcome of the run
        SCAN_LOG.exception("[scan-postprocess] precheck cleanup failed task_id=%s", task_id)


def raise_if_scan_postprocess_cancelled(run_id: str) -> None:
    with SCAN_POSTPROCESS_FUTURES_LOCK:
        cancel_event = SCAN_POSTPROCESS_CANCEL_EVENTS.get(run_id)
    if cancel_event and cancel_event.is_set():
        raise ScanPostprocessCancelled("Scan post-processing was cancelled.")


def scan_postprocess_cancel_event(run_id: str) -> threading.Event | None:
    with SCAN_POSTPROCESS_FUTURES_LOCK:
        return SCAN_POSTPROCESS_CANCEL_EVENTS.get(run_id)


def cleanup_auto_created_refresh_task(
    *,
    client: MpVmClient,
    token: str,
    run_id: str,
    task_id: str,
) -> bool:
    try:
        response = client.delete_scanner_task(token, task_id, mode="delete_v3")
        tasks_repo.delete_scan_task(task_id)
        update_refresh_task_cleanup_message(run_id, f"Refresh task {task_id} deleted from MP VM.")
        scan_log(
            logging.INFO,
            "asset_refresh_task_deleted",
            postprocess_run_id=run_id,
            task_id=task_id,
            already_deleted=bool(response.get("alreadyDeleted")) if isinstance(response, dict) else False,
        )
        return True
    except (MpVmApiError, requests.RequestException, psycopg.Error) as exc:
        try:
            update_refresh_task_cleanup_message(run_id, f"Refresh task {task_id} deletion is pending: {exc}")
        except psycopg.Error:
            SCAN_LOG.exception(
                "[scan-postprocess] failed to persist refresh task cleanup error postprocess_run_id=%s task_id=%s",
                run_id,
                task_id,
            )
        SCAN_LOG.exception(
            "[scan-postprocess] refresh task cleanup failed postprocess_run_id=%s task_id=%s",
            run_id,
            task_id,
        )
        return False


def update_refresh_task_cleanup_message(run_id: str, cleanup_message: str) -> None:
    run = postprocess_repo.get_scan_postprocess_run(run_id)
    if not run:
        return
    base_message = str(run.get("message") or "").split(" Refresh task cleanup:", 1)[0].strip()
    prefix = f"{base_message} " if base_message else ""
    postprocess_repo.update_scan_postprocess_run(run_id, message=f"{prefix}Refresh task cleanup: {cleanup_message}"[:4000])


def finalize_asset_card_refresh(run_id: str, options: dict[str, Any]) -> dict[str, Any] | None:
    source_asset_id = str(options.get("refresh_asset_id") or "").strip()
    if not source_asset_id:
        return None
    completed_ids = sorted(
        {
            str(item.get("asset_id"))
            for item in postprocess_repo.list_scan_postprocess_items(run_id)
            if item.get("status") == "completed" and item.get("asset_id") and cards_repo.asset_card_exists(str(item["asset_id"]))
        }
    )
    if source_asset_id in completed_ids:
        refreshed_asset_id = source_asset_id
    elif len(completed_ids) == 1:
        refreshed_asset_id = completed_ids[0]
    else:
        scan_log(
            logging.WARNING,
            "asset_refresh_replacement_skipped",
            postprocess_run_id=run_id,
            refresh_asset_id=source_asset_id,
            completed_asset_ids=completed_ids,
            reason="no_completed_card" if not completed_ids else "ambiguous_completed_cards",
        )
        return None
    if refreshed_asset_id != source_asset_id:
        cards_repo.delete_asset_card(source_asset_id)
    scan_log(
        logging.INFO,
        "asset_refresh_replaced",
        postprocess_run_id=run_id,
        previous_asset_id=source_asset_id,
        asset_id=refreshed_asset_id,
    )
    return {"previous_asset_id": source_asset_id, "asset_id": refreshed_asset_id}


def monitor_successful_scan_jobs(
    *,
    client: MpVmClient,
    auth: AuthConfig,
    token: str,
    task_id: str,
    started_from: str,
    timeout_seconds: float,
    poll_seconds: float,
    postprocess_run_id: str,
    require_clean_jobs: bool,
    docker_group_options: dict[str, Any] | None = None,
) -> dict[str, Any]:
    deps = ports()
    monitor_started = time.perf_counter()
    scan_deadline = time.monotonic() + timeout_seconds
    resolution_deadline: float | None = None
    latest_run: dict[str, Any] | None = None
    latest_jobs: list[dict[str, Any]] = []
    successful_jobs: list[dict[str, Any]] = []
    pending_targets: dict[str, str | None] = {}
    target_errors: dict[str, str] = {}
    existing_items = postprocess_repo.list_scan_postprocess_items(postprocess_run_id)
    seen_asset_ids = {str(item["asset_id"]) for item in existing_items if item.get("asset_id")}
    resolved_job_targets = {
        (str(item.get("mp_job_id") or ""), str(item.get("target") or ""))
        for item in existing_items
        if item.get("asset_id")
    }
    asset_futures: set[Future[Any]] = set()
    last_job_states: dict[str, str] = {}
    last_summary: tuple[int, int, int] | None = None
    last_persisted_progress: tuple[Any, ...] | None = None
    logged_mp_run_id: str | None = None
    logged_waiting_for_run = False
    scan_finished_at: str | None = None
    resolution_request_count = 0
    resolution_error_count = 0
    resolution_peak_active = 0
    resolution_active = 0
    resolution_lock = threading.Lock()
    resolution_queue_wait_ms = 0.0
    worker_state = threading.local()
    resolution_clients: list[MpVmClient] = []

    def resolution_client() -> MpVmClient:
        nonlocal client
        worker_client = getattr(worker_state, "client", None)
        if worker_client is None:
            # Unit-test callers sometimes use a lightweight auth stub. Production
            # always supplies AuthConfig and receives one isolated Session per worker.
            worker_client = deps.MpVmClient(auth) if isinstance(auth, AuthConfig) else client
            worker_state.client = worker_client
            if worker_client is not client:
                with resolution_lock:
                    resolution_clients.append(worker_client)
        return worker_client

    def resolve_target(target: str, job_id: str | None, run_started_at: str) -> tuple[str, str | None, list[dict[str, Any]], str]:
        nonlocal resolution_active, resolution_error_count, resolution_peak_active
        nonlocal resolution_queue_wait_ms, resolution_request_count
        queued_at = time.perf_counter()
        try:
            with deps.BACKGROUND_REQUEST_SEMAPHORE:
                started = time.perf_counter()
                with resolution_lock:
                    resolution_queue_wait_ms += (started - queued_at) * 1000
                    resolution_request_count += 1
                    resolution_active += 1
                    resolution_peak_active = max(resolution_peak_active, resolution_active)
                try:
                    assets, error = resolve_scanned_target_once(
                        client=resolution_client(),
                        token=token,
                        target=target,
                        mp_job_id=job_id,
                        run_started_at=run_started_at,
                    )
                    return target, job_id, assets, error
                finally:
                    with resolution_lock:
                        resolution_active -= 1
        except (MpVmApiError, requests.RequestException, ValueError) as exc:
            with resolution_lock:
                resolution_error_count += 1
            return target, job_id, [], f"{type(exc).__name__}: {exc}"

    def drain_asset_batch() -> None:
        batch = tuple(asset_futures)
        for future in batch:
            future.result()
        asset_futures.difference_update(batch)

    def submit_asset(
        executor: ThreadPoolExecutor,
        item: dict[str, Any],
    ) -> None:
        # Scanner-task assets are built in discrete waves. Do not queue the next
        # wave until every card in the current group has reached a terminal
        # state; this keeps task processing predictable and bounds DB/MP VM load.
        if len(asset_futures) >= deps.SCAN_ASSET_PROCESS_WORKERS:
            drain_asset_batch()
        asset_futures.add(
            executor.submit(
                process_scanned_asset_item_with_progress,
                item=item,
                auth=auth,
                token=token,
                postprocess_run_id=postprocess_run_id,
            )
        )

    with ThreadPoolExecutor(
        max_workers=deps.SCAN_ASSET_PROCESS_WORKERS,
        thread_name_prefix="scan-asset-process",
    ) as asset_executor, ThreadPoolExecutor(
        max_workers=deps.SCAN_TARGET_RESOLUTION_WORKERS,
        thread_name_prefix="scan-target-resolution",
    ) as resolution_executor:
        for item in existing_items:
            if item.get("asset_id") and item.get("status") not in {
                "completed", "resolution_failed", "build_failed", "removal_failed",
            }:
                submit_asset(asset_executor, item)
                scan_log(
                    logging.INFO,
                    "item_resumed",
                    postprocess_run_id=postprocess_run_id,
                    item_id=item.get("id"),
                    job_id=item.get("mp_job_id"),
                    target=item.get("target"),
                    asset_id=item.get("asset_id"),
                    status=item.get("status"),
                )

        while True:
            raise_if_scan_postprocess_cancelled(postprocess_run_id)
            with deps.BACKGROUND_REQUEST_SEMAPHORE:
                runs = client.get_task_runs(token, task_id, time_from=started_from)
            if not runs and not logged_waiting_for_run:
                logged_waiting_for_run = True
                scan_log(
                    logging.INFO,
                    "waiting_for_mp_run",
                    postprocess_run_id=postprocess_run_id,
                    task_id=task_id,
                    started_from=started_from,
                )
            if runs:
                latest_run = runs[0]
                mp_run_id = str(latest_run.get("id") or "")
                if mp_run_id:
                    if logged_mp_run_id != mp_run_id:
                        logged_mp_run_id = mp_run_id
                        scan_log(
                            logging.INFO,
                            "mp_run_found",
                            postprocess_run_id=postprocess_run_id,
                            task_id=task_id,
                            mp_run_id=mp_run_id,
                            run_status=latest_run.get("status"),
                            run_error_status=latest_run.get("errorStatus"),
                            run_started_at=latest_run.get("startedAt"),
                        )
                    with deps.BACKGROUND_REQUEST_SEMAPHORE:
                        latest_jobs, successful_jobs = client.split_successful_run_jobs(
                            token,
                            mp_run_id,
                            require_clean_jobs=require_clean_jobs,
                        )
                    successful_ids = {str(job.get("id") or "") for job in successful_jobs}
                    for job in latest_jobs:
                        job_id = str(job.get("id") or "")
                        profile = as_dict(job.get("profile"))
                        profile_name = profile.get("name") if isinstance(profile, dict) else None
                        state = json.dumps(
                            {
                                "status": job.get("status"),
                                "errorStatus": job.get("errorStatus"),
                                "runMode": job.get("runMode"),
                                "profile": profile_name,
                                "targets": job.get("targets"),
                            },
                            ensure_ascii=False,
                            sort_keys=True,
                            default=str,
                        )
                        if last_job_states.get(job_id) == state:
                            continue
                        last_job_states[job_id] = state
                        run_mode = re.sub(r"[^a-z0-9]+", "", str(job.get("runMode") or "").casefold())
                        if "connectioncheck" in run_mode:
                            decision = "ignored_connection_check"
                        elif is_host_discovery_profile(job.get("profile")):
                            decision = "ignored_host_discovery_profile"
                        elif job_id in successful_ids:
                            decision = "ready_for_asset_processing"
                        elif job.get("errorStatus") is None:
                            decision = "waiting_error_status"
                        elif not has_success_status(job.get("errorStatus")):
                            decision = "ignored_non_success_error_status"
                        else:
                            decision = "ignored_require_clean_jobs"
                        scan_log(
                            logging.INFO,
                            "job_state_changed",
                            postprocess_run_id=postprocess_run_id,
                            task_id=task_id,
                            mp_run_id=mp_run_id,
                            job_id=job_id,
                            decision=decision,
                            status=job.get("status"),
                            error_status=job.get("errorStatus"),
                            run_mode=job.get("runMode"),
                            profile_name=profile_name,
                            targets=job.get("targets"),
                        )
                    summary_key = (len(latest_jobs), len(successful_jobs), len(seen_asset_ids))
                    if summary_key != last_summary:
                        last_summary = summary_key
                        scan_log(
                            logging.INFO,
                            "jobs_summary",
                            postprocess_run_id=postprocess_run_id,
                            task_id=task_id,
                            mp_run_id=mp_run_id,
                            total_job_count=len(latest_jobs),
                            successful_job_count=len(successful_jobs),
                            resolved_asset_count=len(seen_asset_ids),
                        )
                    for target, target_job_id in successful_scan_target_jobs(successful_jobs).items():
                        if (str(target_job_id or ""), target) not in resolved_job_targets:
                            pending_targets[target] = target_job_id

                    run_started_at = str(latest_run.get("startedAt") or started_from)
                    resolution_results: list[tuple[str, str | None, list[dict[str, Any]], str]] = []
                    target_items = list(pending_targets.items())
                    for offset in range(0, len(target_items), deps.SCAN_TARGET_RESOLUTION_WORKERS):
                        window = target_items[offset:offset + deps.SCAN_TARGET_RESOLUTION_WORKERS]
                        window_futures = [
                            resolution_executor.submit(resolve_target, target, job_id, run_started_at)
                            for target, job_id in window
                        ]
                        resolution_results.extend(future.result() for future in window_futures)

                    for target, resolved_job_id, assets, error in resolution_results:
                        if not assets:
                            target_errors[target] = error
                            scan_log(
                                logging.WARNING,
                                "asset_not_resolved_yet",
                                postprocess_run_id=postprocess_run_id,
                                task_id=task_id,
                                mp_run_id=mp_run_id,
                                job_id=resolved_job_id,
                                target=target,
                                error=error,
                            )
                            continue
                        target_scheduled = False
                        for asset in assets:
                            asset_id = str(asset["asset_id"])
                            if asset_id in seen_asset_ids:
                                target_scheduled = True
                                continue
                            try:
                                item = postprocess_repo.upsert_scan_postprocess_item(
                                    postprocess_run_id,
                                    item_key=f"asset:{asset_id}",
                                    mp_job_id=asset.get("mp_job_id"),
                                    target=asset.get("target"),
                                    asset_id=asset_id,
                                    display_name=asset.get("display_name"),
                                    status="queued",
                                    stage="queued",
                                )
                            except Exception as exc:
                                error = f"{type(exc).__name__}: {exc}"
                                target_errors[target] = error
                                SCAN_LOG.exception(
                                    "[scan-postprocess] asset queue persistence failed "
                                    "postprocess_run_id=%s task_id=%s mp_run_id=%s job_id=%s target=%s asset_id=%s "
                                    "error_type=%s error=%s",
                                    postprocess_run_id,
                                    task_id,
                                    mp_run_id,
                                    resolved_job_id,
                                    target,
                                    asset_id,
                                    type(exc).__name__,
                                    str(exc),
                                )
                                continue
                            seen_asset_ids.add(asset_id)
                            target_scheduled = True
                            scan_log(
                                logging.INFO,
                                "asset_queued",
                                postprocess_run_id=postprocess_run_id,
                                task_id=task_id,
                                mp_run_id=mp_run_id,
                                job_id=resolved_job_id,
                                target=target,
                                asset_id=asset_id,
                                item_id=item.get("id"),
                            )
                            submit_asset(asset_executor, item)
                        if not target_scheduled:
                            scan_log(
                                logging.WARNING,
                                "asset_queue_retry_pending",
                                postprocess_run_id=postprocess_run_id,
                                task_id=task_id,
                                mp_run_id=mp_run_id,
                                job_id=resolved_job_id,
                                target=target,
                                resolved_asset_ids=[str(asset.get("asset_id")) for asset in assets],
                                error=target_errors.get(target),
                            )
                            continue
                        resolved_job_targets.add((str(resolved_job_id or ""), target))
                        pending_targets.pop(target, None)
                        target_errors.pop(target, None)

                    terminal = is_finished(latest_run)
                    if terminal and scan_finished_at is None:
                        scan_finished_at = str(latest_run.get("finishedAt") or codecs.now_utc())
                        if docker_dynamic_group_from_options(docker_group_options):
                            deps.remember_docker_scan_finished_at(postprocess_run_id, scan_finished_at, confirmed=True)
                        scan_log(
                            logging.INFO,
                            "mp_run_finished",
                            postprocess_run_id=postprocess_run_id,
                            task_id=task_id,
                            mp_run_id=mp_run_id,
                            scan_finished_at=scan_finished_at,
                        )
                    if terminal and resolution_deadline is None:
                        resolution_deadline = time.monotonic() + deps.SCAN_ASSET_RESOLUTION_TIMEOUT_SECONDS
                    progress = (
                        mp_run_id, run_started_at, bool(seen_asset_ids), len(latest_jobs),
                        len(successful_jobs), len(successful_scan_target_jobs(successful_jobs)), len(seen_asset_ids),
                    )
                    if progress != last_persisted_progress:
                        last_persisted_progress = progress
                        postprocess_repo.update_scan_postprocess_run(
                            postprocess_run_id,
                            mp_run_id=mp_run_id,
                            run_started_at=run_started_at,
                            status="processing" if seen_asset_ids else "monitoring",
                            stage="building_cards" if seen_asset_ids else "watching_jobs",
                            total_job_count=len(latest_jobs),
                            successful_job_count=len(successful_jobs),
                            target_count=len(successful_scan_target_jobs(successful_jobs)),
                            asset_count=len(seen_asset_ids),
                            message=(
                                f"Processing {len(seen_asset_ids)} asset(s); watching errorStatus for {len(latest_jobs)} job(s)."
                            ),
                        )

            now = time.monotonic()
            scan_timed_out = now >= scan_deadline
            resolution_finished = resolution_deadline is not None and (not pending_targets or now >= resolution_deadline)
            if resolution_finished or (scan_timed_out and latest_run is None):
                scan_log(
                    logging.INFO,
                    "monitoring_loop_finished",
                    postprocess_run_id=postprocess_run_id,
                    task_id=task_id,
                    scan_timed_out=scan_timed_out,
                    pending_target_count=len(pending_targets),
                    scheduled_asset_count=len(seen_asset_ids),
                )
                break
            if scan_timed_out and latest_run is not None and resolution_deadline is None:
                client.stop_scanner_task_best_effort(token, task_id)
                scan_log(
                    logging.WARNING,
                    "scan_timeout_stop_requested",
                    postprocess_run_id=postprocess_run_id,
                    task_id=task_id,
                    timeout_seconds=timeout_seconds,
                )
                resolution_deadline = now + deps.SCAN_ASSET_RESOLUTION_TIMEOUT_SECONDS
            sleep_seconds = min(poll_seconds, deps.SCAN_ASSET_RESOLUTION_POLL_SECONDS)
            cancel_event = scan_postprocess_cancel_event(postprocess_run_id)
            if cancel_event:
                if cancel_event.wait(sleep_seconds):
                    raise ScanPostprocessCancelled("Scan post-processing was cancelled.")
            else:
                time.sleep(sleep_seconds)

        for target, pending_job_id in pending_targets.items():
            item = postprocess_repo.upsert_scan_postprocess_item(
                postprocess_run_id,
                item_key=f"target:{target}",
                mp_job_id=pending_job_id,
                target=target,
                asset_id=None,
                display_name=None,
                status="resolution_failed",
                stage="resolution_failed",
            )
            postprocess_repo.update_scan_postprocess_item(
                int(item["id"]),
                status="resolution_failed",
                stage="resolution_failed",
                error=target_errors.get(target, "Asset resolution timed out."),
                finished_at=codecs.now_utc(),
            )
            scan_log(
                logging.ERROR,
                "asset_resolution_failed",
                postprocess_run_id=postprocess_run_id,
                task_id=task_id,
                job_id=pending_job_id,
                target=target,
                error=target_errors.get(target, "Asset resolution timed out."),
            )
        drain_asset_batch()

    resolution_http = {"requests": 0, "retries": 0, "errors": 0, "rate_limited": 0}
    for resolution_worker_client in resolution_clients:
        snapshot = resolution_worker_client.session.telemetry()
        for key in resolution_http:
            resolution_http[key] += int(snapshot.get(key) or 0)
        resolution_worker_client.session.close()

    if latest_run is None:
        raise RuntimeError(f"Scanner run was not found before timeout ({timeout_seconds / 60:.1f} minutes).")
    if scan_finished_at is None:
        scan_finished_at = codecs.now_utc()
        if docker_dynamic_group_from_options(docker_group_options):
            deps.remember_docker_scan_finished_at(postprocess_run_id, scan_finished_at, confirmed=False)
    return {
        "confirmed_finished_at": latest_run.get("finishedAt")
        if status_strings(latest_run.get("status")) in ({"finished"}, {"completed"})
        and latest_jobs
        and all(is_finished(job) for job in latest_jobs)
        and not pending_targets
        and not target_errors
        else None,
        "jobs": latest_jobs,
        "total_job_count": len(latest_jobs),
        "successful_job_count": len(successful_jobs),
        "asset_count": len(seen_asset_ids),
        "scan_finished_at": scan_finished_at,
        "stats": {
            "elapsed_ms": round((time.perf_counter() - monitor_started) * 1000, 2),
            "asset_process_workers": deps.SCAN_ASSET_PROCESS_WORKERS,
            "target_resolution_workers": deps.SCAN_TARGET_RESOLUTION_WORKERS,
            "target_resolution_peak_active": resolution_peak_active,
            "target_resolution_requests": resolution_request_count,
            "target_resolution_errors": resolution_error_count,
            "background_queue_wait_ms": round(resolution_queue_wait_ms, 2),
            "http": resolution_http,
        },
    }


def resolve_scanned_target_once(
    *,
    client: MpVmClient,
    token: str,
    target: str,
    mp_job_id: str | None,
    run_started_at: str,
) -> tuple[list[dict[str, Any]], str]:
    records = ports().query_scanned_asset_records(client, token, target)
    require_freshness = "/" in target
    assets = [
        normalize_scanned_asset_record(record, target=target, mp_job_id=mp_job_id)
        for record in records
        if not require_freshness or scanned_asset_record_is_current(record, run_started_at)
    ]
    assets = [asset for asset in assets if asset.get("asset_id")]
    scan_log(
        logging.INFO,
        "asset_resolution_result",
        job_id=mp_job_id,
        target=target,
        pdql_record_count=len(records),
        resolved_asset_count=len(assets),
        require_freshness=require_freshness,
        resolved_asset_ids=[asset.get("asset_id") for asset in assets],
    )
    if assets:
        return assets, ""
    if not records:
        return [], f"PDQL returned no assets for successful job target {target}."
    if require_freshness:
        return [], f"PDQL returned {len(records)} asset(s) for {target}, but none has CreationTime/UpdateTime from this run."
    return [], f"PDQL returned {len(records)} record(s) for {target}, but none contains asset_id."


def refresh_docker_containers_for_scanned_asset(
    *,
    client: MpVmClient,
    token: str,
    asset_id: str,
    item_id: int,
    parent_operation_id: str,
    iterations: int = _DEFAULT_DOCKER_GROUP_ITERATIONS,
    settle_seconds: float = _DEFAULT_DOCKER_GROUP_SETTLE_SECONDS,
    timeout_seconds: float = _DEFAULT_DOCKER_GROUP_TIMEOUT_SECONDS,
    poll_seconds: float = _DEFAULT_DOCKER_GROUP_POLL_SECONDS,
) -> dict[str, Any]:
    if iterations <= 0:
        return {"status": "disabled", "attempts": 0, "docker_ready": False}

    cancel_event = scan_postprocess_cancel_event(parent_operation_id)
    last_error: Exception | None = None
    successful_query = False
    for attempt in range(1, iterations + 1):
        raise_if_scan_postprocess_cancelled(parent_operation_id)
        if attempt > 1 and settle_seconds > 0:
            if cancel_event:
                if cancel_event.wait(settle_seconds):
                    raise ScanPostprocessCancelled("Scan post-processing was cancelled.")
            else:
                time.sleep(settle_seconds)
        raise_if_scan_postprocess_cancelled(parent_operation_id)
        docker_source: dict[str, Any] | None = None
        postprocess_repo.update_scan_postprocess_item(
            item_id,
            status="preparing",
            stage="probing_docker_containers",
            message=f"Docker container data probe {attempt} of {iterations}.",
            error=None,
        )
        scan_log(
            logging.INFO,
            "docker_container_probe_started",
                postprocess_run_id=parent_operation_id,
                item_id=item_id,
                asset_id=asset_id,
                attempt=attempt,
            iterations=iterations,
        )
        try:
            docker_source, warning = ports().build_docker_vulnerability_source(
                token=token,
                asset_id=asset_id,
                asset_type="Host",
                pdql_template=DOCKER_VULNERABILITY_PDQL,
                max_items=1,
                sources=[],
                remote_call=lambda operation, _label: operation(client),
            )
            if warning:
                raise RuntimeError(warning)
            successful_query = True
        except ScanPostprocessCancelled:
            raise
        except Exception as exc:
            last_error = exc
            scan_log(
                logging.WARNING,
                "docker_container_probe_failed",
                postprocess_run_id=parent_operation_id,
                item_id=item_id,
                asset_id=asset_id,
                attempt=attempt,
                error=str(exc),
            )
            continue

        docker_ready = bool(
            docker_source
            and (
                docker_source.get("status") == "containers"
                or int(docker_source.get("vulnerabilities_count") or 0) > 0
            )
        )
        if docker_ready:
            return {"status": "ready", "attempts": attempt, "docker_ready": True}

    if not successful_query:
        raise RuntimeError(
            f"Docker container refresh failed after {iterations} iteration(s): {last_error or 'PDQL unavailable'}"
        )
    return {"status": "completed", "attempts": iterations, "docker_ready": False}


def process_scanned_asset_item(*, item: dict[str, Any], auth: AuthConfig, token: str) -> None:
    deps = ports()
    item_id = int(item["id"])
    asset_id = str(item["asset_id"])
    removal_operation_id = item.get("removal_operation_id")
    key = f"scan:{item.get('postprocess_run_id')}:{item_id}"
    card_saved = bool(removal_operation_id) or item.get("status") == "card_saved"
    client = deps.MpVmClient(auth)
    context = {
        "postprocess_run_id": item.get("postprocess_run_id"),
        "item_id": item_id,
        "job_id": item.get("mp_job_id"),
        "target": item.get("target"),
        "asset_id": asset_id,
    }
    scan_log(
        logging.INFO,
        "asset_processing_started",
        **context,
        resumed_removal_operation_id=removal_operation_id,
    )
    try:
        raise_if_scan_postprocess_cancelled(str(item.get("postprocess_run_id") or ""))
        if card_saved and not removal_operation_id:
            removal_operation_id = asset_removal.start(client, token, [asset_id], key, resume_only=True)
        if not removal_operation_id:
            refresh_docker_containers_for_scanned_asset(
                client=client,
                token=token,
                asset_id=asset_id,
                item_id=item_id,
                parent_operation_id=str(item.get("postprocess_run_id") or ""),
            )
            scan_log(logging.INFO, "asset_card_build_starting", **context)
            build_job_id = build_scanned_asset_card(
                item_id=item_id,
                asset_id=asset_id,
                auth=auth,
                token=token,
                parent_operation_id=str(item.get("postprocess_run_id") or ""),
            )
            item = postprocess_repo.update_scan_postprocess_item(
                item_id,
                status="card_saved",
                stage="card_saved",
                build_job_id=build_job_id,
                message="Asset card saved locally.",
                error=None,
            ) or item
            card_saved = True
            raise_if_scan_postprocess_cancelled(str(item.get("postprocess_run_id") or ""))
            scan_log(logging.INFO, "asset_card_saved", **context, build_job_id=build_job_id)
            removal_operation_id = asset_removal.start(client, token, [asset_id], key)
            postprocess_repo.update_scan_postprocess_item(
                item_id,
                status="deleting",
                stage="deleting_in_mpvm",
                removal_operation_id=removal_operation_id,
                message="MP VM asset removal started.",
            )
            scan_log(
                logging.INFO,
                "mpvm_removal_started",
                **context,
                removal_operation_id=removal_operation_id,
            )
        else:
            scan_log(
                logging.INFO,
                "mpvm_removal_resumed",
                **context,
                removal_operation_id=removal_operation_id,
            )
        ok, message, _raw = client.wait_for_asset_removal(
            token,
            str(removal_operation_id),
            timeout_seconds=deps.SCAN_ASSET_REMOVAL_TIMEOUT_SECONDS,
            poll_seconds=deps.SCAN_ASSET_REMOVAL_POLL_SECONDS,
            cancel_event=scan_postprocess_cancel_event(str(item.get("postprocess_run_id") or "")),
        )
        raise_if_scan_postprocess_cancelled(str(item.get("postprocess_run_id") or ""))
        asset_removal.record_result(key, str(removal_operation_id), ok, _raw)
        if not ok:
            postprocess_repo.update_scan_postprocess_item(
                item_id,
                status="removal_failed",
                stage="removal_failed",
                message=message,
                error=message,
                finished_at=codecs.now_utc(),
            )
            scan_log(
                logging.ERROR,
                "mpvm_removal_failed",
                **context,
                removal_operation_id=removal_operation_id,
                message=message,
                raw_response=_raw,
            )
            return
        postprocess_repo.update_scan_postprocess_item(
            item_id,
            status="completed",
            stage="completed",
            message=message,
            error=None,
            finished_at=codecs.now_utc(),
        )
        scan_log(
            logging.INFO,
            "asset_processing_completed",
            **context,
            removal_operation_id=removal_operation_id,
            message=message,
        )
    except ScanPostprocessCancelled:
        postprocess_repo.update_scan_postprocess_item(
            item_id,
            status="cancelled",
            stage="cancelled",
            message="Processing cancelled by operator.",
            finished_at=codecs.now_utc(),
        )
        raise
    except Exception as exc:
        status = "removal_failed" if card_saved else "build_failed"
        postprocess_repo.update_scan_postprocess_item(
            item_id,
            status=status,
            stage=status,
            error=str(exc)[:4000],
            finished_at=codecs.now_utc(),
        )
        SCAN_LOG.exception(
            "[scan-postprocess] asset processing failed status=%s context=%s",
            status,
            json.dumps(context, ensure_ascii=False, default=str),
        )
    finally:
        client.session.close()


def process_scanned_asset_item_with_progress(
    *,
    item: dict[str, Any],
    auth: AuthConfig,
    token: str,
    postprocess_run_id: str,
) -> None:
    process_scanned_asset_item(item=item, auth=auth, token=token)
    postprocess_repo.refresh_scan_postprocess_counts(postprocess_run_id)


def complete_for_removal(stats: Any, asset_id: str, build_job_id: str | None = None) -> bool:
    return (
        isinstance(stats, dict)
        and stats.get("complete") is True
        and stats.get("warnings") == []
        and stats.get("remote_asset_id") == asset_id
        and (build_job_id is None or stats.get("build_job_id") == build_job_id)
    )


def build_scanned_asset_card(
    *,
    item_id: int,
    asset_id: str,
    auth: AuthConfig,
    token: str,
    parent_operation_id: str,
) -> str:
    deps = ports()
    request = {
        "asset_id": asset_id,
        "timeline_timestamp": None,
        "limit_per_collection": 5000,
        "max_items_per_collection": 5000,
        "max_depth": ASSET_CARD_MAX_DEPTH,
        "parent_operation_id": parent_operation_id,
    }
    logged_active_job_id: str | None = None
    while True:
        raise_if_scan_postprocess_cancelled(parent_operation_id)
        active = build_jobs_repo.get_active_asset_card_build_job()
        if active:
            active_job_id = str(active.get("job_id") or "")
            if logged_active_job_id != active_job_id:
                logged_active_job_id = active_job_id
                scan_log(
                    logging.INFO,
                    "asset_card_waiting_for_slot",
                    item_id=item_id,
                    asset_id=asset_id,
                    active_build_job_id=active_job_id,
                    active_asset_id=active.get("asset_id"),
                    active_status=active.get("status"),
                )
            time.sleep(2)
            continue
        build_job_id = str(uuid.uuid4())
        build_trace_id = new_trace_id()
        try:
            job = build_jobs_repo.create_asset_card_build_job(
                build_job_id,
                trace_id=build_trace_id,
                asset_id=asset_id,
                operation="refresh" if cards_repo.asset_card_exists(asset_id) else "create",
                request=request,
            )
            if job is None:
                scan_log(
                    logging.INFO,
                    "asset_card_slot_busy_retry",
                    item_id=item_id,
                    asset_id=asset_id,
                )
                time.sleep(2)
                continue
            scan_log(
                logging.INFO,
                "asset_card_build_job_created",
                item_id=item_id,
                asset_id=asset_id,
                build_job_id=build_job_id,
            )
            break
        except psycopg.errors.UniqueViolation:
            scan_log(
                logging.INFO,
                "asset_card_slot_race_retry",
                item_id=item_id,
                asset_id=asset_id,
            )
            time.sleep(2)
    postprocess_repo.update_scan_postprocess_item(
        item_id,
        status="building",
        stage="building_card",
        build_job_id=build_job_id,
        started_at=codecs.now_utc(),
    )
    cancel_event = deps.register_asset_card_build_job(build_job_id)
    deps.run_asset_card_build_job(
        job_id=build_job_id,
        auth=auth,
        token=token,
        request=request,
        cancel_event=cancel_event,
        trace_id=build_trace_id,
    )
    job = build_jobs_repo.get_asset_card_build_job(build_job_id)
    if not job or job.get("status") != "completed":
        scan_log(
            logging.ERROR,
            "asset_card_build_job_failed",
            item_id=item_id,
            asset_id=asset_id,
            build_job_id=build_job_id,
            build_status=(job or {}).get("status"),
            message=(job or {}).get("message"),
        )
        raise RuntimeError((job or {}).get("message") or "Asset card build did not complete.")
    canonical_asset_id = str(job.get("asset_id") or asset_id)
    saved = cards_repo.get_asset_card_summary(canonical_asset_id)
    if not saved:
        scan_log(
            logging.ERROR,
            "asset_card_missing_after_build",
            item_id=item_id,
            asset_id=asset_id,
            build_job_id=build_job_id,
        )
        raise RuntimeError("Asset card build completed without a saved local card.")
    # A completed legacy job or an older local card cannot authorize deletion.
    if job.get("cancel_requested") or job.get("warning_count") or not all(
        complete_for_removal(stats, asset_id, build_job_id)
        for stats in (job.get("stats"), saved.get("stats"))
    ):
        raise RuntimeError("Не подтверждена полнота текущей карточки. Актив оставлен в MP VM.")
    scan_log(
        logging.INFO,
        "asset_card_build_job_completed",
        item_id=item_id,
        asset_id=canonical_asset_id,
        original_asset_id=asset_id if canonical_asset_id != asset_id else None,
        build_job_id=build_job_id,
    )
    return build_job_id
