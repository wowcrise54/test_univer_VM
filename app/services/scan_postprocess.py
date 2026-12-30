from __future__ import annotations

import logging
import threading
import uuid
from concurrent.futures import Future
from typing import TYPE_CHECKING, Any

import psycopg
import requests

from ..core import get_settings
from ..core.ports import Provider, ServicesScanPostprocessPorts, provider
from ..domain.errors import NotFound, QueueFull, ServiceError
from ..mpvm.client_base import AuthConfig, MpVmApiError
from ..mpvm.common import as_dict
from ..mpvm_identity import current as current_principal
from ..persistence import codecs
from ..repositories.asset_cards import build_jobs as build_jobs_repo
from ..repositories.personal_sessions import pause_scan
from ..repositories.scan_tasks import evidence as evidence_repo
from ..repositories.scan_tasks import postprocess as postprocess_repo
from ..repositories.scan_tasks import tasks as tasks_repo
from . import scan_asset_processing, scan_card_persistence, scan_lease, scan_monitoring, scan_targets
from .execution_mode import external, owns
from .personal_sessions import ReconnectRequired
from .scan_card_persistence import complete_for_removal as complete_for_removal
from .scan_cleanup import (
    cleanup_auto_created_refresh_task,
    finalize_asset_card_refresh,
)
from .scan_cleanup import (
    update_refresh_task_cleanup_message as update_refresh_task_cleanup_message,
)
from .scan_progress import (
    SCAN_LOG,
    SCAN_POSTPROCESS_CANCEL_EVENTS,
    SCAN_POSTPROCESS_FUTURES,
    SCAN_POSTPROCESS_FUTURES_LOCK,
    ScanPostprocessCancelled,
    raise_if_scan_postprocess_cancelled,
    scan_log,
)
from .scan_progress import (
    scan_postprocess_cancel_event as scan_postprocess_cancel_event,
)
from .stale_scan_assets import cleanup_stale_scan_assets

if TYPE_CHECKING:
    from ..mpvm.client import MpVmClient

ports: Provider[ServicesScanPostprocessPorts] = provider(ServicesScanPostprocessPorts)


_DEFAULT_DOCKER_GROUP_ITERATIONS = min(10, get_settings().docker_dynamic_group_iterations)
_DEFAULT_DOCKER_GROUP_SETTLE_SECONDS = min(300, get_settings().docker_dynamic_group_settle_seconds)
_DEFAULT_DOCKER_GROUP_TIMEOUT_SECONDS = min(900, get_settings().docker_dynamic_group_timeout_seconds)
_DEFAULT_DOCKER_GROUP_POLL_SECONDS = min(60, get_settings().docker_dynamic_group_poll_seconds)


def cancel_scan_postprocess_run(run_id: str) -> dict[str, Any]:
    deps = ports()
    run = postprocess_repo.request_scan_postprocess_cancel(run_id)
    if not run:
        current = postprocess_repo.get_scan_postprocess_run(run_id)
        if current:
            return current
        raise NotFound("Scan post-processing run not found.")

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
    except (ServiceError, MpVmApiError, requests.RequestException):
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
        runner = ports().CONTAINER.operation_runner
        submit = runner.try_submit if external() else runner.submit
        try:
            future = submit(
                "scan-postprocess", run_scan_postprocess, run_id=run_id, auth=auth, token=token,
            )
        except QueueFull:
            future = None
        if future is None:
            SCAN_POSTPROCESS_CANCEL_EVENTS.pop(run_id, None)
            return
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
        runs = postprocess_repo.list_resumable_scan_postprocess_runs(
            limit=deps.CONTAINER.operation_runner.available("scan-postprocess")
        ) if external() else postprocess_repo.list_resumable_scan_postprocess_runs()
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
    with scan_lease.hold(run_id, worker_id, SCAN_POSTPROCESS_CANCEL_EVENTS[run_id]):
        _process_claimed(run_id, auth, token, claimed, worker_id)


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
        raise_if_scan_postprocess_cancelled(run_id)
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
            scan_lease.stop_heartbeat()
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
        scan_lease.stop_heartbeat()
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
    except (scan_lease.Interrupted, postprocess_repo.OwnershipLost):
        paused = True
        scan_lease.stop_heartbeat()
        postprocess_repo.checkpoint(run_id, worker_id)
        return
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
        scan_lease.stop_heartbeat()
        postprocess_repo.finish_scan_postprocess_run(
            run_id,
            status="cancelled",
            stage="cancelled",
            message=f"Scan post-processing cancelled.{cleanup_text}",
        )
        scan_log(logging.INFO, "run_cancelled", postprocess_run_id=run_id, task_id=task_id)
    except ReconnectRequired:
        paused = True
        scan_lease.stop_heartbeat()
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
        scan_lease.stop_heartbeat()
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
    return scan_monitoring.monitor_successful_scan_jobs(
        deps=ports(),
        resolve_scanned_target_once=resolve_scanned_target_once,
        prepare_docker=_prepare_docker,
        process_scanned_asset_item_with_progress=process_scanned_asset_item_with_progress,
        client=client,
        auth=auth,
        token=token,
        task_id=task_id,
        started_from=started_from,
        timeout_seconds=timeout_seconds,
        poll_seconds=poll_seconds,
        postprocess_run_id=postprocess_run_id,
        require_clean_jobs=require_clean_jobs,
        docker_group_options=docker_group_options,
    )


def resolve_scanned_target_once(
    *,
    client: MpVmClient,
    token: str,
    target: str,
    mp_job_id: str | None,
    run_started_at: str,
) -> tuple[list[dict[str, Any]], str]:
    return scan_targets.resolve_scanned_target_once(
        deps=ports(),
        client=client,
        token=token,
        target=target,
        mp_job_id=mp_job_id,
        run_started_at=run_started_at,
    )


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
    return scan_targets.refresh_docker_containers_for_scanned_asset(
        deps=ports(),
        client=client,
        token=token,
        asset_id=asset_id,
        item_id=item_id,
        parent_operation_id=parent_operation_id,
        iterations=iterations,
        settle_seconds=settle_seconds,
        timeout_seconds=timeout_seconds,
        poll_seconds=poll_seconds,
    )


def _prepare_docker(*, item: dict[str, Any], auth: AuthConfig, token: str) -> str | None:
    from ..repositories.asset_cards import guard

    asset_id = str(item["asset_id"])
    try:
        with guard.hold([asset_id]):
            client = ports().MpVmClient(auth)
            try:
                refresh_docker_containers_for_scanned_asset(
                    client=client, token=token, asset_id=asset_id, item_id=int(item["id"]),
                    parent_operation_id=str(item["postprocess_run_id"]),
                )
                return asset_id
            finally:
                client.session.close()
    except guard.AssetBusy:
        # Retry in the normal processing slot after the previous wave releases its locks.
        return None


def process_scanned_asset_item(
    *, item: dict[str, Any], auth: AuthConfig, token: str, preparation: Future[str | None] | None = None,
) -> None:
    return scan_asset_processing.process_scanned_asset_item(
        deps=ports(),
        preparation=preparation,
        refresh_docker_containers_for_scanned_asset=refresh_docker_containers_for_scanned_asset,
        build_scanned_asset_card=build_scanned_asset_card,
        item=item,
        auth=auth,
        token=token,
    )


def build_scanned_asset_card(
    *,
    item_id: int,
    asset_id: str,
    auth: AuthConfig,
    token: str,
    parent_operation_id: str,
) -> str:
    return scan_card_persistence.build_scanned_asset_card(
        deps=ports(),
        item_id=item_id,
        asset_id=asset_id,
        auth=auth,
        token=token,
        parent_operation_id=parent_operation_id,
    )


def process_scanned_asset_item_with_progress(
    *,
    item: dict[str, Any],
    auth: AuthConfig,
    token: str,
    postprocess_run_id: str,
    preparation: Future[str | None] | None = None,
) -> None:
    process_scanned_asset_item(item=item, auth=auth, token=token, preparation=preparation)
    postprocess_repo.refresh_scan_postprocess_counts(postprocess_run_id)
