from __future__ import annotations

import json
import logging
import re
import threading
import time
from collections.abc import Callable
from concurrent.futures import Future
from typing import TYPE_CHECKING, Any

import requests

from ..core.ports import ServicesScanPostprocessPorts
from ..mpvm.client_base import AuthConfig, MpVmApiError, status_strings
from ..mpvm.common import as_dict
from ..mpvm.docker_vulnerabilities import docker_dynamic_group_from_options
from ..mpvm.scan_results import (
    successful_scan_target_jobs,
)
from ..mpvm.task_status import has_success_status, is_finished, is_host_discovery_profile
from ..mpvm_lanes import WorkloadExecutor as ThreadPoolExecutor
from ..persistence import codecs
from ..repositories.scan_tasks import postprocess as postprocess_repo
from . import scan_lease
from .scan_progress import (
    SCAN_LOG,
    ScanPostprocessCancelled,
    raise_if_scan_postprocess_cancelled,
    scan_log,
    scan_postprocess_cancel_event,
)

if TYPE_CHECKING:
    from ..mpvm.client import MpVmClient


def monitor_successful_scan_jobs(
    *,
    deps: ServicesScanPostprocessPorts,
    resolve_scanned_target_once: Callable[..., Any],
    prepare_docker: Callable[..., str | None],
    process_scanned_asset_item_with_progress: Callable[..., Any],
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
    monitor_started = time.perf_counter()
    scan_deadline = time.monotonic() + timeout_seconds
    resolution_deadline: float | None = None
    latest_run: dict[str, Any] | None = None
    latest_jobs: list[dict[str, Any]] = []
    successful_jobs: list[dict[str, Any]] = []
    pending_targets: dict[str, str | None] = {}
    target_errors: dict[str, str] = {}
    existing_items = postprocess_repo.list_scan_postprocess_items(postprocess_run_id)
    # A saved item's asset_id can be the local archive ID. The immutable
    # item key still identifies the MP VM host when another IP resolves on resume.
    seen_asset_ids = set()
    for item in existing_items:
        if item.get("asset_id"):
            key = str(item.get("item_key") or "")
            remote = key.removeprefix("asset:") if key.startswith("asset:") else ""
            seen_asset_ids.add(remote or str(item["asset_id"]))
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
        # Only a readiness probe can cross the wave boundary. A resumed item
        # may already have a durable removal operation or a rebound identity.
        preparation = None
        if len(asset_futures) >= deps.SCAN_ASSET_PROCESS_WORKERS:
            if (item.get("status") == "queued" and not item.get("build_job_id")
                    and not item.get("removal_operation_id")):
                preparation = executor.submit(prepare_docker, item=item, auth=auth, token=token)
            drain_asset_batch()
        asset_futures.add(
            executor.submit(
                process_scanned_asset_item_with_progress,
                preparation=preparation,
                item=item,
                auth=auth,
                token=token,
                postprocess_run_id=postprocess_run_id,
            )
        )

    with ThreadPoolExecutor(
        max_workers=deps.SCAN_ASSET_PROCESS_WORKERS + 1,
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
                    scan_lease.check()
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
