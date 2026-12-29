from __future__ import annotations

import logging
import threading
import time
from contextlib import ExitStack
from typing import Any

from ..contracts import ASSET_CARD_MAX_DEPTH
from ..core.ports import Provider, ServicesAssetCardBuildJobsPorts, provider
from ..diagnostics import (
    diagnostic_context,
    log_event,
    new_trace_id,
    redact,
    set_diagnostic_context,
)
from ..mpvm.asset_metadata import ASSET_CARD_STAGE_PROGRESS
from ..mpvm.client_base import AuthConfig
from ..mpvm.docker_vulnerabilities import validate_docker_vulnerability_pdql
from ..mpvm.endpoints import DOCKER_VULNERABILITY_PDQL
from ..mpvm_lanes import WorkloadExecutor as ThreadPoolExecutor
from ..mpvm_lanes import background_call
from ..repositories.asset_cards import build_jobs as build_jobs_repo
from ..repositories.asset_cards import cards as cards_repo
from ..repositories.asset_cards import guard
from ..repositories.scan_tasks import postprocess as postprocess_repo
from ..services.asset_card_builder import AssetCardBuildCancelled, AssetCardRequestExecutor

ports: Provider[ServicesAssetCardBuildJobsPorts] = provider(ServicesAssetCardBuildJobsPorts)


def register_asset_card_build_job(job_id: str) -> threading.Event:
    return ports().CONTAINER.operation_runner.cancellations.register("asset-card", job_id)


def unregister_asset_card_build_job(job_id: str) -> None:
    ports().CONTAINER.operation_runner.cancellations.remove("asset-card", job_id)


@background_call
def run_asset_card_build_job(
    *,
    job_id: str,
    auth: AuthConfig,
    token: str,
    request: dict[str, Any],
    cancel_event: threading.Event,
    trace_id: str | None = None,
) -> None:
    deps = ports()
    waiting = time.perf_counter()
    acquired = False
    try:
        while not cancel_event.is_set():
            acquired = deps.ASSET_CARD_BUILD_SEMAPHORE.acquire(timeout=0.25)
            if acquired:
                break
        request = {**request, "slot_wait_ms": round(float(request.get("slot_wait_ms", 0)) + (time.perf_counter() - waiting) * 1000, 2)}
        with diagnostic_context(
            trace_id=trace_id or new_trace_id(),
            job_id=job_id,
            asset_id=request.get("asset_id"),
            stage="starting",
        ):
            _run_asset_card_build_job(
                job_id=job_id,
                auth=auth,
                token=token,
                request=request,
                cancel_event=cancel_event,
            )
    finally:
        if acquired:
            deps.ASSET_CARD_BUILD_SEMAPHORE.release()


@background_call
def run_asset_card_build_jobs(
    *,
    jobs: list[dict[str, Any]],
    auth: AuthConfig,
    token: str,
    requests: list[dict[str, Any]],
    cancel_events: dict[str, threading.Event] | None = None,
    trace_id: str | None = None,
) -> None:
    deps = ports()
    if len(jobs) != len(requests):
        raise ValueError("jobs and requests must contain the same number of items")
    events = cancel_events or {
        str(job["job_id"]): deps.register_asset_card_build_job(str(job["job_id"]))
        for job in jobs
    }
    worker_count = min(deps.ASSET_CARD_BUILD_WORKERS, len(jobs))
    with ThreadPoolExecutor(max_workers=worker_count, thread_name_prefix="asset-card-batch") as executor:
        futures = {
            executor.submit(
                deps.run_asset_card_build_job,
                job_id=str(job["job_id"]),
                auth=auth,
                token=token,
                request=request,
                cancel_event=events[str(job["job_id"])],
                trace_id=trace_id,
            ): str(job["job_id"])
            for job, request in zip(jobs, requests, strict=True)
        }
        for future, job_id in futures.items():
            try:
                future.result()
            except Exception:
                deps.log_exception("asset-card-build", "batch.worker.failed", job_id=job_id)


def _run_asset_card_build_job(
    *,
    job_id: str,
    auth: AuthConfig,
    token: str,
    request: dict[str, Any],
    cancel_event: threading.Event,
) -> None:
    deps = ports()
    ownership = ExitStack()
    executor: AssetCardRequestExecutor | None = None
    stage = "starting"
    progress_percent = ASSET_CARD_STAGE_PROGRESS[stage]
    progress_lock = threading.Lock()
    last_progress_write = 0.0
    build_started_at = time.perf_counter()
    stage_started_at = build_started_at

    def write_progress(discovered: int, completed: int, *, force: bool = False, card: dict[str, Any] | None = None) -> None:
        nonlocal last_progress_write
        with progress_lock:
            now = time.monotonic()
            if not force and now - last_progress_write < 1.0:
                return
            last_progress_write = now
            card_stats: Any = card.get("stats") if isinstance(card, dict) else {}
            vulnerability_stats: Any = (
                card.get("vulnerabilities", {}).get("stats", {})
                if isinstance(card, dict) and isinstance(card.get("vulnerabilities"), dict)
                else {}
            )
            build_jobs_repo.update_asset_card_build_job(
                job_id,
                stage=stage,
                progress_percent=progress_percent,
                discovered_requests=discovered,
                completed_requests=completed,
                node_count=int(card_stats.get("nodes") or 0),
                collection_count=int(card_stats.get("collections") or 0),
                finding_count=int(vulnerability_stats.get("findings") or 0),
                warning_count=len(card_stats.get("warnings") or []),
                stats=card_stats if isinstance(card_stats, dict) else {},
            )
            log_event(
                "asset-card-build",
                "build.progress",
                level=logging.DEBUG,
                stage=stage,
                progress_percent=progress_percent,
                discovered_requests=discovered,
                completed_requests=completed,
                node_count=int(card_stats.get("nodes") or 0),
                collection_count=int(card_stats.get("collections") or 0),
                finding_count=int(vulnerability_stats.get("findings") or 0),
            )

    def set_stage(value: str, *, card: dict[str, Any] | None = None) -> None:
        nonlocal stage, progress_percent, stage_started_at
        now = time.perf_counter()
        log_event(
            "asset-card-build",
            "build.stage.completed",
            stage=stage,
            next_stage=value,
            duration_ms=round((now - stage_started_at) * 1000, 2),
        )
        stage = value
        stage_started_at = now
        set_diagnostic_context(stage=value)
        progress_percent = max(progress_percent, ASSET_CARD_STAGE_PROGRESS.get(value, progress_percent))
        discovered = executor.discovered if executor else 0
        completed = executor.completed if executor else 0
        write_progress(discovered, completed, force=True, card=card)
        log_event(
            "asset-card-build",
            "build.stage.started",
            stage=value,
            progress_percent=progress_percent,
        )

    try:
        log_event(
            "asset-card-build",
            "build.started",
            request=redact(request),
            worker_limit=deps.ASSET_CARD_REQUEST_WORKERS,
        )
        started = build_jobs_repo.start_asset_card_build_job(job_id)
        if not started:
            current = build_jobs_repo.get_asset_card_build_job(job_id)
            if current and current.get("cancel_requested"):
                cancel_event.set()
            else:
                return
        if cancel_event.is_set():
            build_jobs_repo.finish_asset_card_build_job(
                job_id,
                status="cancelled",
                stage="cancelled",
                message="Cancelled before start.",
            )
            log_event("asset-card-build", "build.cancelled", reason="cancelled_before_start")
            return

        ownership.enter_context(guard.hold([str(request["asset_id"])]))
        waiting = time.perf_counter()
        try:
            ownership.enter_context(guard.build_slot(cancel_event))
        except guard.SaveCancelled as exc:
            raise AssetCardBuildCancelled("Cancelled while waiting for build slot.") from exc
        slot_wait_ms = round(request.get("slot_wait_ms", 0) + (time.perf_counter() - waiting) * 1000, 2)
        executor = AssetCardRequestExecutor(
            auth=auth,
            token=token,
            workers=deps.ASSET_CARD_REQUEST_WORKERS,
            cancel_event=cancel_event,
            on_progress=lambda discovered, completed: write_progress(discovered, completed),
        )
        set_stage("collecting")
        card = deps.build_asset_card(
            client=None,
            token=token,
            asset_id=str(request["asset_id"]),
            timeline_timestamp=request.get("timeline_timestamp"),
            limit_per_collection=int(request.get("limit_per_collection") or 5000),
            max_items_per_collection=int(request.get("max_items_per_collection") or 5000),
            max_depth=int(ASSET_CARD_MAX_DEPTH if request.get("max_depth") is None else request["max_depth"]),
            docker_vulnerability_pdql=validate_docker_vulnerability_pdql(
                str(request.get("docker_vulnerability_pdql") or DOCKER_VULNERABILITY_PDQL)
            ),
            request_executor=executor,
            stage_callback=set_stage,
        )
        if cancel_event.is_set():
            raise AssetCardBuildCancelled("Cancelled before saving.")
        stats = card.setdefault("stats", {})
        stats["build_job_id"] = job_id
        stats["slot_wait_ms"] = slot_wait_ms
        set_stage("saving", card=card)
        try:
            saved = cards_repo.upsert_asset_card(card, cancel_event=cancel_event)
        except guard.SaveCancelled as exc:
            raise AssetCardBuildCancelled("Cancelled while saving.") from exc
        if not saved:
            if stats.get("complete") is False:
                raise RuntimeError("Неполная сборка. Сохранена прежняя карточка, удаление из MP VM запрещено.")
            raise RuntimeError("Asset card could not be saved.")
        canonical_asset_id = str(saved["asset_id"])
        if canonical_asset_id != str(request["asset_id"]) and request.get("parent_operation_id"):
            postprocess_repo.rebind_scan_postprocess_asset(job_id, canonical_asset_id)
        if stats.get("complete") is False:
            raise RuntimeError("Сохранена неполная карточка. Удаление из MP VM запрещено.")
        deps.CONTAINER.services.remediation.reconcile_asset(canonical_asset_id)
        set_stage("completed", card=card)
        build_jobs_repo.finish_asset_card_build_job(
            job_id,
            status="completed",
            stage="completed",
            message="Asset card build completed.",
            stats=card.get("stats") if isinstance(card.get("stats"), dict) else {},
        )
        if not request.get("parent_operation_id"):
            deps.capture_vulnerability_snapshot("asset_card_build", job_id)
        log_event(
            "asset-card-build",
            "build.completed",
            duration_ms=round((time.perf_counter() - build_started_at) * 1000, 2),
            stats=card.get("stats"),
        )
    except AssetCardBuildCancelled as exc:
        build_jobs_repo.finish_asset_card_build_job(
            job_id,
            status="cancelled",
            stage="cancelled",
            message=str(exc),
        )
        log_event(
            "asset-card-build",
            "build.cancelled",
            level=logging.WARNING,
            reason=str(exc),
            duration_ms=round((time.perf_counter() - build_started_at) * 1000, 2),
        )
    except Exception as exc:
        build_jobs_repo.finish_asset_card_build_job(
            job_id,
            status="failed",
            stage="failed",
            message=f"Asset card build failed: {exc}"[:2000],
        )
        deps.log_exception(
            "asset-card-build",
            "build.failed",
            duration_ms=round((time.perf_counter() - build_started_at) * 1000, 2),
        )
    finally:
        try:
            if executor:
                executor.close()
        finally:
            try:
                ownership.close()
            finally:
                unregister_asset_card_build_job(job_id)
