from __future__ import annotations

import logging
import time
import uuid
from typing import Any

import psycopg

from ..api.schemas import ASSET_CARD_MAX_DEPTH
from ..core.ports import ServicesScanPostprocessPorts
from ..diagnostics import new_trace_id
from ..mpvm_client import (
    AuthConfig,
)
from ..persistence import codecs
from ..repositories.asset_cards import build_jobs as build_jobs_repo
from ..repositories.asset_cards import cards as cards_repo
from ..repositories.scan_tasks import postprocess as postprocess_repo
from .scan_progress import (
    raise_if_scan_postprocess_cancelled,
    scan_log,
)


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
    deps: ServicesScanPostprocessPorts,
    item_id: int,
    asset_id: str,
    auth: AuthConfig,
    token: str,
    parent_operation_id: str,
) -> str:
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
