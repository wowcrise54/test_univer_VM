from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

import psycopg
import requests

from ..mpvm_client import (
    MpVmApiError,
)
from ..repositories.asset_cards import cards as cards_repo
from ..repositories.scan_tasks import postprocess as postprocess_repo
from ..repositories.scan_tasks import tasks as tasks_repo
from .scan_progress import (
    SCAN_LOG,
    scan_log,
)

if TYPE_CHECKING:
    from ..mpvm_client import MpVmClient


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
