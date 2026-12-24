from __future__ import annotations

import json
import logging
from collections.abc import Callable
from typing import Any

from ..core.ports import ServicesScanPostprocessPorts
from ..mpvm_client import (
    AuthConfig,
)
from ..persistence import codecs
from ..repositories.scan_tasks import postprocess as postprocess_repo
from . import asset_removal, scan_lease
from .scan_progress import (
    SCAN_LOG,
    ScanPostprocessCancelled,
    raise_if_scan_postprocess_cancelled,
    scan_log,
    scan_postprocess_cancel_event,
)


def process_scanned_asset_item(
    *,
    deps: ServicesScanPostprocessPorts,
    refresh_docker_containers_for_scanned_asset: Callable[..., Any],
    build_scanned_asset_card: Callable[..., Any],
    item: dict[str, Any],
    auth: AuthConfig,
    token: str,
) -> None:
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
        asset_removal.record_result(key, str(removal_operation_id), ok, _raw)
        raise_if_scan_postprocess_cancelled(str(item.get("postprocess_run_id") or ""))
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
    except (scan_lease.Interrupted, postprocess_repo.OwnershipLost):
        raise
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
