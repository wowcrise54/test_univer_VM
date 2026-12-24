from __future__ import annotations

import logging
import time
from typing import TYPE_CHECKING, Any

from ..core.ports import ServicesScanPostprocessPorts
from ..mpvm.scan_results import (
    normalize_scanned_asset_record,
    scanned_asset_record_is_current,
)
from ..mpvm_client import (
    DOCKER_VULNERABILITY_PDQL,
)
from ..repositories.scan_tasks import postprocess as postprocess_repo
from . import scan_lease
from .scan_progress import (
    ScanPostprocessCancelled,
    raise_if_scan_postprocess_cancelled,
    scan_log,
    scan_postprocess_cancel_event,
)

if TYPE_CHECKING:
    from ..mpvm_client import MpVmClient


def resolve_scanned_target_once(
    *,
    deps: ServicesScanPostprocessPorts,
    client: MpVmClient,
    token: str,
    target: str,
    mp_job_id: str | None,
    run_started_at: str,
) -> tuple[list[dict[str, Any]], str]:
    records = deps.query_scanned_asset_records(client, token, target)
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
    deps: ServicesScanPostprocessPorts,
    client: MpVmClient,
    token: str,
    asset_id: str,
    item_id: int,
    parent_operation_id: str,
    iterations: int,
    settle_seconds: float,
    timeout_seconds: float,
    poll_seconds: float,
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
                    scan_lease.check()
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
            docker_source, warning = deps.build_docker_vulnerability_source(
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
        except (ScanPostprocessCancelled, scan_lease.Interrupted, postprocess_repo.OwnershipLost):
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
