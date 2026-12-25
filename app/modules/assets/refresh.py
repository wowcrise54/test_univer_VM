from __future__ import annotations

import ipaddress
import logging
import uuid
from dataclasses import dataclass
from typing import Any

import requests

from ...contracts import AssetCardRefreshScanRequest
from ...core.ports import ApiAssetCardsPorts
from ...core.tasks import TaskSink
from ...domain.errors import ServiceError
from ...mpvm.client_base import MpVmApiError
from ...mpvm.common import request_error
from ...mpvm.docker_vulnerabilities import docker_scan_group_name
from ...mpvm_identity import binding
from ...repositories import operations as operations_repo
from ...repositories.asset_cards import build_jobs as build_jobs_repo
from ...repositories.asset_cards import cards as cards_repo
from ...repositories.scan_tasks import postprocess as postprocess_repo
from ...repositories.scan_tasks import tasks as tasks_repo
from ...repositories.scan_tasks.postprocess import release_launch
from ...services.asset_card_refresh import (
    build_asset_refresh_task_payload,
    bulk_admission,
    run_asset_card_bulk_refresh_operation,
)
from ...services.execution_mode import external, forward, invoke
from ...services.scan_postprocess import SCAN_LOG, scan_log
from .contracts import AssetCardBulkRefreshRequest


@dataclass(frozen=True, slots=True)
class AssetRefresh:
    deps: ApiAssetCardsPorts

    def refresh_asset_cards_bulk(
        self,
        payload: AssetCardBulkRefreshRequest,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Queue bounded parallel refresh scans for all saved cards or only stale cards."""
        deps = self.deps
        clean_key = idempotency_key if isinstance(idempotency_key, str) else None
        replay = operations_repo.get_operation_by_idempotency_key(clean_key)
        if replay:
            if replay.get("kind") != "asset_card_bulk_refresh":
                raise ServiceError(
                    status_code=409,
                    detail={
                        "code": "IDEMPOTENCY_KEY_CONFLICT",
                        "message": "Idempotency key belongs to another operation.",
                        "component": "operations",
                    },
                )
            return {"operation_id": replay["operation_id"], "operation": replay, "idempotent_replay": True}

        request = payload.model_dump()
        template = deps.resolve_asset_card_refresh_template("", payload.template_task_id)
        request["template_task_id"] = template["mp_task_id"]
        operation_id = str(uuid.uuid4())
        label = "Все карточки активов" if payload.selection == "all" else "Карточки старше порога свежести"
        if external():
            deps.require_mpvm()
        with bulk_admission(deps.CONTAINER.operation_runner):
            operation = operations_repo.register_operation(
                operation_id,
                execution_identity=binding() if external() else None,
                kind="asset_card_bulk_refresh",
                source_id=operation_id,
                status="queued",
                stage="queued",
                progress_percent=0,
                subject_type="asset_cards",
                subject_label=label,
                message="Массовое обновление карточек поставлено в очередь.",
                request=request,
                idempotency_key=clean_key,
            )
            if external():
                return {"operation_id": operation_id, "operation": operation}
            cancel_event = deps.CONTAINER.operation_runner.cancellations.register("asset-card-bulk-refresh", operation_id)
            future = deps.CONTAINER.operation_runner.submit(
                "asset-card-bulk-refresh",
                run_asset_card_bulk_refresh_operation,
                operation_id=operation_id,
                config=request,
                cancel_event=cancel_event,
            )
            future.add_done_callback(
                lambda _future: deps.CONTAINER.operation_runner.cancellations.remove("asset-card-bulk-refresh", operation_id)
            )
            return {"operation_id": operation_id, "operation": operation}

    def refresh_asset_card_by_scan(
        self,
        asset_id: str,
        payload: AssetCardRefreshScanRequest,
        background_tasks: TaskSink,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Create and start a one-IP scanner task, then refresh the local card through normal post-processing."""
        deps = self.deps
        clean_key = idempotency_key if isinstance(idempotency_key, str) else None
        if forward():
            return invoke("refresh", payload, asset_id, clean_key)
        replay = operations_repo.get_operation_by_idempotency_key(clean_key)
        if replay and replay.get("kind") == "scan_postprocess":
            run = postprocess_repo.get_scan_postprocess_run(replay["source_id"], include_items=True)
            return {
                "status": "started",
                "task_id": run.get("mp_task_id") if run else None,
                "postprocess_run_id": replay["source_id"],
                "postprocess": run,
                "operation": replay,
                "idempotent_replay": True,
            }

        card = cards_repo.get_asset_card(asset_id)
        if not card:
            raise ServiceError(status_code=404, detail="Asset card not found in local DB.")
        ip_text = str(card.get("ip_address") or "").strip()
        try:
            target_ip = str(ipaddress.ip_address(ip_text))
        except ValueError as exc:
            raise ServiceError(
                status_code=409,
                detail={
                    "code": "ASSET_CARD_IP_REQUIRED",
                    "message": "The saved asset card does not contain one valid IP address for a refresh scan.",
                },
            ) from exc

        active = build_jobs_repo.get_active_asset_card_refresh(asset_id)
        if active:
            raise ServiceError(
                status_code=409,
                detail={"code": "ASSET_CARD_REFRESH_ACTIVE", "message": "This asset card is already being refreshed.", "postprocess": active},
            )

        template = deps.resolve_asset_card_refresh_template(asset_id, payload.template_task_id)

        client, token = deps.require_mpvm()
        task_payload = build_asset_refresh_task_payload(
            template["payload"],
            asset_id=asset_id,
            target_ip=target_ip,
            display_name=str(card.get("display_name") or card.get("hostname") or target_ip),
        )
        postprocess_run_id = str(uuid.uuid4())
        options = payload.start_options.model_dump()
        options.update(
            {
                "refresh_asset_id": asset_id,
                "refresh_asset_label": str(card.get("display_name") or card.get("hostname") or target_ip),
                "refresh_target_ip": target_ip,
                "refresh_template_task_id": template.get("mp_task_id"),
                "auto_created_refresh_task": True,
            }
        )
        if deps.DOCKER_DYNAMIC_GROUP_ITERATIONS > 0:
            options["docker_dynamic_group"] = {
                "name": docker_scan_group_name(postprocess_run_id),
                "state": "planned",
            }
        postprocess_holder: dict[str, dict[str, Any]] = {}
        refresh_task_id: str | None = None

        def ensure_refresh_postprocess_run(started_from: str) -> dict[str, Any]:
            if not refresh_task_id:
                raise RuntimeError("Refresh scanner task id is unavailable.")
            if "run" not in postprocess_holder:
                postprocess_holder["run"] = postprocess_repo.create_scan_postprocess_run(
                    postprocess_run_id,
                    mp_task_id=refresh_task_id,
                    started_from=started_from,
                    options=options,
                    **({"launching": True} if external() else {}),
                    idempotency_key=clean_key,
                )
            return postprocess_holder["run"]

        try:
            refresh_task_id = client.create_scanner_task(token, task_payload)
            tasks_repo.record_scan_task(
                mp_task_id=refresh_task_id,
                payload=task_payload,
                status="asset_refresh_created",
                remote_response={"id": refresh_task_id, "template_task_id": template.get("mp_task_id"), "refresh_asset_id": asset_id},
            )
            start_result = deps.start_scanner_task_impl(
                client=client,
                token=token,
                task_id=refresh_task_id,
                options=payload.start_options,
                docker_group_run_id=postprocess_run_id,
                before_remote_start=ensure_refresh_postprocess_run,
            )
        except Exception as exc:
            if "run" in postprocess_holder:
                try:
                    deps.finish_provisional_scan_start_failure(
                        run_id=postprocess_run_id,
                        auth=client.auth,
                        token=token,
                        error=exc,
                    )
                except Exception:
                    SCAN_LOG.exception(
                        "[scan-postprocess] failed to finalize provisional refresh scanner start "
                        "postprocess_run_id=%s task_id=%s",
                        postprocess_run_id,
                        refresh_task_id,
                    )
            if isinstance(exc, MpVmApiError | requests.RequestException):
                raise request_error(exc) from exc
            raise

        if start_result.get("status") != "started":
            return {
                **start_result,
                "task_id": refresh_task_id,
                "template_task_id": template.get("mp_task_id"),
                "refresh_asset_id": asset_id,
                "target_ip": target_ip,
            }

        created_before_start = "run" in postprocess_holder
        docker_group = start_result.get("docker_dynamic_group")
        if not created_before_start and isinstance(docker_group, dict):
            options["docker_dynamic_group"] = docker_group
        postprocess = ensure_refresh_postprocess_run(str(start_result["started_from"]))
        if created_before_start:
            postprocess = postprocess_repo.get_scan_postprocess_run(postprocess_run_id) or postprocess
        if external():
            release_launch(postprocess_run_id)
        else:
            background_tasks.add_task(deps.schedule_scan_postprocess, postprocess_run_id, client.auth, token)
        scan_log(
            logging.INFO,
            "asset_refresh_scan_started",
            postprocess_run_id=postprocess_run_id,
            task_id=refresh_task_id,
            template_task_id=template.get("mp_task_id"),
            refresh_asset_id=asset_id,
            target=target_ip,
        )
        return {
            **start_result,
            "task_id": refresh_task_id,
            "template_task_id": template.get("mp_task_id"),
            "refresh_asset_id": asset_id,
            "target_ip": target_ip,
            "postprocess_run_id": postprocess_run_id,
            "postprocess": postprocess,
            "operation_id": postprocess_run_id,
        }
