from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ...contracts import VulnerabilityPassportQueryRequest
from ...core.ports import ApiOperationsPorts
from ...core.tasks import TaskSink
from ...domain.errors import ServiceError
from ...mpvm.common import as_dict
from ...repositories import operations as operations_repo
from ..assets.contracts import AssetCardBuildJobRequest


@dataclass(frozen=True, slots=True)
class OperationCommands:
    deps: ApiOperationsPorts

    def cancel_operation(self, operation_id: str) -> dict[str, Any]:
        # The normalized registry is a read model. Refresh it before deciding whether
        # the source job is still cancellable and again after requesting cancellation.
        deps = self.deps
        operation = operations_repo.get_operation(operation_id, sync_sources=True)
        if not operation:
            raise ServiceError(status_code=404, detail={"code": "OPERATION_NOT_FOUND", "message": "Operation not found.", "component": "operations"})
        if not operation["can_cancel"]:
            return operation
        if operation["kind"] == "asset_card_build":
            deps.cancel_asset_card_build_job(operation["source_id"])
        elif operation["kind"] == "asset_card_bulk_refresh":
            deps.CONTAINER.operation_runner.cancellations.cancel("asset-card-bulk-refresh", operation["source_id"])
            result = as_dict(operation.get("result"))
            child_ids = {
                str(child_id).strip()
                for child_id in result.get("child_operation_ids") or []
                if str(child_id).strip()
            }
            current_child_id = str(result.get("current_child_operation_id") or "").strip()
            if current_child_id:
                child_ids.add(current_child_id)
            for child_id in child_ids:
                child = operations_repo.get_operation(child_id)
                if child and child.get("can_cancel"):
                    deps.cancel_operation(child_id)
            operations_repo.register_operation(
                operation_id,
                kind="asset_card_bulk_refresh",
                source_id=operation["source_id"],
                status="cancelling",
                stage="cancelling",
                progress_percent=operation.get("progress_percent") or 0,
                message="Остановка массового обновления карточек запрошена.",
            )
        elif operation["kind"] == "passport_detail_sync":
            deps.cancel_vulnerability_passport_detail_job(operation["source_id"])
        elif operation["kind"] == "passport_catalog_refresh":
            deps.cancel_vulnerability_passport_refresh_job(operation["source_id"])
        elif operation["kind"] == "scan_postprocess":
            deps.cancel_scan_postprocess_run(operation["source_id"])
        elif operation["kind"] == "automation_run":
            deps.cancel_automation_run(operation["source_id"])
        return operations_repo.get_operation(operation_id, sync_sources=True) or operation

    def retry_operation(
        self,
        operation_id: str,
        background_tasks: TaskSink,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        deps = self.deps
        clean_key = idempotency_key if isinstance(idempotency_key, str) else None
        replay = operations_repo.get_operation_by_idempotency_key(clean_key)
        if replay:
            return {"operation": replay, "idempotent_replay": True}
        operation = operations_repo.get_operation(operation_id)
        if not operation:
            raise ServiceError(status_code=404, detail={"code": "OPERATION_NOT_FOUND", "message": "Operation not found.", "component": "operations"})
        if not operation["can_retry"]:
            raise ServiceError(
                status_code=409,
                detail={"code": "OPERATION_NOT_RETRYABLE", "message": "Operation cannot be retried safely.", "component": "operations"},
            )
        request_data = as_dict(operation.get("request"))
        if operation["kind"] == "asset_card_build":
            result = deps.create_asset_card_build_job(AssetCardBuildJobRequest(**request_data), background_tasks)
            new_id = result["job"]["job_id"]
        elif operation["kind"] == "passport_detail_sync":
            if not request_data.get("pdql"):
                raise ServiceError(
                    status_code=409,
                    detail={"code": "RETRY_CONTEXT_MISSING", "message": "Original passport query is unavailable.", "component": "operations"},
                )
            result = deps.query_vulnerability_passports(VulnerabilityPassportQueryRequest(**request_data), background_tasks)
            detail_job = result.get("detail_job") or {}
            new_id = detail_job.get("job_id")
            if not new_id:
                raise ServiceError(status_code=409, detail={"code": "RETRY_NOT_REQUIRED", "message": "No passport details require refresh.", "component": "operations"})
        elif operation["kind"] == "automation_run":
            source = deps.AUTOMATION_REPOSITORY.get_run(operation["source_id"], include_steps=False)
            if not source:
                raise ServiceError(status_code=409, detail={"code": "RETRY_CONTEXT_MISSING", "message": "Original automation run is unavailable.", "component": "operations"})
            retried_run = deps.get_automation_service().start_run(source["runbook_id"], trigger_type="retry", idempotency_key=clean_key)
            new_id = retried_run["run_id"]
        else:
            raise ServiceError(status_code=409, detail={"code": "OPERATION_NOT_RETRYABLE", "message": "Operation cannot be retried safely.", "component": "operations"})
        operations_repo.sync_operations_from_sources()
        retried = operations_repo.set_operation_retry(new_id, operation_id, clean_key) or operations_repo.get_operation(new_id)
        return {"operation": retried, "retry_of": operation_id}
