from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import psycopg
import requests

from ...contracts import StartScannerTaskRequest
from ...core.ports import ApiScannerTasksPorts
from ...core.tasks import TaskSink
from ...mpvm.client_base import MpVmApiError
from ...mpvm.common import request_error
from ...services.execution_mode import forward, invoke
from ...services.scanner_task_launch import _start_scanner_task_request, run_false_targets_precheck


@dataclass(frozen=True, slots=True)
class ScanCommands:
    deps: ApiScannerTasksPorts

    def start_scanner_task(
        self,
        task_id: str,
        background_tasks: TaskSink,
        payload: StartScannerTaskRequest | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        deps = self.deps
        clean_idempotency_key = idempotency_key if isinstance(idempotency_key, str) else None
        result = _start_scanner_task_request(
            task_id, payload or StartScannerTaskRequest(), clean_idempotency_key, background_tasks=background_tasks,
        )
        operation_id = result.get("operation_id") or result.get("postprocess_run_id")
        if operation_id:
            try:
                workflow = deps.CONTAINER.services.vm_workflows.track_scan(
                    task_id=task_id, operation_id=str(operation_id), options=(payload or StartScannerTaskRequest()).model_dump(),
                    actor=None, idempotency_key=clean_idempotency_key,
                )
                result["workflow_id"] = workflow["workflow_id"]
                result["workflow"] = workflow
            except psycopg.Error:
                deps.log_exception("vm-workflow", "legacy_scan.workflow_tracking_failed", operation_id=operation_id)
        return result

    def retry_false_precheck(
        self,
        task_id: str,
        payload: StartScannerTaskRequest | None = None,
    ) -> dict[str, Any]:
        if forward():
            return invoke("retry", payload or StartScannerTaskRequest(), task_id)
        client, token = self.deps.require_mpvm()
        try:
            return run_false_targets_precheck(
                client=client,
                token=token,
                source_precheck_task_id=task_id,
                options=payload or StartScannerTaskRequest(),
            )
        except (MpVmApiError, requests.RequestException) as exc:
            raise request_error(exc) from exc
