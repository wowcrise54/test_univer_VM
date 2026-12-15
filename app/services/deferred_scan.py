"""Queue manual starts only if the execution socket never connected."""
import hashlib
import json
from typing import Any

from fastapi import HTTPException
from pydantic import BaseModel

from ..mpvm_identity import current
from ..repositories.execution import may_execute
from ..repositories.operations import get_operation_by_idempotency_key
from ..repositories.scan_tasks.tasks import get_scan_task
from ..repositories.vm_workflows import VmWorkflowRepository
from .personal_sessions import ReconnectRequired


def configuration_stamp(task_id: str) -> str:
    payload = (get_scan_task(task_id) or {}).get("payload")
    if not payload:
        raise HTTPException(409, "Сначала сохраните задачу сканирования.")
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()


def queued_scan(task_id: str, payload: BaseModel, key: str | None, *, create: bool) -> dict[str, Any] | None:
    owner = current.get()
    if not owner or not owner.binding:
        raise ReconnectRequired()
    repository = VmWorkflowRepository()
    scoped = "deferred:" + hashlib.sha256(f"{owner.binding}:{key}".encode()).hexdigest() if key else None
    workflow = repository.by_idempotency_key(scoped) if scoped else None
    options = payload.model_dump(mode="json")
    replay = bool(workflow)
    if workflow:
        saved = workflow["request"]
        if saved.get("task_id") != task_id or saved.get("options") != options:
            raise HTTPException(409, "С этим ключом уже зарегистрирован другой запрос.")
    elif not create:
        return None
    else:
        if key and get_operation_by_idempotency_key(key):
            raise HTTPException(409, "Запуск уже зарегистрирован. Проверьте состояние операции.")
        request = {"task_id": task_id, "options": options, "deferred_config": configuration_stamp(task_id)}
        try:
            workflow, replay = repository.create(
                kind="scan", request=request, requested_by=str(owner.user_id), idempotency_key=scoped,
            )
        except ValueError as exc:
            raise HTTPException(409, "Конфликт параметров отложенного запуска.") from exc
    return {"status": workflow["status"], "workflow_id": workflow["workflow_id"],
            "workflow": workflow, "idempotent_replay": replay}


def validate_deferred(request: dict[str, Any]) -> None:
    owner = current.get()
    if not owner or not owner.binding or not may_execute(owner.user_id, owner.binding, "tasks.execute"):
        raise PermissionError("Право запуска или подключение MP VM больше не действует.")
    if request["deferred_config"] != configuration_stamp(request["task_id"]):
        raise ValueError("Конфигурация задачи изменилась после постановки в очередь. Требуется новый запуск.")
