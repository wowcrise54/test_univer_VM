from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ...core.ports import ApiAutomationsPorts
from ...domain.errors import ServiceError
from ...repositories import operations as operations_repo


@dataclass(frozen=True, slots=True)
class AutomationCommands:
    deps: ApiAutomationsPorts

    def cancel_automation_run(self, run_id: str) -> dict[str, Any]:
        deps = self.deps
        if not deps.AUTOMATION_REPOSITORY.request_cancel(run_id):
            raise ServiceError(status_code=409, detail="Automation run is not active.")
        current = deps.AUTOMATION_REPOSITORY.get_run(run_id)
        for step in (current or {}).get("steps") or []:
            child_id = step.get("child_operation_id")
            child = operations_repo.get_operation(child_id) if child_id else None
            if child and child.get("can_cancel"):
                deps.cancel_operation(child_id)
                break
        return current or {"run_id": run_id, "status": "cancelling"}
