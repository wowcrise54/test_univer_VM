from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ...contracts import VulnerabilityPassportQueryRequest
from ...core.ports import ApiPassportsPorts
from ...core.tasks import TaskSink
from ...domain.errors import ServiceError
from ...repositories import passport_refresh
from ...repositories.passports import detail_jobs as detail_jobs_repo
from ...services.vulnerability_passport_jobs import _execute_vulnerability_passport_query


@dataclass(frozen=True, slots=True)
class PassportCommands:
    deps: ApiPassportsPorts

    def query_vulnerability_passports(
        self,
        payload: VulnerabilityPassportQueryRequest,
        background_tasks: TaskSink,
    ) -> dict[str, Any]:
        return _execute_vulnerability_passport_query(payload, background_tasks)

    def cancel_vulnerability_passport_refresh_job(self, operation_id: str) -> dict[str, Any]:
        job = passport_refresh.get(operation_id)
        if not job:
            raise ServiceError(status_code=404, detail="Passport refresh job not found.")
        self.deps.CONTAINER.operation_runner.cancellations.cancel("passport-refresh", operation_id)
        return passport_refresh.request_cancel(operation_id) or job

    def cancel_vulnerability_passport_detail_job(self, job_id: str) -> dict[str, Any]:
        current = detail_jobs_repo.get_vulnerability_passport_detail_job(job_id)
        if not current:
            raise ServiceError(status_code=404, detail="Vulnerability passport detail job not found.")
        if current["status"] not in {"queued", "running", "cancelling"}:
            return current
        job = detail_jobs_repo.request_vulnerability_passport_detail_job_cancel(job_id) or current
        self.deps.CONTAINER.operation_runner.cancellations.cancel("passport-detail", job_id)
        return job
