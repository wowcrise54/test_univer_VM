from __future__ import annotations

import time
from typing import Any

import requests

from ..diagnostics import log_event
from .client_base import (
    ClientBase,
    MpVmApiError,
    compact_json_summary,
    dedupe_keep_order,
    ensure_items,
    ensure_list,
    format_limited_list,
    status_strings,
)
from .endpoints import (
    CONNECTION_CHECK_PAYLOAD,
    CREDENTIALS_PATH,
    SCANNER_JOB_ERRORS_PATH,
    SCANNER_PROFILES_PATH,
    SCANNER_RUN_JOBS_PATH,
    SCANNER_TASK_CONNECTION_CHECK_START_PATH,
    SCANNER_TASK_RUNS_PATH,
    SCANNER_TASK_START_PATH,
    SCANNER_TASK_STOP_PATH,
    SCANNER_TASK_VALIDATION_PATH,
    SCANNER_TASKS_CREATE_PATH,
    SCANNER_TASKS_DELETE_V3_PATH,
    SCANNER_TASKS_LIST_V4_PATH,
    SCANNER_TASKS_UPDATE_PATH,
    SCOPES_PATH,
)
from .task_status import (
    _connection_check_rejection_counts,
    extract_successful_connection_targets,
    has_blocking_error_status,
    has_error_status,
    has_failed_status,
    has_success_status,
    is_finished,
    is_host_discovery_profile,
    is_scanner_task_not_found,
    is_scanner_task_not_found_response,
)


class ScannerApi(ClientBase):
    def list_credentials(self, access_token: str) -> list[dict[str, Any]]:
        return ensure_list(self.get_json(access_token, CREDENTIALS_PATH), "credentials")

    def list_scopes(self, access_token: str) -> list[dict[str, Any]]:
        return ensure_list(self.get_json(access_token, SCOPES_PATH), "scopes")

    def list_scanner_profiles(self, access_token: str) -> list[dict[str, Any]]:
        return ensure_list(self.get_json(access_token, SCANNER_PROFILES_PATH), "scanner profiles")

    def list_remote_scanner_tasks(
        self,
        access_token: str,
        offset: int = 0,
        limit: int = 50,
        main_filter: str | None = None,
    ) -> Any:
        params: dict[str, Any] = {"offset": offset, "limit": limit}
        if main_filter:
            params["mainFilter"] = main_filter
        response = self.session.post(
            self._api_url(SCANNER_TASKS_LIST_V4_PATH),
            headers=self._bearer_headers(access_token),
            json={},
            params=params,
            timeout=self.auth.timeout,
        )
        self._raise_for_status(response, "list remote scanner tasks")
        if not response.content:
            return {}
        return response.json()

    def list_scanner_agents(self, access_token: str) -> list[dict[str, str]]:
        """Return the collectors referenced by MP VM scanner tasks.

        The scanner-task report includes collector IDs and names. MP VM does
        not expose that lookup alongside scopes/profiles, so collect its
        distinct agents from the paged v4 task report.
        """
        page_size = 1000
        offset = 0
        agents: dict[str, str] = {}
        total: int | None = None
        while offset < 10000:
            data = self.list_remote_scanner_tasks(
                access_token, offset=offset, limit=page_size,
            )
            if isinstance(data, list):
                rows = [item for item in data if isinstance(item, dict)]
            elif isinstance(data, dict):
                rows = next(
                    (value for key in ("items", "rows", "data")
                     if isinstance((value := data.get(key)), list)),
                    [],
                )
                total_value = data.get("totalCount", data.get("total"))
                try:
                    total = int(total_value) if total_value is not None else total
                except (TypeError, ValueError):
                    pass
                rows = [item for item in rows if isinstance(item, dict)]
            else:
                rows = []

            for task in rows:
                agent_data = task.get("agents", task.get("agent"))
                if isinstance(agent_data, dict):
                    agent_data = agent_data.get("agents", agent_data.get("agentIds", []))
                if not isinstance(agent_data, list):
                    continue
                for item in agent_data:
                    if isinstance(item, dict):
                        agent_id = item.get("id") or item.get("agentId")
                        agent_name = item.get("name") or item.get("displayName")
                    else:
                        agent_id = item
                        agent_name = item
                    if agent_id is None:
                        continue
                    identifier = str(agent_id).strip()
                    if identifier:
                        agents[identifier] = str(agent_name or identifier).strip()

            if len(rows) < page_size:
                break
            offset += len(rows)
            if total is not None and offset >= total:
                break

        return [
            {"id": identifier, "name": name}
            for identifier, name in sorted(agents.items(), key=lambda item: item[1].casefold())
        ]

    def create_scanner_task(self, access_token: str, payload: dict[str, Any]) -> str:
        response = self.session.post(
            self._api_url(SCANNER_TASKS_CREATE_PATH),
            headers=self._bearer_headers(access_token),
            json=payload,
            timeout=self.auth.timeout,
        )
        data = self._json_response(response, "create scanner task")
        task_id = data.get("id")
        if not task_id:
            raise MpVmApiError(f"Scanner task create response does not contain id: {compact_json_summary(data)}")
        return str(task_id)

    def update_scanner_task(self, access_token: str, task_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        response = self.session.put(
            self._api_url(SCANNER_TASKS_UPDATE_PATH.format(task_id=task_id)),
            headers=self._bearer_headers(access_token),
            json=payload,
            timeout=self.auth.timeout,
        )
        if not response.content:
            self._raise_for_status(response, "update scanner task")
            return {"id": task_id}
        return self._json_response(response, "update scanner task")

    def delete_scanner_task(
        self,
        access_token: str,
        task_id: str,
        mode: str = "delete_v3",
        put_payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if mode == "put_v4":
            response = self.session.put(
                self._api_url(SCANNER_TASKS_UPDATE_PATH.format(task_id=task_id)),
                headers=self._bearer_headers(access_token),
                json=put_payload or {"isDeleted": True},
                timeout=self.auth.timeout,
            )
            if not response.ok and is_scanner_task_not_found_response(response):
                return {"id": task_id, "mode": mode, "alreadyDeleted": True}
            self._raise_for_status(response, "delete scanner task via PUT v4")
            return response.json() if response.content else {"id": task_id, "mode": mode}

        response = self.session.delete(
            self._api_url(SCANNER_TASKS_DELETE_V3_PATH.format(task_id=task_id)),
            headers=self._bearer_headers(access_token),
            timeout=self.auth.timeout,
        )
        if not response.ok and is_scanner_task_not_found_response(response):
            return {"id": task_id, "mode": mode, "alreadyDeleted": True}
        self._raise_for_status(response, "delete scanner task")
        return response.json() if response.content else {"id": task_id, "mode": mode}

    def validate_scanner_task(self, access_token: str, task_id: str) -> tuple[bool, str | None]:
        response = self.session.get(
            self._api_url(SCANNER_TASK_VALIDATION_PATH.format(task_id=task_id)),
            headers=self._bearer_headers(access_token),
            timeout=self.auth.timeout,
        )
        if response.ok:
            return True, None
        if response.status_code == 400:
            return False, self._response_summary(response)
        self._raise_for_status(response, "validate scanner task")
        return True, None

    def start_scanner_task(self, access_token: str, task_id: str) -> dict[str, Any]:
        response = self.session.post(
            self._api_url(SCANNER_TASK_START_PATH.format(task_id=task_id)),
            headers=self._bearer_headers(access_token),
            timeout=self.auth.timeout,
        )
        return self._json_response(response, "start scanner task")

    def stop_scanner_task(self, access_token: str, task_id: str) -> dict[str, Any]:
        response = self.session.post(
            self._api_url(SCANNER_TASK_STOP_PATH.format(task_id=task_id)),
            headers=self._bearer_headers(access_token),
            timeout=self.auth.timeout,
        )
        self._raise_for_status(response, "stop scanner task")
        return response.json() if response.content else {"id": task_id, "status": "stop_requested"}

    def start_scanner_task_connection_check(self, access_token: str, task_id: str) -> dict[str, Any]:
        response = self.session.post(
            self._api_url(SCANNER_TASK_CONNECTION_CHECK_START_PATH.format(task_id=task_id)),
            headers=self._bearer_headers(access_token),
            json=CONNECTION_CHECK_PAYLOAD,
            timeout=self.auth.timeout,
        )
        self._raise_for_status(response, "start scanner task connection check")
        if not response.content:
            return {}
        try:
            data = response.json()
        except ValueError:
            return {}
        return data if isinstance(data, dict) else {}

    def get_task_runs(
        self,
        access_token: str,
        task_id: str,
        time_from: str | None = None,
        *,
        offset: int = 0,
        limit: int = 1,
    ) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"offset": offset, "limit": limit}
        if time_from:
            params["timeFrom"] = time_from
        data = self.get_json(access_token, SCANNER_TASK_RUNS_PATH.format(task_id=task_id), params=params)
        return ensure_items(data, "task runs")

    def get_run_jobs(
        self,
        access_token: str,
        run_id: str,
        *,
        target_pattern: str | None = None,
        orderby: str | None = None,
        offset: int = 0,
        limit: int = 1000,
    ) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"offset": offset, "limit": limit}
        if target_pattern is not None:
            params["targetPattern"] = target_pattern
        if orderby:
            params["orderby"] = orderby
        data = self.get_json(access_token, SCANNER_RUN_JOBS_PATH.format(run_id=run_id), params=params)
        return ensure_items(data, "run jobs")

    def get_all_run_jobs(
        self,
        access_token: str,
        run_id: str,
        *,
        target_pattern: str | None = None,
        orderby: str | None = None,
        batch_size: int = 1000,
    ) -> list[dict[str, Any]]:
        jobs: list[dict[str, Any]] = []
        offset = 0
        while True:
            batch = self.get_run_jobs(
                access_token,
                run_id,
                target_pattern=target_pattern,
                orderby=orderby,
                offset=offset,
                limit=batch_size,
            )
            jobs.extend(batch)
            if len(batch) < batch_size:
                return jobs
            offset += len(batch)

    def split_successful_run_jobs(
        self,
        access_token: str,
        run_id: str,
        *,
        require_clean_jobs: bool = False,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        jobs = self.get_all_run_jobs(
            access_token,
            run_id,
            target_pattern="",
            orderby="startedAt desc",
            batch_size=100,
        )
        tracked_jobs = [
            job
            for job in jobs
            if not is_host_discovery_profile(job.get("profile"))
        ]
        successful: list[dict[str, Any]] = []
        for job in tracked_jobs:
            if "connectioncheck" in status_strings(job.get("runMode")):
                continue
            if not is_finished(job):
                continue
            if not has_success_status(job.get("errorStatus")):
                continue
            if require_clean_jobs:
                job_id = str(job.get("id") or "")
                if job_id and self.get_job_errors_count(access_token, job_id) > 0:
                    continue
            successful.append(job)
        return tracked_jobs, successful

    def get_job_errors_count(self, access_token: str, job_id: str) -> int:
        data = self.get_json(access_token, SCANNER_JOB_ERRORS_PATH.format(job_id=job_id), params={"offset": 0, "limit": 1})
        if isinstance(data, dict):
            value = data.get("totalItems", data.get("totalCount", 0))
            if value is None:
                return 0
            try:
                return int(value)
            except (TypeError, ValueError):
                return 0
        return 0

    def validate_scanner_task_with_retry(
        self,
        access_token: str,
        task_id: str,
        timeout_seconds: float,
        poll_seconds: float,
    ) -> tuple[bool, str | None]:
        deadline = time.monotonic() + timeout_seconds
        while True:
            valid, error = self.validate_scanner_task(access_token, task_id)
            if valid:
                return True, None
            if not is_scanner_task_not_found(error) or time.monotonic() >= deadline:
                return False, error
            time.sleep(poll_seconds)

    def start_scanner_task_with_retry(
        self,
        access_token: str,
        task_id: str,
        timeout_seconds: float,
        poll_seconds: float,
    ) -> dict[str, Any]:
        deadline = time.monotonic() + timeout_seconds
        while True:
            try:
                return self.start_scanner_task(access_token, task_id)
            except MpVmApiError as exc:
                if not is_scanner_task_not_found(str(exc)) or time.monotonic() >= deadline:
                    raise
                time.sleep(poll_seconds)

    def start_connection_check_with_retry(
        self,
        access_token: str,
        task_id: str,
        timeout_seconds: float,
        poll_seconds: float,
    ) -> dict[str, Any]:
        deadline = time.monotonic() + timeout_seconds
        while True:
            try:
                return self.start_scanner_task_connection_check(access_token, task_id)
            except MpVmApiError as exc:
                if not is_scanner_task_not_found(str(exc)) or time.monotonic() >= deadline:
                    raise
                time.sleep(poll_seconds)

    def wait_for_connection_check_targets(
        self,
        access_token: str,
        task_id: str,
        time_from: str,
        timeout_seconds: float,
        stop_after_seconds: float,
        poll_seconds: float,
        jobs_limit: int,
    ) -> tuple[list[str], str]:
        started_at = time.monotonic()
        deadline = started_at + timeout_seconds
        stop_deadline = started_at + stop_after_seconds if stop_after_seconds > 0 else None
        last_message = "no run yet"
        successful_targets: list[str] = []
        while time.monotonic() < deadline:
            now = time.monotonic()
            runs = self.get_task_runs(access_token, task_id, time_from=time_from)
            if not runs:
                if stop_deadline and now >= stop_deadline:
                    stop_message = self.stop_scanner_task_best_effort(access_token, task_id)
                    return [], f"stopped after {stop_after_seconds / 60:.1f} minute(s); no run found; {stop_message}"
                time.sleep(poll_seconds)
                continue

            run = runs[0]
            run_id = str(run.get("id", ""))
            if not run_id:
                return [], f"run does not contain id: {compact_json_summary(run)}"

            jobs = self.get_run_jobs(access_token, run_id, target_pattern="", orderby="startedAt desc", limit=jobs_limit)
            if jobs:
                successful_targets = dedupe_keep_order(successful_targets + extract_successful_connection_targets(jobs))
                last_message = f"run {run_id} has {len(successful_targets)} successful target(s)"
            else:
                last_message = f"run {run_id} has no jobs yet"

            log_event(
                "app",
                "precheck_connection_check_poll",
                task_id=task_id,
                run_id=run_id,
                run_status=sorted(status_strings(run.get("status"))) or None,
                run_finished_at=run.get("finishedAt") or None,
                run_error_status=str(run.get("errorStatus") or "")[:200] or None,
                jobs_returned=len(jobs) or None,
                successful_targets=len(successful_targets) or None,
                rejection_counts=_connection_check_rejection_counts(jobs) or None,
            )

            if is_finished(run):
                if successful_targets:
                    return successful_targets, f"run {run_id}"
                if has_error_status(run.get("errorStatus")):
                    return [], f"run {run_id} has errorStatus={run.get('errorStatus')!r}"
                return [], f"run {run_id} has no jobs with full connection success"

            now = time.monotonic()
            if stop_deadline and now >= stop_deadline:
                stop_message = self.stop_scanner_task_best_effort(access_token, task_id)
                if successful_targets:
                    return successful_targets, (
                        f"stopped run {run_id} after {stop_after_seconds / 60:.1f} minute(s); "
                        f"using {len(successful_targets)} successful target(s); {stop_message}"
                    )
                return [], (
                    f"stopped run {run_id} after {stop_after_seconds / 60:.1f} minute(s); "
                    f"no successful targets; {stop_message}"
                )
            time.sleep(poll_seconds)
        # Timeout: the run is still in progress. Keep the targets already
        # collected instead of discarding them — discarding them is what turned
        # a run with fully green connection-check jobs (visible in MPVM) into
        # "precheck_failed" with successful_targets=[] on 2026-09-02.
        if successful_targets:
            log_event(
                "app",
                "precheck_connection_check_timed_out_with_targets",
                task_id=task_id,
                successful_targets=len(successful_targets),
                last_status=last_message,
            )
            return successful_targets, (
                f"timeout after {timeout_seconds / 60:.1f} minute(s); "
                f"using {len(successful_targets)} successful target(s) collected so far; "
                f"last status: {last_message}"
            )
        return [], f"timeout after {timeout_seconds / 60:.1f} minute(s); last status: {last_message}"

    def wait_for_task_success(
        self,
        access_token: str,
        task_id: str,
        time_from: str,
        timeout_seconds: float,
        poll_seconds: float,
        require_clean_jobs: bool = False,
        stop_on_timeout: bool = True,
    ) -> tuple[bool, str]:
        deadline = time.monotonic() + timeout_seconds
        while time.monotonic() < deadline:
            runs = self.get_task_runs(access_token, task_id, time_from=time_from)
            if not runs:
                time.sleep(poll_seconds)
                continue

            run = runs[0]
            if not is_finished(run):
                time.sleep(poll_seconds)
                continue

            run_id = str(run.get("id", ""))
            run_error_status = run.get("errorStatus")
            if has_blocking_error_status(run_error_status) or (require_clean_jobs and has_error_status(run_error_status)):
                return False, f"run {run_id} has errorStatus={run_error_status!r}"
            if not run_id:
                return False, f"finished run does not contain id: {compact_json_summary(run)}"

            jobs = self.get_run_jobs(access_token, run_id)
            failed_jobs: list[str] = []
            jobs_with_errors: list[str] = []
            for job in jobs:
                job_id = str(job.get("id", ""))
                job_error_status = job.get("errorStatus")
                if has_blocking_error_status(job_error_status) or has_failed_status(job.get("status")):
                    failed_jobs.append(job_id or compact_json_summary(job))
                    continue
                if require_clean_jobs:
                    if has_error_status(job_error_status):
                        jobs_with_errors.append(job_id or compact_json_summary(job))
                        continue
                    if job_id and self.get_job_errors_count(access_token, job_id) > 0:
                        jobs_with_errors.append(job_id)

            if failed_jobs:
                return False, f"failed job(s): {format_limited_list(failed_jobs)}"
            if jobs_with_errors:
                return False, f"job(s) have non-green error status or job_errors: {format_limited_list(jobs_with_errors)}"
            return True, "ok"

        message = f"timeout after {timeout_seconds / 60:.1f} minute(s)"
        if stop_on_timeout:
            message += f"; {self.stop_scanner_task_best_effort(access_token, task_id)}"
        return False, message

    def stop_scanner_task_best_effort(self, access_token: str, task_id: str) -> str:
        try:
            self.stop_scanner_task(access_token, task_id)
            return "stop requested"
        except (MpVmApiError, requests.RequestException) as exc:
            return f"stop request failed: {exc}"
