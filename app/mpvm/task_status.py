from __future__ import annotations

import json
import re
from typing import Any

import requests

from .client_base import (
    compact_json_summary,
    dedupe_keep_order,
    optional_int,
    status_strings,
)


def parse_asset_removal_operation(data: dict[str, Any]) -> tuple[bool, bool, str]:
    total = optional_int(data.get("totalCount", data.get("total")))
    succeed = optional_int(data.get("succeedCount", data.get("succeededCount", data.get("successCount"))))
    failed = optional_int(data.get("failedCount", data.get("failureCount", data.get("errorCount"))))
    message = compact_json_summary(data)
    if total is not None and succeed is not None and failed is not None and succeed + failed >= total:
        return True, failed == 0, f"total={total}, succeed={succeed}, failed={failed}"

    statuses = status_strings(data.get("status")) | status_strings(data.get("state")) | status_strings(data.get("type"))
    if statuses & {"finished", "completed", "success", "succeeded"}:
        return True, failed in (None, 0), message
    if statuses & {"failed", "error", "errored"}:
        return True, False, message
    return False, True, message


def extract_successful_connection_targets(jobs: list[dict[str, Any]]) -> list[str]:
    targets: list[str] = []
    for job in jobs:
        if not is_successful_connection_check_job(job):
            continue
        raw_targets = job.get("targets")
        if not isinstance(raw_targets, list):
            continue
        for target in raw_targets:
            if isinstance(target, str) and target:
                targets.append(target)
    return dedupe_keep_order(targets)


def is_successful_connection_check_job(job: dict[str, Any]) -> bool:
    if "connectioncheck" not in status_strings(job.get("runMode")):
        return False
    # A connection-check run can be marked failed at the aggregate job level
    # while still containing successful per-connection results.  The per-result
    # statuses are the authoritative source for deciding whether a target can
    # proceed to the main scan.
    if not is_finished(job):
        return False
    results = job.get("connectionCheckResults")
    if not isinstance(results, list) or not results:
        return False
    return all(is_successful_connection_check_result(result) for result in results)


def is_successful_connection_check_result(result: Any) -> bool:
    if not isinstance(result, dict):
        return False
    if "success" not in status_strings(result.get("status")):
        return False
    return not result.get("errors")


def is_finished(data: dict[str, Any]) -> bool:
    # A run that is explicitly in progress is not finished even if MPVM already
    # sets finishedAt (observed on 2026-09-02: the connection-check run carried
    # finishedAt while its jobs were still running).
    if any(status in _IN_PROGRESS_STATUSES for status in status_strings(data.get("status"))):
        return False
    if data.get("finishedAt"):
        return True
    statuses = status_strings(data.get("status"))
    return any(status in {"finished", "completed", "failed", "stopped", "suspended"} for status in statuses)


_IN_PROGRESS_STATUSES = {"inprogress", "running", "started", "assigned", "scheduled", "pending", "queued"}


def _connection_check_rejection_counts(jobs: list[dict[str, Any]]) -> dict[str, int]:
    """Explain why connection-check jobs were not counted as successful.

    Diagnostic-only; used to make the next precheck failure self-explanatory in
    ``precheck_connection_check_poll`` events.
    """
    counts: dict[str, int] = {}
    for job in jobs:
        if "connectioncheck" not in status_strings(job.get("runMode")):
            counts["non_connection_check"] = counts.get("non_connection_check", 0) + 1
            continue
        if not is_finished(job):
            counts["job_not_finished"] = counts.get("job_not_finished", 0) + 1
            continue
        if has_failed_status(job.get("status")):
            counts["job_status_failed"] = counts.get("job_status_failed", 0) + 1
            continue
        if has_error_status(job.get("errorStatus")):
            counts["job_error_status"] = counts.get("job_error_status", 0) + 1
            continue
        results = job.get("connectionCheckResults")
        if not isinstance(results, list) or not results:
            counts["no_results"] = counts.get("no_results", 0) + 1
            continue
        if not all(is_successful_connection_check_result(result) for result in results):
            counts["result_not_success"] = counts.get("result_not_success", 0) + 1
            continue
        targets = job.get("targets")
        if not isinstance(targets, list) or not any(isinstance(t, str) and t for t in targets):
            counts["no_targets"] = counts.get("no_targets", 0) + 1
            continue
    return counts


def has_failed_status(value: Any) -> bool:
    return any(status in {"failed", "error", "errored"} for status in status_strings(value))


def has_error_status(value: Any) -> bool:
    if value is None or value == "":
        return False
    if isinstance(value, str):
        normalized = re.sub(r"[^a-z0-9]+", "", value.casefold())
        return normalized not in {"", "none", "noerror", "noerrors", "withouterrors", "ok", "success", "green"}
    if isinstance(value, list):
        return any(has_error_status(item) for item in value)
    if isinstance(value, dict):
        return any(has_error_status(item) for item in value.values())
    return bool(value)


def has_success_status(value: Any) -> bool:
    return any(status in {"success", "succeeded", "successful", "green", "ok"} for status in status_strings(value))


def is_host_discovery_profile(value: Any) -> bool:
    if isinstance(value, dict):
        value = value.get("name")
    normalized = re.sub(r"[^a-z0-9]+", "", str(value or "").casefold())
    return "hostdiscovery" in normalized


def has_blocking_error_status(value: Any) -> bool:
    if value is None or value == "":
        return False
    if isinstance(value, str):
        normalized = re.sub(r"[^a-z0-9]+", "", value.casefold())
        if normalized in {"yellow", "warning", "warnings", "withwarnings"}:
            return False
        return has_error_status(value)
    if isinstance(value, list):
        return any(has_blocking_error_status(item) for item in value)
    if isinstance(value, dict):
        return any(has_blocking_error_status(item) for item in value.values())
    return bool(value)


def is_scanner_task_not_found(message: str | None) -> bool:
    if not message:
        return False
    normalized = message.casefold()
    return (
        "scanner task not found" in normalized
        or "task not found" in normalized
        or ("задач" in normalized and "не найден" in normalized)
    )


def is_scanner_task_not_found_response(response: requests.Response) -> bool:
    if response.status_code == 404:
        return True
    try:
        message = json.dumps(response.json(), ensure_ascii=False, default=str)
    except ValueError:
        message = response.text
    return is_scanner_task_not_found(message)
