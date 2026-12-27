from __future__ import annotations

import os
from typing import Annotated, Any, Literal

from fastapi import HTTPException, Query, Request
from pydantic import BaseModel

from ..auth import effective_permissions
from ..core.ports import ApiSystemPorts, Provider, provider
from ..http_compat import legacy_http
from ..modules.operations.status import SystemStatus
from ..mpvm.endpoints import (
    ASSET_CARD_PDQL,
    DOCKER_VULNERABILITY_PDQL,
    SOFTWARE_VULN_PDQL,
    TRENDING_VULNERABILITY_PDQL,
    VULNER_PASSPORT_PDQL,
)
from ..persistence import connection
from ..repositories import external_operations, jobs, runtime_nodes
from ..services.execution_mode import external
from ..services.job_runtime import alert_jobs, job_alerts, worker_status
from ..services.mpvm_session import mpvm_session_connected
from .routers import system_router

ports: Provider[ApiSystemPorts] = provider(ApiSystemPorts)


class JobCommand(BaseModel):
    expected_version: str


@system_router.get("/api/system/jobs/alerts")
def background_alerts(request: Request) -> dict[str, Any]:
    return job_alerts(effective_permissions(getattr(request.state, "user", None) or {}))


@system_router.get("/api/system/jobs/alerts/{category}")
def background_alert_rows(
    request: Request,
    category: Literal["failed", "stalled", "recovering", "operations", "automations"],
    offset: Annotated[int, Query(ge=0, le=2**31 - 1)] = 0,
    before: Annotated[int | None, Query(gt=0, le=2**63 - 1)] = None,
) -> dict[str, Any]:
    permissions = effective_permissions(getattr(request.state, "user", None) or {})
    if category in ("operations", "automations") and f"{category}.read" not in permissions:
        raise HTTPException(403, "Недостаточно прав для просмотра раздела.")
    return _with_worker_status(alert_jobs(category, before=before, offset=offset))


@system_router.get("/api/system/jobs")
def background_jobs(
    request: Request,
    source: Literal["local", "operations", "automations"] = "local",
    status: Annotated[str | None, Query(max_length=80)] = None,
    offset: Annotated[int, Query(ge=0, le=2**31 - 1)] = 0,
    state: Literal["queued", "running", "failed", "cancelled", "done"] | None = None,
    before: Annotated[int | None, Query(gt=0, le=2**63 - 1)] = None,
) -> dict[str, Any]:
    if source == "local":
        result = jobs.dashboard(state, before)
        if "assets.read" in effective_permissions(getattr(request.state, "user", None) or {}):
            result["removals"] = external_operations.recent()
    else:
        if f"{source}.read" not in effective_permissions(getattr(request.state, "user", None) or {}):
            raise HTTPException(403, "Недостаточно прав для просмотра раздела.")
        result = jobs.activity(source, status, offset)
    return _with_worker_status(result)


def _with_worker_status(result: dict[str, Any]) -> dict[str, Any]:
    return {
        **result, "nodes": worker_status(True),
        "execution_mode": "external" if external() else "embedded",
        "executors": runtime_nodes.execution_status() if external() else {},
    }


@system_router.post("/api/system/jobs/{job_id}/{action}")
def control_job(job_id: int, action: Literal["cancel", "retry"], command: JobCommand) -> dict[str, bool]:
    if not 0 < job_id < 2**63 or not jobs.control(job_id, action, command.expected_version):
        raise HTTPException(409, "Задание изменилось или действие недоступно. Обновите список.")
    return {"ok": True}


@system_router.get("/api/health")
def health() -> dict[str, Any]:
    deps = ports()
    connected = mpvm_session_connected()
    state = deps.CONTAINER.database_recovery.check()
    return {
        "ok": True,
        "app": "mpvm-rest-client",
        "database": connection.database_label(),
        "database_ready": state["ready"],
        "database_error": state.get("reason"),
        "connected": connected,
        "api_url": deps.SESSION.api_url,
        "background_workers": {
            "scan_postprocess": deps.SCAN_POSTPROCESS_WORKERS,
            "scan_asset_process": deps.SCAN_ASSET_PROCESS_WORKERS,
            "asset_card_requests": deps.ASSET_CARD_REQUEST_WORKERS,
            "asset_card_refreshes": deps.ASSET_CARD_REFRESH_WORKERS,
        },
    }


@system_router.get("/api/system/status")
def system_status() -> dict[str, Any]:
    return legacy_http(SystemStatus(ports()).system_status)()


@system_router.get("/api/defaults")
def defaults() -> dict[str, Any]:
    deps = ports()
    return {
        "api_url": os.getenv("MPVM_API_URL") or os.getenv("MP10_API_URL") or "https://srv-siem.local",
        "client_id": os.getenv("MPVM_CLIENT_ID") or os.getenv("MP10_CLIENT_ID") or "mpx",
        "scope": os.getenv("MPVM_SCOPE") or os.getenv("MP10_SCOPE") or "authorization offline_access mpx.api ptkb.api",
        "utc_offset": os.getenv("MPVM_UTC_OFFSET") or os.getenv("MP10_UTC_OFFSET") or "+05:00",
        "software_vuln_pdql": SOFTWARE_VULN_PDQL,
        "vulnerability_passport_pdql": VULNER_PASSPORT_PDQL,
        "trending_vulnerability_pdql": TRENDING_VULNERABILITY_PDQL,
        "asset_card_pdql": ASSET_CARD_PDQL,
        "docker_vulnerability_pdql": DOCKER_VULNERABILITY_PDQL,
        "asset_card_refresh_workers": deps.ASSET_CARD_REFRESH_WORKERS,
        "sample_csv_exists": deps.SAMPLE_CSV.exists(),
    }
