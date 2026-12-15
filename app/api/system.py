from __future__ import annotations

import os
from datetime import UTC, datetime
from typing import Any

from ..core.ports import ApiSystemPorts, Provider, unbound
from ..mpvm_client import (
    ASSET_CARD_PDQL,
    DOCKER_VULNERABILITY_PDQL,
    SOFTWARE_VULN_PDQL,
    TRENDING_VULNERABILITY_PDQL,
    VULNER_PASSPORT_PDQL,
)
from ..mpvm_identity import current
from ..persistence import circuit_breaker, connection
from ..services import personal_sessions
from ..services.job_runtime import worker_status
from ..services.mpvm_session import mpvm_session_connected
from .routers import system_router

ports: Provider[ApiSystemPorts] = unbound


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
    deps = ports()
    checked_at = datetime.now(UTC).isoformat(timespec="seconds")
    readiness = deps.CONTAINER.database_recovery.check()
    database_state = "ok" if readiness["database_ready"] else "down"
    database_error = None if readiness["ready"] else readiness.get("reason")
    deps.state.DATABASE_STARTUP_ERROR = database_error
    circuit = circuit_breaker.database_circuit_status()
    principal = current.get()
    personal = personal_sessions.read(principal) if principal is not None and readiness["ready"] else None
    connected = personal is not None if principal is not None else mpvm_session_connected()
    mpvm_state = "ok" if connected else "degraded"
    workers = worker_status(readiness["ready"])
    components = {
        "application": {"state": "ok", "message": "Приложение работает.", "retryable": False},
        "database": {
            "state": database_state,
            "message": "PostgreSQL доступен." if database_state == "ok" else "PostgreSQL недоступен.",
            "reason": database_error,
            "retryable": database_state != "ok",
            "circuit_breaker": circuit,
        },
        "mpvm": {
            "state": mpvm_state,
            "message": "Сессия MP VM активна." if connected else "Нет активной сессии MP VM.",
            "retryable": not connected,
            "api_url": personal.api_url if personal else (None if principal else deps.SESSION.api_url),
        },
        "background_workers": {
            **workers,
            "retryable": workers["state"] != "ok",
            "limits": {
                "scan_postprocess": deps.SCAN_POSTPROCESS_WORKERS,
                "scan_asset_process": deps.SCAN_ASSET_PROCESS_WORKERS,
                "asset_card_requests": deps.ASSET_CARD_REQUEST_WORKERS,
                "asset_card_refreshes": deps.ASSET_CARD_REFRESH_WORKERS,
                "passport_details": deps.PASSPORT_DETAIL_WORKERS,
            },
        },
    }
    overall = "ok" if readiness["ready"] and connected and workers["state"] == "ok" else "degraded"
    return {"state": overall, "checked_at": checked_at, "components": components}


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
