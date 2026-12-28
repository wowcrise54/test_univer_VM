from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from ...core.ports import ApiSystemPorts
from ...mpvm_identity import current
from ...persistence import circuit_breaker
from ...services import personal_sessions
from ...services.job_runtime import worker_status
from ...services.mpvm_session import mpvm_session_connected


@dataclass(frozen=True, slots=True)
class SystemStatus:
    deps: ApiSystemPorts

    def system_status(self) -> dict[str, Any]:
        deps = self.deps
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
