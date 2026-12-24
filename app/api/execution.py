"""Private Unix socket transport for endpoints with synchronous response contracts."""
from pathlib import Path
from threading import Thread
from typing import Any, Literal

import uvicorn
from fastapi import BackgroundTasks, FastAPI
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from ..diagnostics import diagnostic_context
from ..domain.errors import ServiceError
from ..mpvm_identity import Principal, current
from ..services.execution_mode import SOCKET
from ..services.personal_sessions import ReconnectRequired, read
from ..services.scanner_task_launch import _start_scanner_task_request
from .asset_cards import build_asset_card_endpoint, refresh_asset_card_by_scan
from .scanner_tasks import retry_false_precheck
from .schemas import AssetCardBuildRequest, AssetCardRefreshScanRequest, StartScannerTaskRequest

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


@app.exception_handler(ServiceError)
def service_failure(_request: Any, exc: ServiceError) -> JSONResponse:
    return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=exc.headers)


class Command(BaseModel):
    user_id: int
    binding: str = Field(min_length=1)
    target: str
    key: str | None
    trace: str | None
    payload: dict[str, Any]


@app.post("/{action}")
def execute(action: Literal["build", "refresh", "start", "retry"], command: Command) -> dict[str, Any]:
    background = BackgroundTasks()
    principal = Principal(command.user_id, command.binding)
    handle = current.set(principal)
    try:
        if not read(principal):
            raise ReconnectRequired()
        with diagnostic_context(trace_id=command.trace):
            if action == "build":
                return build_asset_card_endpoint(AssetCardBuildRequest(**command.payload))
            if action == "refresh":
                result = refresh_asset_card_by_scan(
                    command.target, AssetCardRefreshScanRequest(**command.payload), background, command.key,
                )
            else:
                options = StartScannerTaskRequest(**command.payload)
                if action == "retry":
                    return retry_false_precheck(command.target, options)
                result = _start_scanner_task_request(command.target, options, command.key)
            return result
    finally:
        current.reset(handle)


def serve() -> tuple[uvicorn.Server, Thread]:
    Path(SOCKET).unlink(missing_ok=True)
    server = uvicorn.Server(uvicorn.Config(app, uds=SOCKET, access_log=False, limit_concurrency=32))
    thread = Thread(target=server.run, daemon=True, name="execution-socket")
    thread.start()
    return server, thread
