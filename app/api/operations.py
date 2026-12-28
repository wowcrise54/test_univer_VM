from __future__ import annotations

import logging
from typing import Any, Literal

from fastapi import BackgroundTasks, Header, HTTPException, Request
from fastapi.responses import FileResponse, StreamingResponse
from starlette.concurrency import run_in_threadpool

from .. import auth
from ..core.ports import ApiOperationsPorts, Provider, provider
from ..diagnostics import diagnostic_context, log_event, normalize_correlation_id, redact
from ..http_compat import legacy_http
from ..modules.operations.application import OperationCommands
from ..repositories import operations as operations_repo
from ..repositories import saved_views as saved_views_repo
from ..services.operation_diagnostics import build_operation_diagnostic_archive
from ..services.operation_progress import progress_events
from .routers import diagnostics_router, operations_router
from .schemas import (
    FrontendDiagnosticBatch,
    SavedViewRequest,
)

ports: Provider[ApiOperationsPorts] = provider(ApiOperationsPorts)


@operations_router.get("/api/operations")
def operations(
    status: str | None = None,
    kind: str | None = None,
    q: str | None = None,
    limit: int = 50,
    offset: int = 0,
    sort_by: str | None = None,
    sort_dir: Literal["asc", "desc"] | None = None,
) -> dict[str, Any]:
    try:
        return ports().CONTAINER.services.operations.list(status=status, kind=kind, q=q, limit=limit, offset=offset, sort_by=sort_by, sort_dir=sort_dir)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail={"code": "INVALID_SORT", "message": str(exc)}) from exc


@operations_router.get("/api/operations/summary")
def operations_summary() -> dict[str, Any]:
    return ports().CONTAINER.services.operations.summary()


@operations_router.get("/api/operations/events/progress", response_class=StreamingResponse)
async def operation_events(request: Request) -> StreamingResponse:
    owner = request.state.user["id"]

    async def authorized() -> bool:
        user = await run_in_threadpool(auth.get_session_user, request.cookies.get(auth.COOKIE_NAME), touch=False)
        return bool(user and user["id"] == owner and "operations.read" in auth.effective_permissions(user))

    return StreamingResponse(
        progress_events(authorized, request.is_disconnected),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
    )


@operations_router.post("/api/operations/clear-history")
def clear_operations_history(request: Request) -> dict[str, int]:
    actor = str(request.state.user.get("username") or "unknown")
    return ports().CONTAINER.services.operations.clear_history(actor=actor)


@operations_router.get("/api/operations/{operation_id}")
def operation_detail(operation_id: str) -> dict[str, Any]:
    operation = ports().CONTAINER.repositories.operations.get(operation_id)
    if not operation:
        raise HTTPException(status_code=404, detail={"code": "OPERATION_NOT_FOUND", "message": "Operation not found.", "component": "operations"})
    return operation


@operations_router.post("/api/operations/{operation_id}/cancel")
def cancel_operation(operation_id: str) -> dict[str, Any]:
    return legacy_http(OperationCommands(ports()).cancel_operation)(operation_id)


@operations_router.post("/api/operations/{operation_id}/retry", status_code=202)
def retry_operation(
    operation_id: str,
    background_tasks: BackgroundTasks,
    idempotency_key: str | None = Header(default=None, alias="X-Idempotency-Key"),
) -> dict[str, Any]:
    return legacy_http(OperationCommands(ports()).retry_operation)(operation_id, background_tasks, idempotency_key)


@operations_router.get("/api/operations/{operation_id}/diagnostics")
def operation_diagnostics(operation_id: str) -> FileResponse:
    operation = operations_repo.get_operation(operation_id)
    if not operation:
        raise HTTPException(status_code=404, detail={"code": "OPERATION_NOT_FOUND", "message": "Operation not found.", "component": "operations"})
    path = build_operation_diagnostic_archive(operation)
    return FileResponse(path, media_type="application/zip", filename=path.name)


@operations_router.get("/api/saved-views")
def saved_views(route: str) -> dict[str, Any]:
    return {"rows": ports().CONTAINER.repositories.operations.saved_views(route)}


@operations_router.post("/api/saved-views")
def upsert_saved_view(payload: SavedViewRequest) -> dict[str, Any]:
    return saved_views_repo.save_view(payload.route.strip(), payload.name.strip(), payload.filters)


@operations_router.delete("/api/saved-views/{view_id}")
def remove_saved_view(view_id: int) -> dict[str, Any]:
    if not saved_views_repo.delete_saved_view(view_id):
        raise HTTPException(status_code=404, detail={"code": "SAVED_VIEW_NOT_FOUND", "message": "Saved view not found.", "component": "application"})
    return {"id": view_id, "deleted": True}


@diagnostics_router.post("/api/diagnostics/frontend", status_code=202)
def record_frontend_diagnostics(payload: FrontendDiagnosticBatch) -> dict[str, Any]:
    deps = ports()
    levels = {
        "debug": logging.DEBUG,
        "info": logging.INFO,
        "warning": logging.WARNING,
        "error": logging.ERROR,
    }
    for item in payload.events:
        item_trace_id = normalize_correlation_id(item.trace_id, fallback=False) or deps.current_trace_id()
        item_request_id = normalize_correlation_id(item.request_id, fallback=False)
        with diagnostic_context(trace_id=item_trace_id, request_id=item_request_id):
            log_event(
                "frontend",
                item.event,
                level=levels[item.level],
                client_timestamp=item.timestamp,
                url=item.url,
                section=item.section,
                stack=item.stack,
                frontend_fields=redact(item.fields),
            )
    return {"accepted": len(payload.events), "trace_id": deps.current_trace_id()}
