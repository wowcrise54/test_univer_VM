from __future__ import annotations

import hmac

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse

from .. import telemetry
from ..diagnostics import log_event

router = APIRouter(tags=["system"])

RUNTIME_GAUGES = {
    "jobs_queued": "Local jobs awaiting execution.",
    "jobs_running": "Local jobs with an execution owner.",
    "stuck_jobs": "Running local jobs with expired leases.",
    "expired_scans": "Scan attempts with expired leases.",
    "retry_pending": "Local jobs awaiting another attempt.",
    "retries_1h": "Jobs last claimed in the past hour on a retry.",
    "recoveries_1h": "Jobs last claimed in the past hour with a prior lease loss.",
    "queue_oldest_seconds": "Age of oldest queued job, including retry backoff.",
    "queue_wait_seconds": "Mean enqueue to claim delay of latest attempts claimed in the past hour.",
    "outbox_pending": "Outbox events awaiting processing.",
    "outbox_unsupported": "Unprocessed events from an unsupported version.",
    "projection_lag_seconds": "Age of oldest pending outbox event.",
    "risk_revision_lag": "Source revisions since risk summary publication.",
    "risk_current": "Whether the risk projection matches current inputs and deadlines.",
    "workers": "Local workers with recent heartbeats.",
    "schedulers": "Schedulers with recent heartbeats.",
    "worker_capacity_used": "Occupied remote and automation execution slots.",
    "worker_capacity": "Total remote and automation execution slots.",
    "requests_waiting": "Requests waiting for an MP VM permit.",
    "requests_running": "Active MP VM permits.",
    "request_duration_seconds": "Mean MP VM request duration over live worker lifetimes.",
    "admission_wait_seconds": "Mean permit wait over live worker lifetimes.",
    "db_pool_wait_seconds": "Mean database pool checkout time over live worker lifetimes.",
    "workflow_duration_seconds": "Mean local job execution time over live worker lifetimes.",
}


@router.get("/api/live")
def live() -> dict[str, bool]:
    return {"ok": True}


@router.get("/api/ready")
def ready(request: Request) -> JSONResponse:
    container = request.app.state.container
    state = container.database_recovery.check()
    connected = bool(container.session.client and container.session.access_token)
    return JSONResponse(
        status_code=200 if state["ready"] else 503,
        content={**state, "mpvm": "ok" if connected else "degraded"},
    )


def _label(value: object) -> str:
    return str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _histogram(lines: list[str], values: dict, key: str, name: str, queue: str = "") -> None:
    label = f'queue="{queue}"' if queue else ""
    prefix = f"{label}," if label else ""
    suffix = "{" + label + "}" if label else ""
    count = 0
    for index, bound in enumerate((*telemetry.BOUNDS, "+Inf")):
        count += int(values.get(f"{key}_bucket_{index}", 0))
        lines.append(f'{name}_bucket{{{prefix}le="{bound}"}} {count}')
    lines.append(f"{name}_count{suffix} {count}")
    lines.append(f"{name}_sum{suffix} {values.get(key + '_seconds', 0):.9g}")


def _series(lines: list[str], data: dict) -> None:
    values = data["histograms"]
    for key in telemetry.METRICS:
        name = f"mpvm_{key}_latency_seconds"
        lines.append(f"# TYPE {name} histogram")
        _histogram(lines, values, key, name)
    lines.append("# TYPE mpvm_job_wait_seconds histogram")
    for queue in telemetry.QUEUES:
        _histogram(lines, values, "wait_" + queue, "mpvm_job_wait_seconds", queue)
    for metric, field in (("depth", "depth"), ("oldest_queued_seconds", "oldest")):
        lines.append(f"# TYPE mpvm_queue_{metric} gauge")
        for queue, row in data["queues"].items():
            lines.append(f'mpvm_queue_{metric}{{queue="{_label(queue)}"}} {row[field]:.9g}')
    lines.append("# TYPE mpvm_projection_oldest_seconds gauge")
    for name, lag in data["lag"].items():
        lines.append(f'mpvm_projection_oldest_seconds{{projection="{_label(name)}"}} {lag:.9g}')
    lines.extend(("# TYPE mpvm_database_slots_used gauge", f"mpvm_database_slots_used {data['connections']}",
                  "# TYPE mpvm_execution_standbys gauge", f"mpvm_execution_standbys {data['standbys']}"))


def render_metrics(
    *, database_ready: bool, mpvm_connected: bool, operations: dict | None,
    runtime: dict[str, float] | None = None,
    series: dict | None = None,
) -> str:
    """Prometheus text exposition; contains counters only, never identifiers or secrets."""
    lines = [
        "# HELP mpvm_database_ready 1 when PostgreSQL is reachable and recovery has completed.",
        "# TYPE mpvm_database_ready gauge",
        f"mpvm_database_ready {int(database_ready)}",
        "# HELP mpvm_session_connected 1 when an MP VM session is established.",
        "# TYPE mpvm_session_connected gauge",
        f"mpvm_session_connected {int(mpvm_connected)}",
    ]
    if operations is not None:
        lines += [
            "# HELP mpvm_operations_active Operations that are queued or running.",
            "# TYPE mpvm_operations_active gauge",
            f"mpvm_operations_active {int(operations.get('active', 0))}",
            "# HELP mpvm_operations_attention Operations that failed or need operator attention.",
            "# TYPE mpvm_operations_attention gauge",
            f"mpvm_operations_attention {int(operations.get('attention', 0))}",
            "# HELP mpvm_operations Operations in the visible history by status.",
            "# TYPE mpvm_operations gauge",
        ]
        lines += [
            f'mpvm_operations{{status="{_label(status)}"}} {int(count)}'
            for status, count in sorted((operations.get("by_status") or {}).items())
        ]
        lines += [
            "# HELP mpvm_operations_by_kind Operations in the visible history by kind.",
            "# TYPE mpvm_operations_by_kind gauge",
        ]
        lines += [
            f'mpvm_operations_by_kind{{kind="{_label(kind)}"}} {int(count)}'
            for kind, count in sorted((operations.get("by_kind") or {}).items())
        ]
    if runtime is not None:
        for name, description in RUNTIME_GAUGES.items():
            if name in runtime:
                lines.extend((
                    f"# HELP mpvm_{name} {description}", f"# TYPE mpvm_{name} gauge",
                    f"mpvm_{name} {runtime[name]:.9g}",
                ))
    if series:
        _series(lines, series)
    return "\n".join(lines) + "\n"


@router.get("/api/metrics", include_in_schema=False)
def metrics(request: Request) -> PlainTextResponse:
    container = request.app.state.container
    expected = container.settings.metrics_token
    if not expected:
        raise HTTPException(404, detail="Not Found")
    scheme, _, supplied = (request.headers.get("authorization") or "").partition(" ")
    if scheme.lower() != "bearer" or not hmac.compare_digest(supplied.strip().encode(), expected.encode()):
        raise HTTPException(401, detail={"code": "METRICS_TOKEN_INVALID", "message": "Неверный токен метрик."})
    state = container.database_recovery.check()
    operations = None
    runtime = None
    series = None
    if state["ready"]:
        try:
            operations = container.repositories.operations.counters()
        except Exception:
            operations = None
        try:
            runtime = container.repositories.runtime_metrics()
            series = container.repositories.runtime_series()
        except Exception as exc:
            log_event("runtime", "metrics.unavailable", error=type(exc).__name__)
    connected = bool(container.session.client and container.session.access_token)
    return PlainTextResponse(
        render_metrics(database_ready=bool(state["ready"]), mpvm_connected=connected, operations=operations,
                       runtime=runtime, series=series),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )
