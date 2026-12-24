"""Short, read-only aggregate queries for the protected Prometheus endpoint."""
from ..job_settings import TIMING
from ..persistence.connection import connect
from .risk_projection import _SOURCE


def collect() -> dict[str, float]:
    with connect() as conn:
        counts = conn.execute("""
            SELECT count(*) FILTER (WHERE state='queued') AS jobs_queued,
                   count(*) FILTER (WHERE state='running') AS jobs_running,
                   count(*) FILTER (WHERE state='queued' AND attempts>0) AS retry_pending,
                   count(*) FILTER (WHERE state='running' AND lease_until<=now()) AS stuck_jobs,
                   coalesce(max(extract(epoch FROM now()-queued_at)) FILTER (WHERE state='queued'),0) AS queue_oldest_seconds
            FROM runtime_jobs WHERE state IN ('queued','running')
        """).fetchone()
        samples = conn.execute("""
            SELECT coalesce(avg(greatest(0,extract(epoch FROM claimed_at-queued_at))),0) AS queue_wait_seconds,
                   count(*) FILTER (WHERE attempts>1) AS retries_1h,
                   count(*) FILTER (WHERE errors @> '[{"error":"lease_expired"}]') AS recoveries_1h
            FROM runtime_jobs WHERE claimed_at>=now()-interval '1 hour' AND claimed_at>=queued_at
        """).fetchone()
        signals = conn.execute(f"""
            SELECT (SELECT count(*) FROM runtime_outbox WHERE dispatched_at IS NULL) AS outbox_pending,
                   (SELECT count(*) FROM runtime_outbox WHERE dispatched_at IS NULL AND payload_version<>1)
                       AS outbox_unsupported,
                   (SELECT coalesce(max(extract(epoch FROM now()-created_at)),0)
                    FROM runtime_outbox WHERE dispatched_at IS NULL) AS projection_lag_seconds,
                   coalesce(source_revision-built_revision,source_revision) AS risk_revision_lag,
                   (built_revision IS NOT NULL AND source_revision=built_revision AND NOT expired)::int AS risk_current,
                   (SELECT count(*) FROM scan_postprocess_runs WHERE worker_id IS NOT NULL
                    AND lease_until<=now()) AS expired_scans,
                   (SELECT count(*) FROM mpvm_permits WHERE NOT running AND expires_at>now()) AS requests_waiting,
                   (SELECT count(*) FROM mpvm_permits WHERE running AND expires_at>now()) AS requests_running
            FROM ({_SOURCE}) p
        """).fetchone()
        nodes = conn.execute("""
            SELECT role,metrics FROM runtime_nodes WHERE seen_at>now()-%s*interval '1 second'
        """, (TIMING.warning,)).fetchall()
    assert counts and samples and signals
    result = {key: float(value) for key, value in {**counts, **samples, **signals}.items()}
    result["workers"] = sum(node["role"] == "worker" for node in nodes)
    result["schedulers"] = sum(node["role"] == "scheduler" for node in nodes)
    result["worker_capacity_used"] = sum(node["metrics"].get("busy", 0) for node in nodes)
    result["worker_capacity"] = sum(node["metrics"].get("slots", 0) for node in nodes)
    for metric, label in (
        ("request", "request_duration"), ("admission", "admission_wait"),
        ("db_pool_wait", "db_pool_wait"), ("workflow", "workflow_duration"),
    ):
        seconds = sum(node["metrics"].get(f"{metric}_seconds", 0) for node in nodes)
        count = sum(node["metrics"].get(f"{metric}_count", 0) for node in nodes)
        result[f"{label}_seconds"] = seconds / count if count else 0
    return result
