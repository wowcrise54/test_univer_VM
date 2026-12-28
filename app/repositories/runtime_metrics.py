"""Short, read-only aggregate queries for the protected Prometheus endpoint."""
from collections import Counter
from typing import Any

from .. import telemetry
from ..job_settings import TIMING
from ..persistence.connection import connect
from .database_budget import SLOT_NAMESPACE
from .risk_model import MODEL_VERSION
from .risk_projection import _SOURCE, CURRENT_SQL


def collect() -> dict[str, float]:
    with connect() as conn:
        counts = conn.execute("""
            SELECT count(*) FILTER (WHERE state='queued') AS jobs_queued,
                   count(*) FILTER (WHERE state='running') AS jobs_running,
                   count(*) FILTER (WHERE state='queued' AND attempts>0) AS retry_pending,
                   count(*) FILTER (WHERE state='running' AND lease_until<=now()) AS stuck_jobs,
                   coalesce(max(extract(epoch FROM now()-queued_at)) FILTER (WHERE state='queued'),0) AS queue_oldest_seconds
            FROM runtime_jobs
            -- Allow a bitmap OR of the queue and lease partial indexes.
            WHERE (state='queued' OR state='running') AND NOT (kind='remediation' AND payload ? 'planned')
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
                   coalesce(({CURRENT_SQL})::int,0) AS risk_current,
                   (SELECT count(*) FROM scan_postprocess_runs WHERE worker_id IS NOT NULL
                    AND lease_until<=now()) AS expired_scans,
                   (SELECT count(*) FROM mpvm_permits WHERE NOT running AND expires_at>now()) AS requests_waiting,
                   (SELECT count(*) FROM mpvm_permits WHERE running AND expires_at>now()) AS requests_running
            FROM ({_SOURCE}) p
        """, (MODEL_VERSION,)).fetchone()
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


def series() -> dict[str, Any]:
    """Fixed label sets only. Embedded workers and API share one process sample."""
    with connect() as conn:
        nodes = conn.execute("""
            SELECT metrics FROM runtime_nodes WHERE seen_at>now()-%s*interval '1 second' ORDER BY seen_at
        """, (TIMING.warning,)).fetchall()
        depths = conn.execute("""
            SELECT kind,count(*) AS depth,extract(epoch FROM now()-min(queued_at)) AS oldest
            FROM runtime_jobs WHERE state='queued' AND NOT (kind='remediation' AND payload ? 'planned') GROUP BY kind
        """).fetchall()
        signals = conn.execute("""
            SELECT topic,extract(epoch FROM now()-min(created_at)) AS age
            FROM runtime_outbox WHERE dispatched_at IS NULL GROUP BY topic
        """).fetchall()
        usage = conn.execute("""
            SELECT count(*) AS slots FROM pg_locks WHERE locktype='advisory' AND granted
            AND classid=%s AND objsubid=2 AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
        """, (SLOT_NAMESPACE,)).fetchone()
    samples = {row["metrics"]["process"]: row["metrics"] for row in nodes if "process" in row["metrics"]}
    samples[telemetry.PROCESS] = telemetry.snapshot()
    aggregate: Counter[str] = Counter()
    for sample in samples.values():
        aggregate.update(sample)
    queues = {name: {"depth": 0.0, "oldest": 0.0} for name in telemetry.QUEUES}
    for row in depths:
        item = queues[telemetry.queue_name(row["kind"])]
        item["depth"] += row["depth"]
        item["oldest"] = max(item["oldest"], float(row["oldest"]))
    ages = {row["topic"]: max(0.0, float(row["age"])) for row in signals}
    topics = {"inventory": "AssetInventoryUpdated", "catalog": "PassportCatalogUpdated",
              "operations": "OperationChanged", "risk": "RiskCasesChanged"}
    return {
        "queues": queues, "histograms": aggregate, "connections": usage["slots"] if usage else 0,
        "lag": {name: ages.get(topic, 0.0) for name, topic in topics.items()},
        "standbys": sum(int(row["metrics"].get("standby", 0)) for row in nodes),
    }
