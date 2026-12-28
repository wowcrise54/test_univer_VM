from collections import Counter, defaultdict
from threading import Event
from uuid import uuid4

import pytest

from app import telemetry
from app.api import health
from app.persistence.connection import connect
from app.repositories import jobs, runtime_metrics, runtime_nodes
from app.services.workflow_engine import WorkflowEngine


def test_histograms_are_cumulative_per_queue_and_cover_slow_tail(test_db, monkeypatch):
    monkeypatch.setattr(telemetry, "_buckets", Counter())
    monkeypatch.setattr(telemetry, "_counts", Counter())
    monkeypatch.setattr(telemetry, "_sums", defaultdict(float))
    telemetry.observe("workflow", 0.005)
    telemetry.observe("workflow", 4000)
    runtime_nodes.heartbeat(uuid4(), "worker")
    with connect() as conn:
        key = jobs.enqueue(conn, "assessment", "hidden-dedup", {"asset_id": "private-host"})
        conn.execute("UPDATE runtime_jobs SET queued_at=now()-interval '30 seconds' WHERE id=%s", (key,))
    assert WorkflowEngine(jobs, {"assessment": lambda job, stop: None}).work_once(Event())
    data = telemetry.snapshot()
    assert any("bucket" in key for key in data)
    series = runtime_metrics.series()
    body = health.render_metrics(database_ready=True, mpvm_connected=False, operations=None, series=series)
    assert "# TYPE mpvm_workflow_latency_seconds histogram" in body
    assert 'mpvm_workflow_latency_seconds_bucket{le="+Inf"}' in body
    assert 'mpvm_job_wait_seconds_count{queue="assessment"} 1' in body
    assert 'mpvm_job_wait_seconds_bucket{queue="assessment",le="10"} 0' in body
    assert 'mpvm_job_wait_seconds_bucket{queue="assessment",le="60"} 1' in body
    assert 'mpvm_job_wait_seconds_bucket{queue="assessment",le="+Inf"} 1' in body
    assert "private-host" not in body and "hidden-dedup" not in body


def test_projection_lag_is_measured_independently_and_has_bounded_labels(test_db):
    with connect() as conn:
        conn.execute("""
            INSERT INTO runtime_outbox(topic,asset_id,created_at) VALUES
            ('AssetInventoryUpdated','hidden',now()-interval '90 seconds'),
            ('RiskCasesChanged','hidden',now()-interval '30 seconds'),
            ('OperationChanged','hidden',now()-interval '10 seconds'),
            ('private-topic','hidden',now()-interval '2 days')
        """)
        jobs.enqueue(conn, "unknown-kind", "unknown", {})
    result = runtime_metrics.series()
    assert result["lag"]["inventory"] == pytest.approx(90, abs=5)
    assert result["lag"]["risk"] == pytest.approx(30, abs=5)
    assert result["lag"]["operations"] == pytest.approx(10, abs=5)
    assert result["lag"]["catalog"] == 0
    body = health.render_metrics(database_ready=True, mpvm_connected=False, operations=None, series=result)
    assert "unknown-kind" not in body and "private-topic" not in body
    assert 'mpvm_projection_oldest_seconds{projection="risk"}' in body
    assert 'mpvm_queue_depth{queue="other"} 1' in body


def test_http_traceparent_survives_scheduling_in_another_context(test_db):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from app.api.middleware import diagnostic_http_middleware
    from app.bootstrap import runtime

    app = FastAPI()
    app.middleware("http")(diagnostic_http_middleware)

    @app.post("/enqueue")
    def enqueue():
        return {"job_id": jobs.submit_singleton("backfill", {})}

    incoming = "00-0123456789abcdef0123456789abcdef-1234567890abcdef-01"
    with runtime.scope():
        response = TestClient(app).post("/enqueue", headers={"traceparent": incoming})
    assert response.status_code == 200
    assert response.headers["x-trace-id"] == incoming.split("-")[1]
    job = jobs.claim(["backfill"])
    assert job["traceparent"] == response.headers["traceparent"]
    assert job["traceparent"] != incoming


def test_http_producer_outbox_and_worker_are_one_trace(test_db, monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

    from app import tracing
    from app.api.middleware import diagnostic_http_middleware
    from app.bootstrap import runtime
    from app.diagnostics import current_trace_id
    from app.repositories.asset_cards import cards

    exported = InMemorySpanExporter()
    provider = TracerProvider(shutdown_on_exit=False)
    provider.add_span_processor(SimpleSpanProcessor(exported))
    monkeypatch.setattr(tracing, "tracer", lambda: provider.get_tracer("test"))
    app = FastAPI()
    app.middleware("http")(diagnostic_http_middleware)

    @app.post("/fixture/{item}")
    def write(item: str):
        cards.upsert_asset_card({"asset_id": item})
        return {"ok": True}

    incoming = "00-0123456789abcdef0123456789abcdef-1234567890abcdef-01"
    with runtime.scope():
        response = TestClient(app).post("/fixture/never-export-me", headers={"traceparent": incoming})
    assert response.status_code == 200
    assert response.headers["x-trace-id"] == incoming.split("-")[1]
    assert jobs.dispatch() == 1
    trace_ids = []
    worker = WorkflowEngine(jobs, {"assessment": lambda job, stop: trace_ids.append(current_trace_id())})
    assert worker.work_once(Event())
    assert trace_ids == [incoming.split("-")[1]]
    spans = exported.get_finished_spans()
    parent = next(span for span in spans if span.name == "http.request")
    child = next(span for span in spans if span.name == "job.assessment")
    assert parent.parent.span_id == int("1234567890abcdef", 16)
    assert child.parent.span_id == parent.context.span_id
    assert child.context.trace_id == parent.context.trace_id
    assert all("never-export-me" not in span.to_json() for span in spans)
    provider.shutdown()
