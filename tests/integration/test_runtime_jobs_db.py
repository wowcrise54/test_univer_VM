from concurrent.futures import ThreadPoolExecutor
from threading import Event

import pytest

from app import db
from app.persistence.connection import connect
from app.repositories import jobs
from app.services import job_runtime


def test_alert_window_and_manual_retry(test_db):
    with connect() as conn:
        key = jobs.enqueue(conn, "test", "retry", {})
        conn.execute("""
            UPDATE runtime_jobs SET state='failed',attempts=5,finished_at=now()-interval '25 hours',
                errors=jsonb_build_array(jsonb_build_object('error','lease_expired')) WHERE id=%s
        """, (key,))
    assert not any(job_runtime.job_alerts(set())["counts"].values())
    assert jobs.control(key, "retry", jobs.dashboard("failed", None)["rows"][0]["version"])
    assert not any(job_runtime.job_alerts(set())["counts"].values())
    assert jobs.claim(["test"])
    assert not any(job_runtime.job_alerts(set())["counts"].values())


def test_inventory_event_rollback_and_delivery(test_db):
    with pytest.raises(ValueError), connect() as conn:
        jobs.inventory_updated(conn, "rolled-back")
        raise ValueError
    assert jobs.dispatch() == 0
    db.upsert_asset_card(
        {
            "asset_id": "inventory-a",
            "root": {"objectId": "inventory-a", "data": {"osName": "Debian", "osVersion": "12"}},
            "collections": [],
        }
    )
    assert jobs.dispatch() == 1
    assert jobs.dispatch() == 0
    assert job_runtime.work_once(Event())
    assert job_runtime.work_once(Event(), kinds=["remediation_batch"])
    assert not job_runtime.work_once(Event())
    with connect() as conn:
        assert conn.execute("SELECT kind,state,progress FROM runtime_jobs ORDER BY kind").fetchall() == [
            {"kind": "assessment", "state": "done", "progress": 100},
            {"kind": "remediation_batch", "state": "done", "progress": 100},
        ]
        assert conn.execute("SELECT asset_id FROM wazuh_asset_assessments").fetchone()["asset_id"] == "inventory-a"


def test_concurrent_claim_and_recovery(test_db):
    with connect() as conn:
        key = jobs.enqueue(conn, "test", "one", {})
        assert jobs.enqueue(conn, "test", "one", {}) == key
    with ThreadPoolExecutor(4) as pool:
        claimed = list(pool.map(lambda _: jobs.claim(["test"]), range(4)))
    (first,) = [job for job in claimed if job]
    assert jobs.renew(first, 42)
    with connect() as conn:
        conn.execute("UPDATE runtime_jobs SET lease_until=now()-interval '1 minute'")
    assert job_runtime.job_alerts(set())["counts"] == {"failed": 0, "stalled": 1, "recovering": 0}
    assert [row["id"] for row in job_runtime.alert_jobs("stalled")["rows"]] == [key]
    assert not job_runtime.alert_jobs("recovering")["rows"]
    assert not jobs.renew(first)
    jobs.maintain()
    assert job_runtime.job_alerts(set())["counts"] == {"failed": 0, "stalled": 0, "recovering": 1}
    assert [row["id"] for row in job_runtime.alert_jobs("recovering")["rows"]] == [key]
    assert not job_runtime.alert_jobs("stalled")["rows"]
    second = jobs.claim(["test"])
    assert second["attempts"] == 2
    assert not jobs.settle(first)
    assert jobs.cancel(key)
    assert not any(job_runtime.job_alerts(set())["counts"].values())
    assert not jobs.settle(second)


def test_failed_alert_filters_before_pagination(test_db):
    with connect() as conn:
        recent = jobs.enqueue(conn, "test", "recent", {})
        old = jobs.enqueue(conn, "test", "old", {})
        conn.execute("UPDATE runtime_jobs SET state='failed',finished_at=now() WHERE id=%s", (recent,))
        conn.execute("UPDATE runtime_jobs SET state='failed',finished_at=now()-interval '25 hours' WHERE id=%s", (old,))
        for i in range(55):
            jobs.enqueue(conn, "test", f"other-{i}", {})
    response = job_runtime.alert_jobs("failed")
    assert response["counts"] == {"failed": 1}
    assert [row["id"] for row in response["rows"]] == [recent]
    assert not job_runtime.alert_jobs("failed", before=recent)["rows"]
    assert not response["more"]


def test_dependency_priority_and_retry(test_db):
    with connect() as conn:
        parent = jobs.enqueue(conn, "test", "one", {}, priority=3)
        child = jobs.enqueue(conn, "test", "two", {}, priority=4, depends_on=parent)
        other = jobs.enqueue(conn, "test", "other", {})
    job = jobs.claim(["test"])
    assert job["id"] == parent
    assert jobs.settle(job, "ValueError")
    assert jobs.claim(["test"])["id"] == other
    with connect() as conn:
        conn.execute("UPDATE runtime_jobs SET available_at=now()")
    retry = jobs.claim(["test"])
    assert retry["errors"][0]["error"] == "ValueError"
    assert jobs.settle(retry)
    assert jobs.claim(["test"])["id"] == child


def test_scheduler_and_crash_limit(test_db, monkeypatch):
    job_runtime.schedule()
    job_runtime.schedule()
    with connect() as conn:
        assert conn.execute("SELECT count(*) AS n FROM runtime_jobs WHERE kind='audit_retention'").fetchone()["n"] == 1
    monkeypatch.setattr(jobs, "MAX_ATTEMPTS", 1)
    job = jobs.claim(["sweep"])
    with connect() as conn:
        jobs.enqueue(conn, "test", "dependent", {}, depends_on=job["id"])
    jobs.settle(job, "RuntimeError")
    jobs.maintain()
    with connect() as conn:
        assert conn.execute("SELECT state FROM runtime_jobs WHERE kind='test'").fetchone()["state"] == "cancelled"


def test_maintenance_and_backlog_coalescing(test_db):
    with ThreadPoolExecutor(4) as pool:
        keys = list(pool.map(lambda _: jobs.submit_singleton("backfill", {}), range(4)))
    assert len(set(keys)) == 1
    jobs.submit_singleton("remediation", {"stale_days": 14})
    jobs.schedule_assessments("first", ["a", "b"])
    jobs.schedule_assessments("next", ["b", "c"])
    for _ in range(5):
        assert job_runtime.work_once(Event())
    assert not job_runtime.work_once(Event())
    with connect() as conn:
        assert conn.execute("SELECT count(*) AS n FROM runtime_jobs WHERE state='done'").fetchone()["n"] == 5


def test_interrupted_job_keeps_attempt_budget(test_db):
    key = jobs.submit_singleton("backfill", {})
    stop = Event()
    stop.set()
    assert job_runtime.work_once(stop)
    retry = jobs.claim(["backfill"])
    assert retry["id"] == key
    assert retry["attempts"] == 1


def test_dispatch_rolls_back_on_enqueue_error(test_db, monkeypatch):
    with connect() as conn:
        jobs.inventory_updated(conn, "asset")
    original = jobs.enqueue

    def fail(*args, **kwargs):
        original(*args, **kwargs)
        raise RuntimeError

    with monkeypatch.context() as patch:
        patch.setattr(jobs, "enqueue", fail)
        with pytest.raises(RuntimeError):
            jobs.dispatch()
    assert jobs.claim(["assessment"]) is None
    assert jobs.dispatch() == 1
