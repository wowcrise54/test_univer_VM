"""Cross real service boundaries and verify committed state, including failure paths."""
from datetime import UTC, datetime, timedelta
from threading import Event

import psycopg
import pytest

from app.persistence.connection import connect
from app.repositories import jobs, operations, risk_projection, runtime_metrics
from app.repositories.asset_cards import cards
from app.repositories.remediation import RemediationRepository
from app.services import job_runtime
from app.services.remediation import RemediationService
from app.services.vm_workflows import VmWorkflowService
from tests.integration.test_remediation_repository_db import _asset_with_finding


def test_repeated_delivery_of_unchanged_evidence_preserves_version(test_db):
    _asset_with_finding()
    repo = RemediationRepository()
    repo.reconcile_asset("host-1", stale_days=7)
    original = repo.list()["rows"][0]
    with connect() as conn:
        jobs.inventory_updated(conn, "host-1")
    assert jobs.dispatch() == 1
    assert job_runtime.work_once(Event(), kinds=["remediation_batch"])
    assert repo.list()["rows"][0]["version"] == original["version"]
    with connect() as conn:
        conn.execute("DELETE FROM asset_card_vulnerabilities")
        conn.execute("""UPDATE asset_cards SET stats_json='{"complete":false}'""")
    assert repo.reconcile_asset("host-1", stale_days=7)["resolved"] == 0


def test_batch_checkpoints_survive_lease_expiry_and_only_retry_failed_assets(test_db, monkeypatch):
    for key in ("a", "b", "c"):
        cards.upsert_asset_card({"asset_id": key})
    parent = jobs.submit_singleton("remediation", {"stale_days": 7})
    monkeypatch.setattr(job_runtime, "BATCH_SIZE", 2)
    assert job_runtime.work_once(Event(), kinds=["remediation"])
    with connect() as conn:
        batches = conn.execute("SELECT payload FROM runtime_jobs WHERE kind='remediation_batch' ORDER BY id").fetchall()
        assert [row["payload"]["ids"] for row in batches] == [["a", "b"], ["c"]]
        assert conn.execute("SELECT payload FROM runtime_jobs WHERE id=%s", (parent,)).fetchone()["payload"]["after"] == "c"
    original = RemediationRepository.reconcile_asset
    visits = []

    def failing(self, key, **options):
        visits.append(key)
        if key == "b" and visits.count(key) == 1:
            raise OSError("transient")
        return original(self, key, **options)

    monkeypatch.setattr(RemediationRepository, "reconcile_asset", failing)
    assert job_runtime.work_once(Event(), kinds=["remediation_batch"])
    second = jobs.claim(["remediation_batch"])
    assert second["payload"]["ids"] == ["c"]
    with connect() as conn:
        conn.execute("UPDATE runtime_jobs SET lease_until=now() WHERE id=%s", (second["id"],))
        conn.execute("UPDATE runtime_jobs SET available_at=now() WHERE state='queued'")
    jobs.maintain()
    assert not jobs.settle(second)
    while job_runtime.work_once(Event(), kinds=["remediation_batch"]):
        pass
    assert sorted(visits) == ["a", "b", "b", "c"]
    with connect() as conn:
        assert conn.execute("SELECT count(*) n FROM runtime_jobs WHERE state='done'").fetchone()["n"] == 3


def test_parent_waits_for_children_and_cancellation_invalidates_their_leases(test_db, monkeypatch):
    monkeypatch.setattr(job_runtime, "BATCH_SIZE", 1)
    for key in ("a", "b"):
        cards.upsert_asset_card({"asset_id": key})
    parent = jobs.submit_singleton("remediation", {"stale_days": 7})
    assert job_runtime.work_once(Event(), kinds=["remediation"])
    assert jobs.submit_singleton("remediation", {"stale_days": 7}) == parent
    assert not job_runtime.work_once(Event(), kinds=["remediation"])
    first = jobs.claim(["remediation_batch"])
    assert jobs.cancel(parent)
    assert not jobs.renew(first)
    assert not jobs.settle(first)
    assert jobs.claim(["remediation_batch"]) is None
    with connect() as conn:
        assert conn.execute("SELECT count(*) n FROM runtime_jobs WHERE state='cancelled'").fetchone()["n"] == 3


def test_parent_retry_only_requeues_failed_batches(test_db, monkeypatch):
    monkeypatch.setattr(job_runtime, "BATCH_SIZE", 1)
    for key in ("a", "b"):
        cards.upsert_asset_card({"asset_id": key})
    parent = jobs.submit_singleton("remediation", {"stale_days": 7})
    assert job_runtime.work_once(Event(), kinds=["remediation"])
    assert job_runtime.work_once(Event(), kinds=["remediation_batch"])
    second = jobs.claim(["remediation_batch"])
    assert jobs.settle(second, "PermanentError", retryable=False)
    with connect() as conn:
        row = conn.execute("SELECT state,progress,xmin::text AS version FROM runtime_jobs WHERE id=%s", (parent,)).fetchone()
    assert row["state"] == "failed"
    assert row["progress"] == 50
    assert jobs.control(parent, "retry", row["version"])
    assert job_runtime.work_once(Event(), kinds=["remediation_batch"])
    assert not job_runtime.work_once(Event(), kinds=["remediation", "remediation_batch"])
    with connect() as conn:
        assert conn.execute("SELECT count(*) n FROM runtime_jobs WHERE state='done'").fetchone()["n"] == 3


def test_cancel_before_final_asset_checkpoint_rolls_back_reconciliation(test_db, monkeypatch):
    _asset_with_finding()
    with connect() as conn:
        key = jobs.enqueue(conn, "remediation_batch", "interrupt", {"ids": ["host-1"]})
    original = jobs.checkpoint_asset

    def cancel_between_updates(*args, **kwargs):
        assert jobs.cancel(key)
        return original(*args, **kwargs)

    monkeypatch.setattr(jobs, "checkpoint_asset", cancel_between_updates)
    assert job_runtime.work_once(Event(), kinds=["remediation_batch"])
    with connect() as conn:
        assert conn.execute("SELECT count(*) AS n FROM remediation_cases").fetchone()["n"] == 0
        assert conn.execute("SELECT count(*) AS n FROM remediation_case_events").fetchone()["n"] == 0


@pytest.mark.parametrize("selected", [True, False])
def test_one_failed_asset_cannot_pass_verification(selected):
    class Cases:
        def iter_asset_ids(self):
            return ["ok", "broken"]

        def reconcile_asset(self, asset_id, *, stale_days):
            if asset_id == "broken":
                raise OSError("sensitive driver detail")
            return {"created": 1, "resolved": 0, "reopened": 0}

    class Recorder:
        def update_step(self, _key, step, **data):
            if step == "reconcile":
                self.step = data

        def update_run(self, _key, **data):
            self.run = data

        def finalize_campaign_verification(self, _campaign, _workflow, failed_assets):
            self.failed = failed_assets

    recorder = Recorder()
    service = VmWorkflowService(recorder, None, RemediationService(Cases(), stale_days=14))
    request = {"asset_ids": ["ok", "broken"]} if selected else {}
    service._reconcile("w", {"request": request, "campaign_id": "c"}, [], [])
    assert recorder.run["status"] == "completed_with_errors"
    assert recorder.step["status"] == "failed"
    assert recorder.failed == ["broken"]
    assert recorder.run["result"]["reconciliation"]["created"] == 1
    assert "sensitive driver detail" not in str(recorder.run)


def test_card_history_failure_rolls_back_inventory_indexes_and_outbox(test_db):
    with connect() as conn:
        conn.execute("ALTER TABLE asset_card_history ADD CONSTRAINT reject_history CHECK(asset_id <> 'broken')")
    try:
        with pytest.raises(psycopg.errors.CheckViolation):
            cards.upsert_asset_card({"asset_id": "broken", "root": {"data": {"hostname": "broken"}}})
        with connect() as conn:
            for table in ("asset_cards", "asset_card_history", "asset_card_search_fields", "runtime_outbox"):
                assert conn.execute(f"SELECT 1 FROM {table} WHERE asset_id='broken'").fetchone() is None, table
    finally:
        with connect() as conn:
            conn.execute("ALTER TABLE asset_card_history DROP CONSTRAINT reject_history")


def test_outbox_recovers_between_save_and_reconciliation(test_db):
    cards.upsert_asset_card({"asset_id": "host", "stats": {"complete": True}})
    assert jobs.dispatch() == 1
    with connect() as conn:
        assert conn.execute("SELECT id FROM runtime_jobs WHERE kind='remediation_batch'").fetchone()
    assert job_runtime.work_once(Event(), kinds=["remediation_batch"])
    assert not job_runtime.work_once(Event(), kinds=["remediation_batch"])
    with connect() as conn:
        assert conn.execute("SELECT state FROM runtime_jobs WHERE kind='remediation_batch'").fetchone()["state"] == "done"


def test_old_source_cannot_reopen_a_completed_operation(test_db):
    now = datetime.now(UTC)
    for status, stamp in (("completed", now), ("running", now - timedelta(seconds=2))):
        operations.register_operation(
            "import:1", kind="pdql_export", source_id="1", status=status, stage=status,
            progress_percent=100 if status == "completed" else 25, updated_at=stamp.isoformat(),
        )
    with connect() as conn:
        assert conn.execute("SELECT status FROM operations").fetchone()["status"] == "completed"
        assert conn.execute("SELECT count(*) n FROM operation_events").fetchone()["n"] == 1


def test_operation_query_does_not_materialize_legacy_sources(test_db):
    with connect() as conn:
        conn.execute("INSERT INTO import_runs(source,started_at) VALUES ('synthetic',clock_timestamp()::text)")
    repo = operations.OperationsRepository()
    repo.list()
    repo.summary()
    repo.get("import:1")
    with connect() as conn:
        assert conn.execute("SELECT 1 FROM operations").fetchone() is None
        assert conn.execute("SELECT 1 FROM operation_events").fetchone() is None


def test_authorized_operation_gets_work_in_read_only_transactions(test_db, monkeypatch):
    from contextlib import contextmanager

    from app.persistence import connection
    from tests.integration.test_rbac_matrix_db import _create_user, _login

    _create_user("reviewer", "viewer")
    client = _login("reviewer")
    operations.register_operation("job", kind="pdql_export", source_id="1")
    original = connection.connect

    @contextmanager
    def read_only():
        with original() as conn:
            conn.execute("SET TRANSACTION READ ONLY")
            yield conn

    monkeypatch.setattr(connection, "connect", read_only)
    for path in ("/api/operations", "/api/operations/summary", "/api/operations/job"):
        assert client.get(path).status_code == 200


def test_delayed_first_publication_cannot_reverse_a_terminal_command(test_db):
    with connect() as conn:
        conn.execute("INSERT INTO import_runs(source,started_at) VALUES ('late',now()::text)")
    operations.register_operation("import:1", kind="pdql_export", source_id="1", status="failed", stage="failed")
    with connect() as conn:
        operations.project_pending(conn)
    assert operations.get_operation("import:1")["status"] == "failed"


def test_full_workflow_walk_uses_pages_with_a_fixed_upper_bound(test_db):
    repo = RemediationRepository()
    assert repo.asset_ids() == []
    initial = repo.snapshot_revision()
    with connect() as conn:
        conn.execute("INSERT INTO remediation_sla_policy(policy_id) VALUES (1) ON CONFLICT DO NOTHING")
    assert repo.snapshot_revision() > initial
    for key in ("a", "b", "c"):
        cards.upsert_asset_card({"asset_id": key})
    iterator = repo.iter_asset_ids(limit=2)
    assert next(iterator) == "a"
    assert next(iterator) == "b"
    with connect() as conn:
        conn.execute("DELETE FROM asset_cards WHERE asset_id='c'")
        conn.execute("INSERT INTO asset_cards(asset_id,first_seen,last_seen) VALUES ('d',now()::text,now()::text)")
    assert list(iterator) == []


def test_rekeyed_legacy_case_cannot_be_overwritten_by_start_for_old_key(test_db):
    _asset_with_finding()
    repo = RemediationRepository()
    repo.reconcile_asset("host-1", stale_days=7)
    with connect() as conn:
        conn.execute("UPDATE remediation_cases SET vulnerability_key='legacy:reassigned'")
    with pytest.raises(LookupError, match="FINDING_NOT_FOUND"):
        repo.start_for_finding(asset_id="host-1", vulnerability_key="id:vuln-1",
                              assignee=None, due_at=None, comment=None, resume_exception=False)
    with connect() as conn:
        assert conn.execute("SELECT vulnerability_key,status FROM remediation_cases").fetchall() == [
            {"vulnerability_key": "legacy:reassigned", "status": "open"}
        ]


def test_projection_coalesces_events_and_rejects_equal_timestamp_replays(test_db):
    with connect() as conn:
        stamp = datetime.now(UTC).isoformat()
        conn.execute("INSERT INTO import_runs(source,started_at) VALUES ('demo',%s)", (stamp,))
        conn.execute("UPDATE import_runs SET status='completed',finished_at=%s", (stamp,))
        pending = conn.execute("SELECT id FROM runtime_outbox WHERE topic='OperationChanged'").fetchall()
        assert len(pending) == 2
    with pytest.raises(RuntimeError), connect() as conn:
        operations.project_pending(conn)
        raise RuntimeError("interrupted before committing projection")
    assert operations.get_operation("import:1") is None
    with connect() as conn:
        assert operations.project_pending(conn) == 2
        assert operations.project_pending(conn) == 0
    item = operations.get_operation("import:1")
    assert item["status"] == "completed"
    assert [event["status"] for event in item["events"]] == ["completed"]
    with connect() as conn:
        revision = conn.execute("SELECT source_revision FROM operations").fetchone()["source_revision"]
    assert revision > 1
    stale = operations.register_operation(
        "import:1", kind="pdql_export", source_id="1", status="running", stage="running",
        source_revision=revision-1, updated_at=stamp,
    )
    assert stale["status"] == "completed"
    assert len(operations.get_operation("import:1")["events"]) == 1


def test_scheduler_publishes_operations_without_visitors_and_repairs_a_lost_signal(test_db):
    from uuid import uuid4

    node = uuid4()
    with connect() as conn:
        conn.execute("INSERT INTO import_runs(source,started_at) VALUES ('demo',clock_timestamp()::text)")
    job_runtime.scheduler_step(node)
    with connect() as conn:
        assert conn.execute("SELECT id FROM runtime_jobs WHERE kind='operations_projection'").fetchone()
    assert job_runtime.work_once(Event(), kinds=["operations_projection"])
    assert operations.get_operation("import:1") is not None
    with connect() as conn:
        conn.execute("UPDATE import_runs SET status='completed', finished_at=clock_timestamp()::text")
        conn.execute("DELETE FROM runtime_outbox WHERE topic='OperationChanged'")
        conn.execute("UPDATE runtime_leader SET next_tick=now()-interval '1 minute'")
        conn.execute("UPDATE runtime_jobs SET available_at=now() WHERE kind='operations_repair'")
    job_runtime.scheduler_step(node)
    assert job_runtime.work_once(Event(), kinds=["operations_repair"])
    assert operations.get_operation("import:1")["status"] == "completed"


def test_metric_and_reader_reject_obsolete_risk_model(test_db):
    risk_projection.refresh(Event(), force=True)
    with connect() as conn:
        conn.execute("UPDATE risk_projection SET model='previous-model'")
    assert risk_projection.read() is None
    assert runtime_metrics.collect()["risk_current"] == 0


def test_exhausted_projection_is_repaired_after_cooldown_without_retry_storm(test_db):
    risk_projection.refresh(Event(), force=True)
    with connect() as conn:
        conn.execute("UPDATE risk_projection SET model='previous-model'")
        risk_projection.schedule(conn)
    first = jobs.claim(["risk_projection"])
    assert jobs.settle(first, "TransientFailure", retryable=False)
    with connect() as conn:
        risk_projection.schedule(conn)
        assert conn.execute("SELECT 1 FROM runtime_jobs WHERE state='queued'").fetchone() is None
        conn.execute("UPDATE runtime_jobs SET finished_at=now()-interval '2 hours'")
        for _ in range(3):
            risk_projection.schedule(conn)
    assert job_runtime.work_once(Event(), kinds=["risk_projection"])
    assert risk_projection.read() is not None
    assert not job_runtime.work_once(Event(), kinds=["risk_projection"])


@pytest.mark.parametrize("kind", ["operations_projection", "risk_projection"])
def test_exhausted_repairs_stay_visible_for_manual_review(test_db, kind):
    if kind == "risk_projection":
        risk_projection.refresh(Event(), force=True)
    with connect() as conn:
        conn.execute("INSERT INTO import_runs(source,started_at) VALUES ('retry',now()::text)")
        conn.execute("UPDATE risk_projection SET model='previous-model'")
    schedule = risk_projection.schedule if kind == "risk_projection" else jobs.schedule_operations
    for _ in range(3):
        with connect() as conn:
            schedule(conn)
        row = jobs.claim([kind])
        assert row is not None
        assert jobs.settle(row, "PermanentError", retryable=False)
        with connect() as conn:
            conn.execute("UPDATE runtime_jobs SET finished_at=now()-interval '16 minutes'")
    with connect() as conn:
        schedule(conn)
    assert jobs.claim([kind]) is None
    assert job_runtime.job_alerts(set())["counts"]["failed"] == 3
    latest = jobs.dashboard("failed", None)["rows"][0]
    assert jobs.control(latest["id"], "retry", latest["version"])
    assert job_runtime.work_once(Event(), kinds=[kind])
    assert operations.get_operation("import:1") if kind == "operations_projection" else risk_projection.read()


def test_unpublished_source_updates_are_not_progress_notifications(test_db):
    before = operations.progress_snapshot()
    with connect() as conn:
        conn.execute("""
            INSERT INTO vulnerability_passport_detail_jobs (job_id,status,created_at,updated_at)
            VALUES ('queued','running',now()::text,now()::text)
        """)
    assert operations.progress_snapshot() == before
    with connect() as conn:
        operations.project_pending(conn)
    assert operations.progress_snapshot()["active"] == 1
