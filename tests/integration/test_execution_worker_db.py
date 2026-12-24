import os
import subprocess
import sys
import time

import pytest

from app import main
from app.automations.repository import AutomationRepository
from app.execution_worker import Consumer
from app.mpvm_identity import Principal, current
from app.repositories import execution, passport_refresh
from app.repositories import personal_sessions as store
from app.repositories.scan_tasks import postprocess
from app.services import execution_mode, scan_postprocess
from tests.integration.test_automation_repository_lifecycle_db import _published_runbook
from tests.integration.test_personal_sessions_db import login

pytest_plugins = ["tests.integration.test_personal_sessions_db"]


@pytest.mark.parametrize("change", ["none", "configuration", "permission", "cancel"])
def test_offline_start_recovers_only_valid_work(users, monkeypatch, tmp_path, change):
    (owner, client), _ = users
    monkeypatch.setenv("MPVM_EXTERNAL_EXECUTION", "1")
    monkeypatch.setattr(execution_mode, "SOCKET", str(tmp_path / "offline.sock"))
    login(client, "alpha")
    main.db.record_scan_task(mp_task_id="task", payload={"name": "initial"}, status="saved")
    path = "/api/scanner-tasks/task/start"
    headers = {"X-Idempotency-Key": "offline-test"}
    response = client.post(path, json={}, headers=headers)
    assert response.status_code == 202
    result = response.json()
    assert result["status"] == "queued"
    key = result["workflow_id"]
    assert client.post(path, json={}, headers=headers).json()["workflow_id"] == key
    assert client.post(path, json={"wait_for_finish": True}, headers=headers).status_code == 409
    service = main.CONTAINER.services.vm_workflows
    if change == "configuration":
        main.db.record_scan_task(mp_task_id="task", payload={"name": "changed"}, status="saved")
    if change == "permission":
        with main.db.connect() as conn:
            conn.execute("DELETE FROM app_user_roles WHERE user_id=%s", (owner,))
    if change == "cancel":
        service.cancel(key)
    received = []

    def start(task, options, workflow):
        received.append((current.get().user_id, task, workflow))
        return {"status": "started", "operation_id": "simulated"}

    monkeypatch.setenv("MPVM_EXECUTION_ROLE", "remote")
    monkeypatch.setattr(service, "scan_starter", start)
    monkeypatch.setattr(service, "_monitor", lambda *_: service.repository.update_run(key, status="completed"))
    worker = Consumer(main.CONTAINER)
    worker.next_cleanup = float("inf")
    worker.remote()
    for _ in range(100):
        if service.get(key)["status"] in {"completed", "failed", "cancelled"}:
            break
        time.sleep(0.05)
    assert service.get(key)["status"] == {"none": "completed", "cancel": "cancelled"}.get(change, "failed")
    assert received == ([(owner, "task", key)] if change == "none" else [])


def test_no_queue_after_uncertain_delivery(users, monkeypatch):
    (_, client), _ = users
    monkeypatch.setenv("MPVM_EXTERNAL_EXECUTION", "1")
    login(client, "alpha")
    monkeypatch.setattr(execution_mode.WorkerConnection, "connect", lambda self: None)
    def fail(*args, **kwargs):
        raise ConnectionResetError
    monkeypatch.setattr(execution_mode.WorkerConnection, "request", fail)
    main.db.record_scan_task(mp_task_id="task", payload={"name": "initial"}, status="saved")
    assert client.post("/api/scanner-tasks/task/start", json={}).status_code == 503
    with main.db.connect() as conn:
        assert not conn.execute("SELECT 1 FROM vm_workflow_runs").fetchone()


@pytest.mark.parametrize("cancel", [True, False])
def test_passport_handoff_survives_api_restart(users, monkeypatch, cancel):
    (owner, client), _ = users
    monkeypatch.setenv("MPVM_EXTERNAL_EXECUTION", "1")
    login(client, "alpha")
    path = "/api/vulnerability-passports/refresh-jobs"
    response = client.post(path)
    assert response.status_code == 202
    key = response.json()["job"]["operation_id"]
    assert passport_refresh.interrupt_active() == 0
    assert passport_refresh.interrupt_active(worker=True) == 0
    assert passport_refresh.get(key)["status"] == "queued"
    if cancel:
        assert client.post(f"{path}/{key}/cancel").status_code == 200
    called = []

    def refresh(identifier, payload, event):
        called.append((identifier, current.get().user_id, main.require_mpvm()[1]))
        passport_refresh.update(identifier, status="completed", stage="completed", percent=100, message="ok")

    monkeypatch.setattr("app.execution_worker.run_vulnerability_passport_refresh_job", refresh)
    worker = Consumer(main.CONTAINER)
    worker.next_cleanup = float("inf")
    worker.remote()
    if not cancel:
        worker.active[key].result(timeout=5)
    assert called == ([] if cancel else [(key, owner, "synthetic-alpha")])
    assert passport_refresh.get(key)["status"] == ("cancelled" if cancel else "completed")


def test_external_periodic_passport_cancel_and_restart(test_db, monkeypatch):
    from datetime import UTC, datetime

    from app.services.startup import database_startup_steps

    monkeypatch.setenv("MPVM_EXTERNAL_EXECUTION", "1")
    assert "passport_sync_scheduler" not in dict(database_startup_steps(main.runtime))
    job = passport_refresh.reserve_periodic({}, now=datetime.now(UTC), interval_seconds=60, identity="service")
    key = job["operation_id"]
    db = main.db
    db.create_vulnerability_passport_detail_job(
        "external-detail", requested_count=1, eligible_count=1, skipped_fresh_count=0, execution_identity="service",
    )
    assert passport_refresh.interrupt_active() == 0
    assert db.interrupt_active_vulnerability_passport_detail_jobs() == 0
    worker = Consumer(main.CONTAINER)
    worker.next_cleanup = float("inf")
    event = worker.runner.cancellations.register("passport-refresh", key)
    try:
        passport_refresh.request_cancel(key)
        worker.remote()
        assert event.is_set()
        assert not worker.active
    finally:
        worker.runner.cancellations.remove("passport-refresh", key)
    assert db.interrupt_active_vulnerability_passport_detail_jobs(worker=True) == 1
    assert passport_refresh.interrupt_active(worker=True) == 1
    assert passport_refresh.get(key)["status"] == "interrupted"


def test_card_dispatch(users, monkeypatch):
    (a, first), (_, second) = users
    monkeypatch.setenv("MPVM_EXTERNAL_EXECUTION", "1")
    login(first, "alpha")
    login(second, "beta")
    response = first.post("/api/asset-cards/build-jobs", json={"asset_id": "fixture"})
    assert response.status_code == 202, response.text
    key = response.json()["operation_id"]
    assert store.load(a)["binding"] not in response.text
    worker = Consumer(main.CONTAINER)
    worker.next_cleanup = float("inf")
    received = []

    def build(**kwargs):
        received.append((current.get().user_id, kwargs["token"], kwargs["request"]["asset_id"]))

    monkeypatch.setattr("app.execution_worker.run_asset_card_build_job", build)
    execution.recover_cards()
    worker.remote()
    worker.active[key].result(timeout=5)
    assert received == [(a, "synthetic-alpha", "fixture")]
    worker.reap()
    login(first, "different")
    worker.remote()
    assert not worker.active
    main.db.request_asset_card_build_job_cancel(key)
    worker.remote()
    assert main.db.get_asset_card_build_job(key)["status"] == "cancelled"
    assert current.get() is None


def test_resume_scan_as_owner(users, monkeypatch):
    (a, first), _ = users
    monkeypatch.setenv("MPVM_EXTERNAL_EXECUTION", "1")
    monkeypatch.setenv("MPVM_EXECUTION_ROLE", "remote")
    login(first, "alpha")
    identity = current.set(Principal(a, store.load(a)["binding"]))
    try:
        postprocess.create_scan_postprocess_run(
            "resume", mp_task_id="task", started_from="2026-12-15T00:00:00Z", options={},
        )
        assert postprocess.claim_scan_postprocess_run("resume", "lost")
    finally:
        current.reset(identity)
    with main.db.connect() as conn:
        conn.execute("UPDATE scan_postprocess_runs SET lease_until=now() WHERE run_id='resume'")
    postprocess.release_scan_postprocess_leases()
    received = []

    def monitor(**kwargs):
        received.append((current.get().user_id, kwargs["token"]))
        raise scan_postprocess.ReconnectRequired()

    monkeypatch.setattr(scan_postprocess, "monitor_successful_scan_jobs", monitor)
    worker = Consumer(main.CONTAINER)
    worker.next_cleanup = float("inf")
    worker.remote()
    for _ in range(100):
        if main.db.get_scan_postprocess_run("resume")["stage"] == "awaiting_auth":
            break
        time.sleep(0.05)
    assert received == [(a, "synthetic-alpha")]
    assert main.db.get_scan_postprocess_run("resume")["stage"] == "awaiting_auth"
    assert current.get() is None


def test_automation_handoff(test_db, monkeypatch):
    monkeypatch.setenv("MPVM_EXTERNAL_EXECUTION", "1")
    repository = AutomationRepository()
    runbook = _published_runbook(repository)
    service = main.get_automation_service()
    calls = []

    def step(*args):
        calls.append(current.get())
        return {}

    monkeypatch.setattr(service, "step_handler", step)
    token = current.set(Principal(1, "personal"))
    try:
        run = service.start_run(runbook["runbook_id"], idempotency_key="once")
        assert repository.get_run(run["run_id"])["status"] == "queued"
        worker = Consumer(main.CONTAINER)
        worker.automation(service)
        worker.automation(service)
        worker.active[run["run_id"]].result(timeout=5)
        worker.reap()
        worker.automation(service)
        assert calls == [None]
        assert repository.get_run(run["run_id"])["status"] == "completed"
        assert not worker.active
    finally:
        current.reset(token)


def test_bulk_restart_keeps_target_order_and_cancel(test_db):
    params = {"kind": "asset_card_bulk_refresh", "source_id": "bulk"}
    main.db.register_operation("bulk", **params, status="queued", stage="queued", execution_identity="service")
    assert execution.freeze_selection("bulk", ["one", "two"]) == ["one", "two"]
    assert execution.freeze_selection("bulk", ["two", "three"]) == ["one", "two"]
    main.db.register_operation("bulk", **params, status="cancelling", stage="cancelling")
    main.db.register_operation("bulk", **params, status="running", stage="refreshing")
    assert execution.pending_cards()[0]["worker_cancel"]
    worker = Consumer(main.CONTAINER)
    worker.next_cleanup = float("inf")
    worker.remote()
    assert main.db.get_operation("bulk")["status"] == "cancelled"


def test_leader_and_launch_barrier(test_db):
    with execution.leader("remote"), execution.leader("automation"):
        with pytest.raises(RuntimeError):
            execution.leader("remote")
    with execution.leader("remote"):
        assert not execution.cancellations()
    postprocess.create_scan_postprocess_run(
        "launch", mp_task_id="task", started_from="2026-12-15T00:00:00Z", options={}, launching=True,
    )
    assert not postprocess.list_resumable_scan_postprocess_runs()
    token = current.set(Principal(1, "other"))
    try:
        postprocess.release_launch("launch")
    finally:
        current.reset(token)
    assert not postprocess.list_resumable_scan_postprocess_runs()
    postprocess.release_launch("launch")
    assert postprocess.claim_scan_postprocess_run("launch", "worker")


def test_separate_process(users, tmp_path, monkeypatch):
    from app.repositories import runtime_nodes

    (a, first), _ = users
    login(first, "alpha")
    monkeypatch.setenv("MPVM_EXTERNAL_EXECUTION", "1")
    path = str(tmp_path / "worker.sock")
    monkeypatch.setattr(execution_mode, "SOCKET", path)
    code = """
import sys
from app import main
from app.services import execution_mode, scan_postprocess
execution_mode.SOCKET = sys.argv[1]
from app.api import execution
from app.execution_worker import run
from app.mpvm_identity import current
from app.services import mpvm_session
mpvm_session.configure_session_from_env = lambda: None
execution._start_scanner_task_request = lambda task, options, key: {
    "owner": current.get().user_id, "task": task, "key": key,
}
execution.build_asset_card_endpoint = lambda payload: {
    "owner": current.get().user_id, "asset": payload.asset_id,
}
run("remote")
"""
    process = subprocess.Popen([sys.executable, "-c", code, path])
    try:
        for _ in range(300):
            if process.poll() is not None or (os.path.exists(path) and "remote-worker" in runtime_nodes.execution_status()):
                break
            time.sleep(0.1)
        assert process.poll() is None
        assert runtime_nodes.execution_status()["remote-worker"]["state"] == "ok"
        response = first.post("/api/asset-cards/build", json={"asset_id": "synthetic"})
        assert response.status_code == 200, response.text
        assert response.json() == {"owner": a, "asset": "synthetic"}
        scan = first.post("/api/scanner-tasks/task/start", json={}, headers={"X-Idempotency-Key": "once"})
        assert scan.status_code == 202, scan.text
        assert scan.json() == {"owner": a, "task": "task", "key": "once"}
    finally:
        process.terminate()
        assert process.wait(timeout=10) == 0
    assert "remote-worker" not in runtime_nodes.execution_status()


def test_card_permission_is_rechecked_before_background_execution(users, monkeypatch):
    (owner, client), _ = users
    monkeypatch.setenv("MPVM_EXTERNAL_EXECUTION", "1")
    login(client, "alpha")
    response = client.post("/api/asset-cards/build-jobs", json={"asset_id": "sample"})
    key = response.json()["operation_id"]
    with main.db.connect() as conn:
        conn.execute("DELETE FROM app_user_roles WHERE user_id=%s", (owner,))
    monkeypatch.setattr("app.execution_worker.require_mpvm", lambda: pytest.fail("Permission revoked"))
    worker = Consumer(main.CONTAINER)
    worker.next_cleanup = float("inf")
    worker.remote()
    worker.active[key].result(timeout=5)
    assert main.db.get_asset_card_build_job(key)["status"] == "failed"
    assert main.db.get_operation(key)["status"] == "failed"
