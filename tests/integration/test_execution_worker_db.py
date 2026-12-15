import os
import subprocess
import sys
import time

import pytest

from app import main
from app.automations.repository import AutomationRepository
from app.execution_worker import Consumer
from app.mpvm_identity import Principal, current
from app.repositories import execution
from app.repositories import personal_sessions as store
from app.repositories.scan_tasks import postprocess
from app.services import execution_mode, scan_postprocess
from tests.integration.test_automation_repository_lifecycle_db import _published_runbook
from tests.integration.test_personal_sessions_db import login

pytest_plugins = ["tests.integration.test_personal_sessions_db"]


def test_card_dispatch(users, monkeypatch):
    (a, first), (_, second) = users
    monkeypatch.setenv("MPVM_EXTERNAL_EXECUTION", "1")
    login(first, "alpha")
    login(second, "beta")
    response = first.post("/api/asset-cards/build-jobs", json={"asset_id": "fixture"})
    assert response.status_code == 202, response.text
    key = response.json()["operation_id"]
    assert store.load(a)["binding"] not in response.text
    worker = Consumer(main)
    worker.next_cleanup = float("inf")
    received = []

    def build(**kwargs):
        received.append((current.get().user_id, kwargs["token"], kwargs["request"]["asset_id"]))

    monkeypatch.setattr(main, "run_asset_card_build_job", build)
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
    postprocess.release_scan_postprocess_leases()
    received = []

    def monitor(**kwargs):
        received.append((current.get().user_id, kwargs["token"]))
        raise scan_postprocess.ReconnectRequired()

    monkeypatch.setattr(scan_postprocess, "monitor_successful_scan_jobs", monitor)
    worker = Consumer(main)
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
        worker = Consumer(main)
        worker.automation()
        worker.automation()
        worker.active[run["run_id"]].result(timeout=5)
        worker.reap()
        worker.automation()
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
    worker = Consumer(main)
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
main.configure_session_from_env = lambda: None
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
            if os.path.exists(path) or process.poll() is not None:
                break
            time.sleep(0.1)
        assert process.poll() is None
        response = first.post("/api/asset-cards/build", json={"asset_id": "synthetic"})
        assert response.status_code == 200, response.text
        assert response.json() == {"owner": a, "asset": "synthetic"}
        scan = first.post("/api/scanner-tasks/task/start", json={}, headers={"X-Idempotency-Key": "once"})
        assert scan.status_code == 202, scan.text
        assert scan.json() == {"owner": a, "task": "task", "key": "once"}
    finally:
        process.terminate()
        assert process.wait(timeout=10) == 0
