from threading import Event

from app.persistence.connection import connect
from app.repositories import jobs
from app.repositories.vm_workflows import VmWorkflowRepository
from app.services.job_runtime import work_once


def test_late_executor_cannot_resurrect_cancelled_or_completed_workflow(test_db):
    repository = VmWorkflowRepository()
    run, _ = repository.create(kind="scan", request={"task_id": "test"}, requested_by="operator")
    key = run["workflow_id"]
    repository.request_cancel(key)
    assert repository.update_run(key, status="running")["status"] == "cancelling"
    assert repository.update_run(key, status="completed")["status"] == "cancelling"
    repository.update_run(key, status="cancelled")
    original = repository.get(key)
    repository.update_step(key, "scan", status="running")
    assert repository.update_run(key, status="running", stage="scan") == original
    assert repository.update_run(key, progress_percent=99) == original


def test_newer_contract_is_not_misinterpreted_by_old_worker(test_db):
    with connect() as conn:
        key = jobs.enqueue(conn, "assessment", "future", {})
        conn.execute("UPDATE runtime_jobs SET payload_version=2 WHERE id=%s", (key,))
    assert work_once(Event())
    with connect() as conn:
        row = conn.execute("SELECT state,attempts,errors FROM runtime_jobs WHERE id=%s", (key,)).fetchone()
    assert row["state"] == "failed" and row["attempts"] == 1
    assert row["errors"][-1]["error"] == "unsupported_payload_version"


def test_batch_child_reads_preserve_input_order_and_only_load_history_at_completion(test_db):
    from app.repositories import operations

    for key in ["a", "b"]:
        operations.register_operation(key, kind="scan_postprocess", source_id=key, status="running")
    assert operations.workflow_children(["absent"]) == []
    partial = operations.workflow_children(["b", "a"])
    assert {row["operation_id"] for row in partial} == {"a", "b"}
    assert all("events" not in row for row in partial)
    for key in ["a", "b"]:
        operations.register_operation(key, kind="scan_postprocess", source_id=key, status="completed", progress_percent=100)
    expected = [operations.get_operation(key) for key in ["b", "a"]]
    assert operations.workflow_children(["b", "a"]) == expected


def test_workflow_poll_only_synchronizes_requested_scan_rows(test_db):
    from app.repositories import operations
    from app.repositories.scan_tasks import postprocess

    for key in ["a", "b"]:
        postprocess.create_scan_postprocess_run(key, mp_task_id="task-"+key, started_from="2026-01-01", options={})
    with connect() as conn:
        conn.execute("UPDATE scan_postprocess_runs SET status='completed',updated_at='2030-01-01' WHERE run_id IN ('a','b')")
    (item,) = operations.workflow_children(["a"])
    assert item["operation_id"] == "a" and item["status"] == "completed"
    assert operations.get_operation("b")["status"] != "completed"
