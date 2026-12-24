"""Verify admission, status recovery and replay against the test PostgreSQL."""
from unittest.mock import patch

import pytest
from pydantic import ValidationError

from app.api import schemas
from app.repositories import operations
from app.repositories.asset_cards import build_jobs
from app.repositories.scan_tasks import postprocess
from app.repositories.vm_workflows import VmWorkflowRepository

pytestmark = pytest.mark.integration


def job(identifier, asset):
    return {"job_id": identifier, "asset_id": asset, "operation": "create", "request": {"asset_id": asset}}


@pytest.mark.parametrize("batch", [
    [], [{}], [job("one", "a"), job("one", "b")], [job("one", "a"), job("two", "a")],
])
def test_bad_batch_is_rejected_before_registration(test_db, batch):
    with pytest.raises(ValueError):
        build_jobs.create_asset_card_build_jobs(batch)
    assert build_jobs.get_active_asset_card_build_job() is None


def test_recovery_preserves_batch_and_source_identities(test_db):
    assert build_jobs.get_asset_card_refresh_template("missing", "unknown") is None
    assert build_jobs.get_asset_card_refresh_template("missing") is None
    batch = [job("one", "a"), job("two", "b")]
    saved = build_jobs.create_asset_card_build_jobs(batch, batch_operation={
        "operation_id": "parent", "source_id": "batch",
    })
    assert len(saved) == 2
    assert build_jobs.create_asset_card_build_jobs([job("three", "c")]) is None
    assert build_jobs.get_asset_card_build_job("three") is None
    postprocess.create_scan_postprocess_run("run", mp_task_id="task", started_from="test", options={})
    assert operations.get_operation("parent", sync_sources=True)["result"]["job_ids"] == ["one", "two"]
    assert operations.get_operation("run", sync_sources=True)["kind"] == "scan_postprocess"
    found = operations.list_operations(kind="asset_card_build", status="queued", sort_by="status")
    assert {row["operation_id"] for row in found["rows"]} == {"one", "two"}


def test_workflow_replay_handles_concurrent_winner_and_rejects_reuse(test_db):
    repo = VmWorkflowRepository()
    values = {"kind": "scan", "request": {"task_id": "fixture"}, "idempotency_key": "id", "requested_by": "test"}
    workflow, replay = repo.create(**values)
    assert not replay
    key = workflow["workflow_id"]
    assert repo.list(status="queued", kind="scan")["rows"][0]["workflow_id"] == key
    assert repo.update_run(key, unknown_field=1)["workflow_id"] == key
    assert repo.campaign_targets("00000000-0000-0000-0000-000000000000") is None
    with patch.object(repo, "by_idempotency_key", side_effect=[None, None, workflow]):
        existing, replay = repo.create(**values)
        assert replay and existing["workflow_id"] == key
    for changes in ({"kind": "verification"}, {"retry_of": "other"}, {"request": {"task_id": "other"}}):
        with pytest.raises(ValueError):
            repo.create(**{**values, **changes})


def test_invalid_input_never_reaches_workers():
    assert not schemas.TaskTriggerParameters().isEnabled
    with pytest.raises(ValidationError):
        schemas.DeniedScanPeriod(daysOfWeek=["monday"])
    assert schemas.VulnerabilityReportRequest(asset_ids=None).asset_ids == []
    with pytest.raises(ValidationError):
        schemas.VulnerabilityReportRequest(asset_ids="one")
    for value in ("one", [1], ["  "], ["a", "b", "c"]):
        with pytest.raises(ValidationError):
            schemas.AssetCardBuildBatchJobRequest(asset_ids=value)
    with pytest.raises(ValidationError):
        schemas.VulnerabilityXlsxReportRequest(asset_id=" ")
