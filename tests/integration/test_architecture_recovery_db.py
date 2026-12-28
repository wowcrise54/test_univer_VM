from unittest.mock import Mock

import pytest

from app.persistence.connection import connect
from app.repositories import execution, jobs
from app.repositories.asset_cards import cards
from app.repositories.external_operations import ReviewRequired
from app.repositories.passports import catalog
from app.repositories.scan_tasks import postprocess
from app.services import asset_removal

pytestmark = pytest.mark.integration


def test_unknown_removal_is_not_replayed_or_overlapped(test_db):
    client = Mock()
    client.remove_assets.side_effect = TimeoutError()
    with pytest.raises(ReviewRequired):
        asset_removal.start(client, "test", ["a", "b"], "export:1")
    with pytest.raises(ReviewRequired):
        asset_removal.start(client, "test", ["a", "b"], "export:1")
    with pytest.raises(ReviewRequired):
        asset_removal.start(client, "test", ["b"], "scan:2:1")
    client.remove_assets.assert_called_once()
    assert jobs.dashboard(None, None)["outbox"]["manual_reviews"] == 1


def test_resume_after_remote_acceptance_before_local_item_update(test_db):
    client = Mock()
    client.remove_assets.return_value = "accepted"
    key = "scan:1:2"
    assert asset_removal.start(client, "test", ["a"], key) == "accepted"
    assert asset_removal.start(client, "test", ["a"], key, resume_only=True) == "accepted"
    client.remove_assets.assert_called_once()
    asset_removal.record_result(key, "accepted", False, {"status": "running"})
    with pytest.raises(ReviewRequired):
        asset_removal.start(client, "test", ["a"], "export:1")
    asset_removal.record_result(key, "accepted", True, {})
    with connect() as conn:
        assert conn.execute("SELECT state FROM external_operations").fetchone()["state"] == "completed"


def test_second_owner_cannot_recover_active_work(test_db):
    first = execution.EmbeddedOwner()
    second = execution.EmbeddedOwner()
    try:
        first.acquire()
        with pytest.raises(RuntimeError, match="already active"):
            second.acquire()
        with pytest.raises(RuntimeError, match="already active"):
            postprocess.release_scan_postprocess_leases()
        first.close()
        second.acquire()
    finally:
        first.close()
        second.close()


def test_stale_scan_cannot_finish_or_remove(test_db):
    postprocess.create_scan_postprocess_run("run", mp_task_id="task", started_from="test", options={})
    assert postprocess.claim_scan_postprocess_run("run", "first")
    assert not postprocess.renew_scan("run", "first")
    postprocess.release_scan_postprocess_leases()
    assert postprocess.claim_scan_postprocess_run("run", "second") is None
    with connect() as conn:
        conn.execute("UPDATE scan_postprocess_runs SET lease_until=now() WHERE run_id='run'")
    with pytest.raises(postprocess.OwnershipLost):
        postprocess.renew_scan("run", "first")
    assert postprocess.claim_scan_postprocess_run("run", "second")
    handle = postprocess.owner.set(("run", "first"))
    client = Mock()
    try:
        with pytest.raises(postprocess.OwnershipLost):
            cards.upsert_asset_card({"asset_id": "obsolete"})
        assert not cards.asset_card_exists("obsolete")
        with pytest.raises(RuntimeError, match="ownership lost"):
            postprocess.finish_scan_postprocess_run("run", status="completed", stage="completed")
        with pytest.raises(RuntimeError, match="ownership lost"):
            asset_removal.start(client, "test", ["a"], "scan:run:1")
        client.remove_assets.assert_not_called()
    finally:
        postprocess.owner.reset(handle)


def test_other_process_catalog_write_invalidates_total_and_schedules_analysis(test_db):
    assert catalog.list_vulnerability_passports(limit=1)["total"] == 0
    with connect() as conn:
        conn.execute("""INSERT INTO vulnerability_passports(internal_id,first_seen,last_seen)
            VALUES('other','2026-10-01','2026-10-01')""")
    assert catalog.list_vulnerability_passports(limit=1)["total"] == 1
    assert jobs.dispatch() == 1
    assert jobs.dispatch() == 0
    assert jobs.claim(["analytics"])
