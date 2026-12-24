from threading import Event
from unittest.mock import Mock, patch

import pytest

from app.persistence.connection import connect
from app.repositories import external_operations as journal
from app.repositories.scan_tasks import postprocess
from app.services import asset_removal, removal_recovery, scan_lease

pytestmark = pytest.mark.integration


def create_claim():
    postprocess.create_scan_postprocess_run("run", mp_task_id="task", started_from="test", options={})
    assert postprocess.claim_scan_postprocess_run("run", "first")


def test_draining_is_not_cancellation_and_preserves_progress(test_db):
    create_claim()
    wake = Event()
    with scan_lease.hold("run", "first", wake):
        postprocess.update_scan_postprocess_run("run", stage="collecting")
        scan_lease.drain()
        assert wake.is_set()
        with pytest.raises(scan_lease.Interrupted):
            scan_lease.check()
        postprocess.checkpoint("run", "first")
    restarted = postprocess.claim_scan_postprocess_run("run", "new")
    assert restarted["stage"] == "collecting"
    assert not restarted["cancel_requested"]
    with connect() as conn:
        assert conn.execute("SELECT attempt FROM scan_postprocess_runs").fetchone()["attempt"] == 2


def test_cancel_before_reservation_blocks_delete_even_without_poll(test_db):
    create_claim()
    client = Mock()
    with scan_lease.hold("run", "first", Event()):
        postprocess.request_scan_postprocess_cancel("run")
        assert postprocess.renew_scan("run", "first")
        with pytest.raises(postprocess.OwnershipLost):
            asset_removal.start(client, "test", ["a"], "scan:run:1")
        client.remove_assets.assert_not_called()


@pytest.mark.parametrize("status,expected", [("finished", "completed"), ("failed", "failed"),
                                              ("processing", "submitted")])
def test_read_only_reconciliation_after_timeout(test_db, status, expected):
    client = Mock()
    client.auth.api_url = "https://fixture.invalid"
    client.remove_assets.return_value = "accepted"
    client.get_asset_removal_operation.return_value = {"status": status}
    asset_removal.start(client, "test", ["a"], "scan:run:1")
    with connect() as conn:
        conn.execute("UPDATE external_operations SET check_after=now()")
    with patch.object(removal_recovery, "require_mpvm", return_value=(client, "test")):
        removal_recovery.reconcile(Event())
        removal_recovery.reconcile(Event())
    client.remove_assets.assert_called_once()
    client.get_asset_removal_operation.assert_called_once_with("test", "accepted")
    with connect() as conn:
        row = conn.execute("SELECT state, checks FROM external_operations").fetchone()
        assert row == {"state": expected, "checks": 1}


def test_missing_id_and_foreign_endpoint_never_send_requests(test_db):
    client = Mock()
    client.auth.api_url = "https://other.invalid"
    with pytest.raises(journal.ReviewRequired):
        asset_removal.start(client, "test", ["a"], "scan:run:1", resume_only=True)
    journal.reserve("export:1", ["b"], endpoint="https://fixture.invalid:443")
    journal.submitted("export:1", "op")
    with connect() as conn:
        conn.execute("UPDATE external_operations SET check_after=now()")
    with patch.object(removal_recovery, "require_mpvm", return_value=(client, "test")):
        removal_recovery.reconcile(Event())
    client.remove_assets.assert_not_called()
    client.get_asset_removal_operation.assert_not_called()
    assert {row["result"] for row in journal.recent()} == {None, "endpoint_changed"}
