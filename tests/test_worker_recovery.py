from threading import Event
from unittest.mock import Mock, patch

import pytest

from app.mpvm_identity import Principal, current
from app.services import removal_recovery, scan_lease


def test_stopped_heartbeat_does_not_renew_after_waking_for_finalization():
    lease = scan_lease.Lease("run", "worker", Event())
    token = scan_lease._current.set(lease)
    try:
        with (
            patch.object(lease.done, "wait", side_effect=lambda _: scan_lease.stop_heartbeat()),
            patch.object(scan_lease.postprocess, "renew_scan") as renew,
        ):
            lease.heartbeat()
        assert lease.done.is_set() and not lease.draining.is_set()
        renew.assert_not_called()
    finally:
        scan_lease._current.reset(token)


@pytest.mark.parametrize("outcome", [True, False, ConnectionError("disconnected")])
def test_heartbeat_distinguishes_cancellation_and_loss(outcome):
    wake = Event()
    lease = scan_lease.Lease("run", "worker", wake)
    with (
        patch.object(lease.done, "wait", side_effect=[False, True]),
        patch.object(scan_lease.postprocess, "renew_scan", side_effect=[outcome]) as renew,
        patch.object(scan_lease, "log_exception"),
    ):
        lease.heartbeat()
    renew.assert_called_once_with("run", "worker")
    assert wake.is_set() == bool(outcome)
    assert lease.draining.is_set() == isinstance(outcome, Exception)


@pytest.mark.parametrize("allowed", [False, True])
def test_personal_removal_checks_are_bound_to_the_authorized_owner(allowed):
    row = {
        "execution_identity": "original", "user_id": 41, "request_key": "export:1",
        "operation_id": "id", "endpoint": "https://fixture.invalid:443", "version": 4,
    }
    api = Mock()
    api.auth.api_url = "https://fixture.invalid"

    def read_status(*args):
        assert current.get() == Principal(41, "original")
        return {"status": "completed"}

    api.get_asset_removal_operation.side_effect = read_status
    with (
        patch.object(removal_recovery.execution, "may_execute", return_value=allowed) as access,
        patch.object(removal_recovery, "require_mpvm", return_value=(api, "synthetic")) as connect,
        patch.object(removal_recovery.journal, "checked") as checked,
        patch.object(removal_recovery.journal, "finish") as finish,
    ):
        before = current.get()
        removal_recovery.check(row)
        assert current.get() is before
        access.assert_called_once_with(41, "original", "assets.read")
        if allowed:
            finish.assert_called_once_with("export:1", "id", True)
            api.session.close.assert_called_once()
        else:
            checked.assert_called_once_with("export:1", 4, "awaiting_auth")
            connect.assert_not_called()
        api.remove_assets.assert_not_called()


def test_recovery_continues_after_a_failed_status_read():
    first = {"request_key": "a", "version": 1}
    second = {"request_key": "b", "version": 2}
    with (
        patch.object(removal_recovery.journal, "claim_checks", return_value=[first, second]),
        patch.object(removal_recovery.journal, "checked") as checked,
        patch.object(removal_recovery, "log_exception"),
        patch.object(removal_recovery, "check", side_effect=[TimeoutError(), None]) as check,
    ):
        removal_recovery.reconcile(Event())
        checked.assert_called_once_with("a", 1, "unavailable")
        assert check.call_args.args == (second,)
        stop = Event()
        stop.set()
        removal_recovery.reconcile(stop)
        assert check.call_count == 2
