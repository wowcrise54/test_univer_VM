from unittest.mock import Mock

from app.services import circl_sync


def test_watch_advisories_retries_partial_cycle_and_stops(monkeypatch):
    session = Mock()
    stop = Mock()
    stop.is_set.side_effect = [False, False, False, False, True]
    refresh = Mock(side_effect=[False, True])
    monkeypatch.setattr(circl_sync.circl_osv, "synchronize", refresh)
    monkeypatch.setattr(circl_sync, "synchronize", Mock(side_effect=AssertionError))
    circl_sync.watch_advisories(session, stop)
    assert refresh.call_count == 2
    assert stop.wait.call_count == 2
    stop.wait.assert_called_with(circl_sync.UPDATE_INTERVAL)


def test_watch_advisories_cancel_during_cycle(monkeypatch):
    stop = Mock()
    stop.is_set.side_effect = [False, True]
    refresh = Mock(return_value=False)
    monkeypatch.setattr(circl_sync.circl_osv, "synchronize", refresh)
    circl_sync.watch_advisories(Mock(), stop)
    refresh.assert_called_once()
    stop.wait.assert_not_called()
