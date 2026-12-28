from unittest.mock import Mock, call

import pytest

from app.services import passport_link_repair as repair


@pytest.fixture(autouse=True)
def memory_progress(monkeypatch):
    monkeypatch.setattr(repair.link_progress, "load", lambda: ("repair", 0, 0, 0))
    monkeypatch.setattr(repair.link_progress, "save", lambda version, *_: version + 1)


def test_repair_retries_same_cursor_and_revisits_unmatched_rows(monkeypatch):
    scheduler = repair.PassportLinkRepairScheduler(Mock(), pause=0.1)
    review = Mock()
    monkeypatch.setattr(scheduler, "_review", review)
    batch = Mock(side_effect=[(5, 5, 3), None, RuntimeError("retry"), (5, 0, 0), (5, 2, 0)])
    monkeypatch.setattr(repair, "repair_missing_links", batch)
    monkeypatch.setattr(repair, "log_exception", Mock())
    events = Mock()
    monkeypatch.setattr(repair, "log_event", events)
    waits = []

    def wait(seconds):
        waits.append(seconds)
        if len(waits) == 5:
            scheduler.stop()

    monkeypatch.setattr(scheduler._stop, "wait", wait)
    scheduler._loop()
    assert batch.call_args_list == [call(0), call(5), call(5), call(5), call(0)]
    assert waits == [0.1, 30, 60, 3600, 0.1]
    events.assert_any_call("passport-link", "repair.completed", gaps=5, restored=3)
    review.assert_called_once_with()


def test_repair_start_is_idempotent_and_stop_interrupts_wait():
    runner = Mock()
    runner.submit.return_value.done.return_value = False
    scheduler = repair.PassportLinkRepairScheduler(runner)
    scheduler.start()
    scheduler.start()
    runner.submit.assert_called_once_with("passport-link-repair", scheduler._loop)
    scheduler.stop()
    assert scheduler._stop.is_set()


def test_existing_review_retries_without_skipping_or_applying(monkeypatch):
    scheduler = repair.PassportLinkRepairScheduler(Mock())
    page = {"after_id": 9, "checked": 7, "replace": 3, "review": 1, "updated": 0, "skipped": 0}
    batch = Mock(side_effect=[None, RuntimeError("retry"), page, {"after_id": 9}])
    monkeypatch.setattr(repair, "review_existing_links", batch)
    monkeypatch.setattr(repair, "log_exception", Mock())
    events = Mock()
    monkeypatch.setattr(repair, "log_event", events)
    monkeypatch.setattr(scheduler._stop, "wait", Mock())
    scheduler._review()
    assert batch.call_args_list == [call(x, replace=False) for x in (0, 0, 0, 9)]
    events.assert_called_with("passport-link", "review.completed", apply=False, checked=7,
                              replace=3, review=1, updated=0, skipped=0)


def test_shutdown_between_batches_prevents_further_replacements(monkeypatch):
    scheduler = repair.PassportLinkRepairScheduler(Mock(), replace_existing=True)
    batch = Mock(return_value={"after_id": 5, "checked": 5, "replace": 1, "review": 1, "updated": 1, "skipped": 0})
    monkeypatch.setattr(repair, "review_existing_links", batch)
    monkeypatch.setattr(scheduler._stop, "wait", lambda seconds: scheduler.stop())
    scheduler._review()
    batch.assert_called_once_with(0, replace=True)


def test_normalized_product_evidence_uses_only_nonempty_text():
    from app.mpvm.asset_metadata import normalize_asset_vulnerability_item

    result = normalize_asset_vulnerability_item({"package": {"vendor": " Acme "}, "knowledgeBase": " X-1 "})
    assert result["vendor"] == "Acme"
    assert result["vulnerability_kb"] == "X-1"
    invalid = normalize_asset_vulnerability_item({"manufacturer": {}, "knowledgeBase": " "})
    assert "vendor" not in invalid and "vulnerability_kb" not in invalid
