from app import db
from app.repositories import execution


def test_durable_admission_prioritizes_cancel_and_avoids_head_of_line_blocking(test_db):
    kind = "asset_card_bulk_refresh"
    for key in ["offline", "busy", "one", "two", "stop"]:
        db.register_operation(key, kind=kind, source_id=key, execution_identity="gone" if key == "offline" else "service")
    db.register_operation("stop", kind=kind, source_id="stop", status="cancelling")
    assert [r["operation_id"] for r in execution.pending_cards(bulk=0)] == ["stop"]
    rows = execution.pending_cards(active=("busy",), bulk=1, previous="service")
    assert [r["operation_id"] for r in rows] == ["stop", "one"]
    execution.fail_operation("one", kind)
    assert db.get_operation("one")["status"] == "failed"
    db.register_operation("two", kind=kind, source_id="two", status="completed")
    execution.fail_operation("two", kind)
    assert db.get_operation("two")["status"] == "completed"


def test_failed_card_updates_both_records_and_cannot_restart(test_db):
    db.create_asset_card_build_job(
        "failed-card", trace_id=None, asset_id="host", operation="build", request={}, execution_identity="service",
    )
    execution.fail_operation("failed-card", "asset_card_build")
    assert db.get_asset_card_build_job("failed-card")["status"] == "failed"
    assert db.get_operation("failed-card")["status"] == "failed"
    assert not execution.pending_cards()
