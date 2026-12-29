from concurrent.futures import ThreadPoolExecutor
from threading import Event

import pytest

from app.persistence.connection import connect
from app.repositories.asset_cards import build_jobs, cache, cards, guard
from app.services import scan_card_persistence

pytestmark = pytest.mark.integration


def test_two_workers_admit_distinct_assets_and_preserve_removal_lock(test_db):
    first = build_jobs.create_asset_card_build_job(
        "one", trace_id=None, operation="create", asset_id="a", request={"asset_id": "a"},
    )
    assert first

    def admit(asset):
        return build_jobs.create_asset_card_build_job(
            "two-" + asset, trace_id=None, operation="create", asset_id=asset, request={"asset_id": asset},
        )

    with ThreadPoolExecutor(1) as other, guard.hold(["a"]):
        assert other.submit(admit, "b").result(timeout=10)
        assert not other.submit(admit, "c").result(timeout=10)
        build_jobs.finish_asset_card_build_job("one", status="completed", stage="completed", message="done")
        assert not other.submit(admit, "a").result(timeout=10)
        with pytest.raises(guard.AssetBusy):
            other.submit(cards.upsert_asset_card, {"asset_id": "a"}).result(timeout=10)
    assert admit("a")


def test_writer_serialization_and_canonical_lock(test_db, monkeypatch):
    entered, release = Event(), Event()
    original = cache.replace_asset_card_cache

    def delay(conn, asset_id, *args, **kwargs):
        if asset_id == "a":
            entered.set()
            assert release.wait(10)
        return original(conn, asset_id, *args, **kwargs)

    monkeypatch.setattr(cache, "replace_asset_card_cache", delay)
    with ThreadPoolExecutor(2) as pool, guard.hold(["remote"]):
        first = pool.submit(cards.upsert_asset_card, {"asset_id": "a", "root": {"data": {"fqdn": "a.local"}}})
        assert entered.wait(10)
        second = pool.submit(cards.upsert_asset_card, {"asset_id": "b"})
        try:
            with connect() as conn:
                assert not conn.execute("SELECT pg_try_advisory_xact_lock(1297106512,1) ok").fetchone()["ok"]
        finally:
            release.set()
        assert first.result(timeout=10) and second.result(timeout=10)
        assert cards.upsert_asset_card({"asset_id": "remote", "root": {"data": {"fqdn": "a.local"}}})["asset_id"] == "a"
        with pytest.raises(guard.AssetBusy):
            pool.submit(cards.delete_asset_card, "a").result(timeout=10)
    assert cards.delete_asset_card("a")


def test_skip_before_preparation_repair_after_mutation_and_collection_change(test_db, monkeypatch):
    card = {
        "asset_id": "a", "root": {"data": {"hostname": "test"}},
        "nodes": [{"path": "asset.node", "data": {"name": "node"}}],
        "collections": [{"path": "asset.files", "items": ["a", "b"]}],
        "table_rows": [{"path": "asset.id", "value": "a"}],
    }
    assert cards.upsert_asset_card(card)
    with monkeypatch.context() as patch:
        def unexpected(*args, **kwargs):
            pytest.fail("unchanged section was prepared")
        patch.setattr(cache, "_merge_structure", unexpected)
        patch.setattr(cards, "strip_asset_card_raw", unexpected)
        patch.setattr(cards, "build_asset_card_search_rows", unexpected)
        assert cards.upsert_asset_card(card)
    assert card["stats"]["skipped_sections"] == ["collections", "inventory", "nodes", "search", "table_rows"]
    with connect() as conn:
        conn.execute("DELETE FROM asset_card_table_rows WHERE asset_id='a'")
        conn.execute("UPDATE asset_card_search_fields SET value_text='bad' WHERE asset_id='a'")
        conn.execute("DELETE FROM asset_card_collection_items WHERE asset_id='a'")
    assert cards.upsert_asset_card(card)
    assert card["stats"]["skipped_sections"] == ["inventory", "nodes"]
    with connect() as conn:
        assert conn.execute("SELECT count(*) n FROM asset_card_table_rows WHERE asset_id='a'").fetchone()["n"] == 1
        assert conn.execute("SELECT count(*) n FROM asset_card_collection_items WHERE asset_id='a'").fetchone()["n"] == 2
        assert conn.execute("SELECT 1 FROM asset_card_search_fields WHERE value_text='bad'").fetchone() is None
    with connect() as conn:
        conn.execute("UPDATE asset_cards SET table_rows_json='[]' WHERE asset_id='a'")
    assert cards.upsert_asset_card(card)
    with connect() as conn:
        assert conn.execute("SELECT table_rows_json FROM asset_cards WHERE asset_id='a'").fetchone()["table_rows_json"] != "[]"
    card["collections"] = []
    assert cards.upsert_asset_card(card)
    # Removing a file collection has no effect on the software inventory.
    assert card["stats"]["skipped_sections"] == ["inventory", "nodes", "table_rows"]
    assert "software" not in card["stats"]["save_stages_ms"]
    assert "collections" in card["stats"]["save_stages_ms"]
    assert not scan_card_persistence.complete_for_removal(card["stats"], "a")


def test_reuse_can_be_disabled_and_resumed_without_losing_state(test_db, monkeypatch):
    from app.core.config import get_settings

    card = {"asset_id": "toggle", "table_rows": [{"path": "asset.id", "value": "a"}]}
    assert cards.upsert_asset_card(card)
    with monkeypatch.context() as patch:
        patch.setattr(get_settings(), "asset_card_reuse_sections", False)
        assert cards.upsert_asset_card(card)
        assert card["stats"]["skipped_sections"] == []
        assert "table_rows" in card["stats"]["save_stages_ms"]
    assert cards.upsert_asset_card(card)
    assert "table_rows" in card["stats"]["skipped_sections"]
    assert "table_rows" not in card["stats"]["save_stages_ms"]


def test_cancel_waiting_writer_does_not_publish(test_db):
    cancel = Event()
    with connect() as owner, ThreadPoolExecutor(1) as pool:
        owner.execute("SELECT pg_advisory_xact_lock(1297106512, 1)")
        waiting = pool.submit(cards.upsert_asset_card, {"asset_id": "cancelled"}, cancel_event=cancel)
        cancel.set()
        with pytest.raises(guard.SaveCancelled):
            waiting.result(timeout=10)
    assert not cards.asset_card_exists("cancelled")


def test_two_processes_release_on_exit_and_never_admit_a_third(test_db):
    import subprocess
    import sys

    child = """
import os
import sys
from app.repositories.asset_cards import guard
with guard.hold(['other']), guard.build_slot():
    try:
        with guard.hold(['primary']):
            raise AssertionError('duplicate ownership')
    except guard.AssetBusy:
        pass
    print('ready', flush=True)
    sys.stdin.readline()
    os._exit(0)
"""
    with guard.hold(["primary"]), guard.build_slot():
        with subprocess.Popen([sys.executable, "-c", child], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as proc:
            try:
                assert proc.stdout.readline().strip() == "ready"
                with connect() as conn:
                    with pytest.raises(guard.AssetBusy):
                        guard.include(["other"])
                    for slot in (1, 2):
                        assert not conn.execute(
                            "SELECT pg_try_advisory_xact_lock(1297106513,%s) ok", (slot,),
                        ).fetchone()["ok"]
            finally:
                proc.communicate("\n", timeout=15)
            assert proc.returncode == 0
    with guard.hold(["other"]), guard.build_slot():
        guard.verify()


def test_inconsistent_persisted_count_rolls_back(test_db):
    assert cards.upsert_asset_card({"asset_id": "a", "display_name": "keep"})
    with pytest.raises(RuntimeError, match="полнота"):
        cards.upsert_asset_card({
            "asset_id": "a", "stats": {"complete": True, "warnings": []},
            "vulnerabilities": {"stats": {"findings": 32}, "sources": []},
        })
    assert cards.get_asset_card_summary("a")["display_name"] == "keep"


def test_journal_protects_rebound_card_after_crash_until_confirmed(test_db):
    from app.repositories import external_operations as journal

    assert cards.upsert_asset_card({"asset_id": "local", "root": {"data": {"fqdn": "a.local"}}})
    with guard.hold(["original"]):
        assert cards.upsert_asset_card({
            "asset_id": "original", "root": {"data": {"fqdn": "a.local"}},
            "stats": {"remote_asset_id": "original", "complete": True, "warnings": []},
        })["asset_id"] == "local"
        journal.reserve("scan:test:1", ["original"])
    with pytest.raises(journal.ReviewRequired):
        cards.upsert_asset_card({"asset_id": "local"})
    journal.submitted("scan:test:1", "accepted")
    with pytest.raises(journal.ReviewRequired):
        cards.delete_asset_card("local")
    journal.finish("scan:test:1", "accepted", True)
    assert cards.delete_asset_card("local")
