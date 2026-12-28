"""Cross-process save markers and projection freshness on disposable PostgreSQL."""
from threading import Event
from unittest.mock import Mock

import pytest

from app import db
from app.repositories import risk_projection
from app.repositories.asset_cards import cards, link_progress, save_state
from app.repositories.risk import RiskRepository
from app.services import passport_link_repair


def sample():
    return {
        "asset_id": "delta-a",
        "root": {"objectId": "delta-a", "data": {"hostname": "test", "osName": "Ubuntu", "osVersion": "22.04"}},
        "nodes": [{"path": "asset.device", "data": {"name": "ssd"}}],
        "collections": [{"path": "asset.software", "name": "software", "count": 1, "fetched_count": 1,
                         "items": [{"path": "asset.software[0]", "data": {"name": "Editor", "version": "1"}}]}],
        "table_rows": [{"path": "same", "value": "a"}, {"path": "same", "value": "b"}],
        "vulnerabilities": {"sources": [{"source": "os", "collection_type": "os", "groups": [{
            "collection_id": "os-1", "name": "Linux", "items": [{
                "vulnerability_id": "P-1", "vulnerability_instance_id": "instance",
            }],
        }]}]},
        "stats": {"complete": True},
    }


def events():
    with db.connect() as conn:
        return conn.execute("SELECT count(*) n FROM runtime_outbox WHERE topic='AssetInventoryUpdated'").fetchone()["n"]


def test_repeat_and_independent_changes(test_db):
    card = sample()
    first = db.upsert_asset_card(card)
    assert events() == 1
    assert risk_projection.refresh(Event()) == "full"
    card["stats"]["elapsed"] = 100
    card["timeline_timestamp"] = 1767225600
    second = db.upsert_asset_card(card)
    assert second["last_seen"] != first["last_seen"]
    assert risk_projection.refresh(Event()) == "current"
    assert not set(card["stats"]["save_stages_ms"]) & {
        "table_rows", "nodes", "collections", "findings", "build_search", "write_search", "software",
    }
    assert len(db.get_asset_card_history("delta-a")) == 2
    card["table_rows"][1]["value"] = None
    db.upsert_asset_card(card)
    assert "table_rows" in card["stats"]["save_stages_ms"]
    assert "build_search" not in card["stats"]["save_stages_ms"]
    with db.connect() as conn:
        assert [r["value_text"] for r in conn.execute(
            "SELECT value_text FROM asset_card_table_rows ORDER BY row_order"
        )] == ["a", None]
    card["nodes"][0]["data"]["name"] = "new disk"
    db.upsert_asset_card(card)
    assert "nodes" in card["stats"]["save_stages_ms"]
    assert "write_search" in card["stats"]["save_stages_ms"]
    assert "collections" not in card["stats"]["save_stages_ms"]
    assert "software" not in card["stats"]["save_stages_ms"]
    assert events() == 1
    card["collections"][0]["items"][0]["data"]["version"] = "2"
    db.upsert_asset_card(card)
    assert events() == 2
    with db.connect() as conn:
        assert conn.execute("SELECT soft_version FROM asset_card_software_inventory").fetchone()["soft_version"] == "2"
    assert risk_projection.refresh(Event()) == "current"


def test_repair_incomplete_outputs_and_algorithm_changes(test_db, monkeypatch):
    card = sample()
    db.upsert_asset_card(card)
    with db.connect() as conn:
        before = save_state.sizes(conn, "delta-a")
        for table in ("asset_card_search_fields", "asset_card_search_field_catalog",
                      "asset_card_nodes", "asset_card_table_rows", "asset_card_software_inventory"):
            assert conn.execute(f"DELETE FROM {table} WHERE ctid=(SELECT ctid FROM {table} LIMIT 1)").rowcount == 1
    db.upsert_asset_card(card)
    with db.connect() as conn:
        assert save_state.sizes(conn, "delta-a") == before
    monkeypatch.setattr(save_state, "SEARCH_VERSION", 9000)
    db.upsert_asset_card(card)
    assert "write_search" in card["stats"]["save_stages_ms"]
    assert "table_rows" not in card["stats"]["save_stages_ms"]


def test_matcher_freshness_and_catalog_invalidation(test_db, monkeypatch):
    from app.repositories.asset_cards import cache

    card = sample()
    spy = Mock(wraps=cache._reconcile_locked)
    monkeypatch.setattr(cache, "_reconcile_locked", spy)
    db.upsert_asset_card(card)
    db.upsert_asset_card(card)
    assert spy.call_count == 1
    with db.connect() as conn:
        conn.execute("""INSERT INTO vulnerability_passports(internal_id,name,first_seen,last_seen)
                        VALUES ('P-1','demo','1','1')""")
    db.upsert_asset_card(card)
    fresh = db.upsert_asset_card(card)
    assert spy.call_count == 2
    with db.connect() as conn:
        assert conn.execute("SELECT linked_at FROM effective_passport_links").fetchone()["linked_at"] == fresh["last_seen"]
        conn.execute("DELETE FROM asset_card_vulnerability_passports")
    db.upsert_asset_card(card)
    assert spy.call_count == 3
    card["root"]["data"]["osVersion"] = "24.04"
    db.upsert_asset_card(card)
    assert spy.call_count == 4
    monkeypatch.setattr(save_state, "MATCH_VERSION", 9000)
    db.upsert_asset_card(card)
    assert spy.call_count == 5
    card["vulnerabilities"] = {}
    db.upsert_asset_card(card)
    with db.connect() as conn:
        assert not conn.execute("SELECT FROM effective_passport_links").fetchone()


def test_save_marker_rollback_and_incomplete_card(test_db, monkeypatch):
    card = sample()
    saved = db.upsert_asset_card(card)
    card["stats"]["complete"] = False
    card["table_rows"] = []
    assert db.upsert_asset_card(card) is None
    card["stats"]["complete"] = True
    with monkeypatch.context() as patch:
        patch.setattr(cards, "assert_owner", Mock(side_effect=RuntimeError("lease lost")))
        with pytest.raises(RuntimeError, match="lease lost"):
            db.upsert_asset_card(card)
    with db.connect() as conn:
        assert conn.execute("SELECT saved_at FROM asset_card_save_state").fetchone()["saved_at"] == saved["last_seen"]
        assert conn.execute("SELECT count(*) AS n FROM asset_card_table_rows").fetchone()["n"] == 2
    db.upsert_asset_card(card)
    assert "table_rows" in card["stats"]["save_stages_ms"]
    assert len(db.get_asset_card_history("delta-a")) == 2


def test_assessment_reuse_does_not_refresh_rule_age_or_revive_stale_data(test_db):
    card = sample()
    db.upsert_asset_card(card)
    with db.connect() as conn:
        stamp = conn.execute("""
            INSERT INTO wazuh_asset_assessments(asset_id,inventory_at,checked_at,result)
            SELECT asset_id,last_seen,now()-interval '2 hours',
                   jsonb_build_object('inventory_at',last_seen,'matches','[]'::jsonb)
            FROM asset_cards RETURNING checked_at
        """).fetchone()["checked_at"]
    saved = db.upsert_asset_card(card)
    with db.connect() as conn:
        row = conn.execute("SELECT * FROM wazuh_asset_assessments").fetchone()
        assert row["checked_at"] == stamp
        assert row["inventory_at"] == row["result"]["inventory_at"] == saved["last_seen"]
    card["root"]["data"]["osVersion"] = "24.04"
    db.upsert_asset_card(card)
    db.upsert_asset_card(card)
    with db.connect() as conn:
        assert conn.execute("SELECT inventory_at FROM wazuh_asset_assessments").fetchone()["inventory_at"] == saved["last_seen"]


def test_stats_and_labels_do_not_invalidate_risk_but_evidence_does(test_db):
    db.upsert_asset_card(sample())
    with db.connect() as conn:
        conn.execute("""INSERT INTO vulnerability_passports(internal_id,name,first_seen,last_seen)
                        VALUES ('P-1','demo','1','1')""")
        conn.execute("""INSERT INTO remediation_cases(case_id,asset_id,vulnerability_key,passport_internal_id,
                        severity,cvss_score,status) VALUES('case','delta-a','first','P-1','high',10,'open')""")
    assert risk_projection.refresh(Event()) == "full"
    prior = RiskRepository().snapshot_revision()
    with db.connect() as conn:
        conn.execute("UPDATE asset_cards SET display_name='renamed',stats_json='{}'")
        conn.execute("UPDATE vulnerability_passports SET name='different'")
        conn.execute("UPDATE remediation_cases SET last_seen_at=now(), version=version+1")
    assert RiskRepository().snapshot_revision() == prior
    assert risk_projection.refresh(Event()) == "current"
    with db.connect() as conn:
        conn.execute("""UPDATE vulnerability_passports SET raw_detail_json='{"exploit":true}'""")
    assert risk_projection.read() is None
    assert risk_projection.refresh(Event()) == "full"
    assert risk_projection.read() == RiskRepository().compute_summary()


def test_restart_resumes_review_and_keeps_cooldown(test_db, monkeypatch):
    phase, cursor, version, delay = link_progress.load()
    assert (phase, cursor, delay) == ("repair", 0, 0)
    link_progress.save(version, "review", 42, 0)
    with pytest.raises(link_progress.ConcurrentProgress):
        link_progress.save(version, "repair", 1, 0)
    worker = passport_link_repair.PassportLinkRepairScheduler(Mock())
    monkeypatch.setattr(passport_link_repair, "repair_missing_links", lambda *_: pytest.fail("repair already completed"))
    review = Mock(return_value={"after_id": 42})
    monkeypatch.setattr(passport_link_repair, "review_existing_links", review)
    monkeypatch.setattr(worker._stop, "wait", lambda seconds: worker.stop())
    worker._loop()
    review.assert_called_once_with(42, replace=False)
    phase, cursor, _, delay = link_progress.load()
    assert (phase, cursor) == ("repair", 0)
    assert 3500 < delay <= 3600
    restarted = passport_link_repair.PassportLinkRepairScheduler(Mock())
    wait = Mock(return_value=True)
    monkeypatch.setattr(restarted._stop, "wait", wait)
    restarted._loop()
    assert wait.call_args.args[0] > 3500
