"""Read the same persisted card through list, configuration, search and recovery paths."""
from unittest.mock import patch

import psycopg
import pytest

from app.persistence.connection import connect
from app.repositories.asset_cards import cache, cards, queries, tree
from app.repositories.asset_cards import vulnerabilities as findings
from app.repositories.risk import RiskRepository
from app.repositories.scan_tasks import postprocess

pytestmark = pytest.mark.integration


@pytest.fixture
def inventory(test_db):
    card = {
        "asset_id": "fixture",
        "display_name": "workstation",
        "os_name": "Linux",
        "os_version": "1",
        "root": {"data": {"hostname": "fixture", "osName": "Linux", "osVersion": "1",
                          "nested": {"skip": True}, "custom": "visible"}},
        "nodes": [{"path": "asset.net", "data": {"address": "192.0.2.1"}}],
        "collections": [{"path": "asset.devices", "items": [{"data": {"name": "disk"}}]}],
        "table_rows": [{"path": "asset.net.address", "name": "address", "value": "192.0.2.1"}],
    }
    assert cards.upsert_asset_card(card)
    return card


def test_card_reads_remain_consistent_after_restart(inventory):
    assert cards.list_asset_cards(q="fixture", sort_by="display_name")["total"] == 1
    assert cards.get_asset_card_section("missing", "configuration") is None
    section = cards.get_asset_card_section("fixture", "vulnerabilities")
    assert "vulnerabilities" in section and "nodes" not in section
    assert tree.list_asset_card_configuration_tree("missing") is None
    assert tree.get_asset_card_configuration_detail("missing", path="asset") is None
    assert tree.list_asset_card_configuration_tree("fixture", parent_path="asset")
    detail = tree.get_asset_card_configuration_detail("fixture", kind="root", path="asset")
    assert any(row["name"] == "custom" for row in detail["rows"])
    assert all(row["name"] != "nested" for row in detail["rows"])
    assert tree.get_asset_card_configuration_detail("fixture", path="asset.net")["total"] == 1
    with connect() as conn:
        assert tree._asset_tree_paths_with_children(conn, "fixture", []) == set()
        assert findings.load_asset_card_structure(conn, "fixture")["collections"]
        conn.execute("UPDATE asset_card_table_rows SET row_json='[]'")
        conn.execute("UPDATE asset_cards SET root_json='{}'")
    assert tree.get_asset_card_configuration_detail("fixture", path="asset.net")["rows"][0]["value"] == "192.0.2.1"
    assert tree.get_asset_card_configuration_detail("fixture", kind="root", path="asset")["total"] > 0


def test_missing_group_is_distinct_from_unknown_asset(inventory):
    assert findings.list_asset_card_vulnerability_groups("missing") is None
    with pytest.raises(ValueError):
        findings.list_asset_card_vulnerability_findings("fixture", source="os", collection_id=" ")
    assert findings.list_asset_card_vulnerability_findings("missing", source="os", collection_id="id") is None
    page = findings.list_asset_card_vulnerability_findings("fixture", source="os", collection_id="id")
    assert page["group"] is None and not page["has_more"] and page["rows"] == []


def test_backfill_repairs_each_missing_projection_once(inventory):
    with connect() as conn:
        conn.execute("DELETE FROM asset_card_search_fields")
    with patch.object(cards, "get_asset_card", return_value=None):
        assert cache.backfill_asset_card_search_index_batch()["processed"] == 0
    assert cache.backfill_asset_card_search_index_batch()["processed"] == 1
    assert cache.backfill_asset_card_search_index_batch()["processed"] == 0
    with connect() as conn:
        conn.execute("UPDATE asset_cards SET software_inventory_updated_at=NULL")
    with patch.object(cards, "get_asset_card", return_value=None):
        assert cache.backfill_asset_card_software_inventory_batch()["processed"] == 0
    assert cache.backfill_asset_card_software_inventory_batch()["processed"] == 1
    assert cache.backfill_asset_card_software_inventory_batch()["processed"] == 0


def test_search_pages_keep_total_and_validate_presets(inventory, monkeypatch):
    rule = {"field_path": "asset.hostname", "operator": "exists"}
    page = queries.query_asset_cards_by_fields(rule, offset=50)
    assert page["total"] == 1 and not page["rows"]
    with pytest.raises(ValueError, match="sort"):
        queries.query_asset_cards_by_fields(rule, sort_by="invalid")
    for lookup in (queries.query_asset_card_preset, queries.query_asset_card_preset_assets):
        with pytest.raises(KeyError):
            lookup("missing")
    with pytest.raises(ValueError, match="blank"):
        queries.query_asset_card_preset("software-search", software_name=" ")
    with pytest.raises(ValueError, match="required"):
        queries.query_asset_card_preset_assets("software")
    assert queries.query_asset_card_preset("os-versions", os_name="Linux", os_version_like="1%")["total"] == 1
    result = queries.query_asset_card_preset_assets("os-versions", os_name="Linux", os_version="1")
    assert result["rows"][0]["asset_id"] == "fixture" and "__total" not in result["rows"][0]
    assert not queries.query_asset_card_preset("software-vendors")["rows"]
    assert not queries.query_asset_card_preset("software-search", software_name="demo", software_version_like="1%")["rows"]
    assert not queries.query_asset_card_preset_assets("software", software_name="demo",
                                                      software_version="1", vendor="sample")["rows"]
    monkeypatch.setitem(queries.ASSET_CARD_QUERY_PRESETS, "bad", {"kind": "other", "grouping": "bad"})
    with pytest.raises(ValueError, match="Unsupported"):
        queries.query_asset_card_preset("bad")
    with pytest.raises(ValueError, match="software"):
        queries.query_asset_card_preset_assets("bad")


def test_failed_writes_do_not_leave_history_or_events(test_db):
    assert cards.upsert_asset_card({}) is None
    assert cards.is_asset_card_cache_empty(None)
    assert isinstance(cards.asset_card_quality({"stats": []}), dict)
    cards.record_asset_card_history({}, {})
    with patch.object(cards, "_save_card", side_effect=psycopg.errors.DeadlockDetected()) as write:
        with pytest.raises(psycopg.errors.DeadlockDetected):
            cards.upsert_asset_card({"asset_id": "failed"})
        assert write.call_count == 3
    assert not cards.asset_card_exists("failed")
    with connect() as conn:
        assert conn.execute("SELECT COUNT(*) AS n FROM runtime_outbox").fetchone()["n"] == 0


def test_scan_progress_handles_missing_and_legacy_options(test_db):
    assert postprocess.get_scan_postprocess_run("missing", include_items=True) is None
    assert postprocess.update_scan_postprocess_docker_group("missing", name="probe") is None
    assert postprocess.update_scan_postprocess_item(1) is None
    postprocess.create_scan_postprocess_run("run", mp_task_id="task", started_from="test", options={})
    assert postprocess.update_scan_postprocess_run("run")["run_id"] == "run"
    with connect() as conn:
        conn.execute("UPDATE scan_postprocess_runs SET options_json='[]'")
    postprocess.update_scan_postprocess_docker_group("run", name="probe")
    run = postprocess.get_scan_postprocess_run("run", include_items=True)
    assert run["options"]["docker_dynamic_group"]["name"] == "probe" and run["items"] == []


def test_empty_campaign_does_not_assign_unselected_cases(test_db):
    campaign = RiskRepository().create_campaign({"name": "empty", "case_ids": []}, "operator")
    with connect() as conn:
        assert not conn.execute("SELECT 1 FROM remediation_campaign_cases WHERE campaign_id=%s",
                                (campaign["campaign_id"],)).fetchone()
