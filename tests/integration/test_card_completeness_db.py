from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from app import db, main
from app.mpvm.docker_vulnerabilities import build_docker_vulnerability_source
from app.mpvm_client import MpVmApiError, VulnerabilityGroupsNoContent
from app.repositories.asset_cards import cards
from app.repositories.scan_tasks import postprocess
from app.services import asset_card_builder, asset_vulnerability_snapshot, scan_postprocess, scanner_task_launch

pytestmark = pytest.mark.integration


@pytest.fixture
def remote(test_db, monkeypatch):
    client = Mock()
    client.session = SimpleNamespace(close=lambda: None)
    client.create_asset_timeline_token.return_value = "timeline"
    client.get_asset_tree_root.return_value = {
        "objectId": "asset-1", "type": "Host", "data": {"files": {"hasItems": True}},
    }
    client.get_asset_metadata.return_value = {"properties": [{"name": "files", "isCollection": True}]}
    client.get_asset_vulnerabilities_header.return_value = {"osSoftVulnerabilitiesCount": 0}
    client.get_asset_vulnerability_groups.return_value = {"items": [], "vulnerabilitiesCount": 0}
    client.get_asset_tree_collection.return_value = {"items": [1], "count": 1}
    client.remove_assets.return_value = "operation"
    client.wait_for_asset_removal.return_value = (True, "done", {})
    monkeypatch.setattr("app.mpvm_client.MpVmClient", lambda auth: client)
    monkeypatch.setattr(asset_card_builder, "MpVmClient", lambda auth: client)
    from app.bootstrap import runtime

    monkeypatch.setattr(runtime.CONTAINER, "asset_metadata_cache", {})
    monkeypatch.setattr(asset_vulnerability_snapshot, "build_docker_vulnerability_source",
                        lambda **kw: ({"groups": [], "vulnerabilities_count": 0}, None))
    monkeypatch.setattr(scan_postprocess, "refresh_docker_containers_for_scanned_asset", Mock())
    monkeypatch.setattr("app.repositories.scan_tasks.postprocess.update_scan_postprocess_item", Mock(return_value=None))
    return client


def process():
    scan_postprocess.process_scanned_asset_item(
        item={"id": 1, "postprocess_run_id": "run", "asset_id": "asset-1"},
        auth=SimpleNamespace(api_url="https://fixture.invalid"), token="test",
    )


@pytest.mark.parametrize("conflict", [False, True])
def test_full_page_reuse_preserves_archive_on_conflicting_duplicate(remote, monkeypatch, conflict):
    from app.modules.assets.source import AssetTreeSource

    original = db.upsert_asset_card({"asset_id": "asset-1", "display_name": "archived"})
    items = [{"type": "File", "objectId": obj, "data": {"name": obj}} for obj in "ab"]
    items.append({**items[1], "data": {"name": "changed" if conflict else "b"}})
    remote.get_asset_tree_collection.return_value = {"items": items, "count": len(items)}
    remote.get_asset_tree_node.side_effect = lambda _t, kind, obj, _p: {
        "type": kind, "objectId": obj, "data": {"name": obj},
    }
    remote.get_asset_metadata.side_effect = lambda _t, kind: {
        "properties": [{"name": "name"}] if kind == "File" else [{"name": "files", "isCollection": True}],
    }
    monkeypatch.setattr(AssetTreeSource, "_sample", lambda *_: False)
    process()
    remote.get_asset_tree_node.assert_called_once_with("test", "File", "a", "timeline")
    if conflict:
        remote.remove_assets.assert_not_called()
        assert db.get_asset_card_summary("asset-1")["last_seen"] == original["last_seen"]
    else:
        result = db.get_asset_card("asset-1")
        assert result["stats"]["complete"] is True
        assert result["stats"]["full_node_checks"]["File"]["reused"] == 1
        assert [node["data"]["name"] for node in result["nodes"]] == ["a", "b"]
        assert [item["node"]["data"]["name"] for item in result["collections"][0]["items"]] == list("abb")
        remote.remove_assets.assert_called_once_with("test", ["asset-1"])


def test_false_empty_sample_blocks_removal_and_preserves_archive(remote, monkeypatch):
    from app.modules.assets.source import AssetTreeSource

    original = db.upsert_asset_card({"asset_id": "asset-1", "display_name": "archived"})
    remote.get_asset_tree_root.return_value["data"] = {
        "osName": "Linux", "files": {"hasItems": False}, "ports": {"hasItems": False},
    }
    monkeypatch.setattr(AssetTreeSource, "_sample", lambda self, key: key.endswith("|files"))
    process()
    remote.get_asset_tree_collection.assert_called_once()
    remote.remove_assets.assert_not_called()
    assert db.get_asset_card_summary("asset-1")["last_seen"] == original["last_seen"]


def test_false_empty_hint_is_saved_without_http(remote, monkeypatch):
    from app.modules.assets.source import AssetTreeSource

    remote.get_asset_tree_root.return_value["data"] = {"osName": "Linux", "files": {"hasItems": False}}
    monkeypatch.setattr(AssetTreeSource, "_sample", lambda *_: False)
    process()
    remote.get_asset_tree_collection.assert_not_called()
    result = db.get_asset_card("asset-1")
    assert result["stats"]["complete"] is True
    assert result["stats"]["empty_collections_skipped"] == 1
    assert result["collections"][0]["items"] == []
    assert result["collections"][0]["parent_object_id"] == "asset-1"
    remote.remove_assets.assert_called_once_with("test", ["asset-1"])


@pytest.mark.parametrize("empty", ["HostOSVulnerabilities", "HostSoftVulnerabilities", "both"])
def test_widget_204_requires_all_header_findings_saved(remote, empty):
    remote.get_asset_vulnerabilities_header.return_value = {"osSoftVulnerabilitiesCount": 0 if empty == "both" else 2}
    remote.get_asset_vulnerability_groups.side_effect = lambda _, kind, __: (
        VulnerabilityGroupsNoContent() if empty in (kind, "both") else {
            "vulnerabilitiesCount": 2, "items": [{"id": "g", "vulnerabilitiesCount": 2}],
        }
    )
    remote.get_asset_vulnerability_collection.return_value = [{"name": "a"}, {"name": "b"}]
    process()
    card = db.get_asset_card("asset-1")
    assert card["stats"]["complete"] is True
    assert card["stats"]["warnings"] == []
    assert card["vulnerabilities"]["stats"]["findings"] == (0 if empty == "both" else 2)
    remote.remove_assets.assert_called_once_with("test", ["asset-1"])


def test_204_with_explicit_empty_peer_and_zero_header(remote):
    remote.get_asset_vulnerability_groups.side_effect = lambda _, kind, __: (
        VulnerabilityGroupsNoContent() if kind == "HostOSVulnerabilities"
        else {"items": [], "vulnerabilitiesCount": 0}
    )
    process()
    remote.get_asset_vulnerability_collection.assert_not_called()
    assert db.get_asset_card_summary("asset-1")["stats"]["complete"] is True
    remote.remove_assets.assert_called_once_with("test", ["asset-1"])


@pytest.mark.parametrize("total", [None, False, "0", -1, 0.0, 1, "missing", "error"])
def test_two_204_require_explicit_integer_zero(remote, total):
    remote.get_asset_vulnerability_groups.return_value = VulnerabilityGroupsNoContent()
    if total == "error":
        remote.get_asset_vulnerabilities_header.side_effect = MpVmApiError("timeout")
    elif total == "missing":
        remote.get_asset_vulnerabilities_header.return_value = {"networkServicesVulnerabilitiesCount": 0}
    else:
        remote.get_asset_vulnerabilities_header.return_value = {"osSoftVulnerabilitiesCount": total}
    process()
    remote.remove_assets.assert_not_called()
    stats = db.get_asset_card_summary("asset-1")["stats"]
    assert not stats["complete"]
    assert any("HTTP 204" in warning for warning in stats["warnings"])


@pytest.mark.parametrize("failure", ["error", "missing", "short", "excess", "page", "group"])
def test_204_does_not_hide_unverified_peer_or_replace_previous_card(remote, failure):
    db.upsert_asset_card({"asset_id": "asset-1", "table_rows": [{"path": "old", "value": "keep"}]})
    before = db.get_asset_card("asset-1")
    peer = {"items": [], "vulnerabilitiesCount": 0}
    if failure == "missing":
        del peer["vulnerabilitiesCount"]
    if failure in ("excess", "page", "group"):
        peer = {"items": [{"id": "g", "vulnerabilitiesCount": 1}], "vulnerabilitiesCount": 1}
        remote.get_asset_vulnerability_collection.return_value = [{"name": "v"}]
    if failure == "group":
        peer["vulnerabilitiesCount"] = 2
    if failure == "page":
        remote.get_asset_vulnerability_collection.side_effect = MpVmApiError("timeout")
    if failure in ("short", "group"):
        remote.get_asset_vulnerabilities_header.return_value = {"osSoftVulnerabilitiesCount": 1}

    def groups(_, kind, __):
        if kind == "HostOSVulnerabilities":
            return VulnerabilityGroupsNoContent()
        if failure == "error":
            raise MpVmApiError("timeout")
        return peer

    remote.get_asset_vulnerability_groups.side_effect = groups
    process()
    remote.remove_assets.assert_not_called()
    assert db.get_asset_card("asset-1") == before


def test_removal_only_after_all_pages_committed(remote):
    offsets = []

    def page(*args, limit, offset, **kwargs):
        offsets.append(offset)
        end = min(offset + limit, offset + 3200, 16266)
        return {"items": list(range(offset, end)), "count": end - offset, "totalCount": 16266}

    def on_remove(*args):
        with db.connect() as conn:
            row = conn.execute(
                "SELECT count(*) AS n, max(item_index) AS last FROM asset_card_collection_items WHERE asset_id=%s",
                ("asset-1",),
            ).fetchone()
        assert row == {"n": 16266, "last": 16265}
        return "operation"

    remote.get_asset_tree_collection.side_effect = page
    remote.remove_assets.side_effect = on_remove
    process()
    assert offsets == [0, 3200, 6400, 9600, 12800, 16000]
    remote.remove_assets.assert_called_once_with("test", ["asset-1"])
    remote.wait_for_asset_removal.assert_called_once()
    assert db.get_asset_card_summary("asset-1")["stats"]["complete"] is True


@pytest.mark.parametrize("failure", ["error", "empty", "repeat", "changed", "malformed", "widget", "stale"])
def test_missing_data_never_authorizes_removal(remote, monkeypatch, failure):
    if failure == "widget":
        remote.get_asset_vulnerability_groups.side_effect = MpVmApiError("Cannot parse JSON")
    elif failure == "stale":
        monkeypatch.setattr(cards, "get_asset_card_summary", lambda _: {
            "stats": {"complete": True, "warnings": [], "remote_asset_id": "asset-1", "build_job_id": "old"},
        })
    else:
        remote.get_asset_tree_collection.side_effect = [
            {"items": [1], "count": 2},
            {"error": MpVmApiError("timeout"), "empty": {"items": []}, "repeat": {"items": [1]},
             "changed": {"count": 3, "items": [2]}, "malformed": {}}[failure],
        ]
    process()
    remote.remove_assets.assert_not_called()
    assert postprocess.update_scan_postprocess_item.call_args.kwargs["status"] == "build_failed"
    if failure != "stale":
        stats = db.get_asset_card_summary("asset-1")["stats"]
        assert stats["complete"] is False and stats["warnings"]


def test_failed_refresh_preserves_previous_card(remote):
    db.upsert_asset_card({"asset_id": "asset-1", "table_rows": [{"path": "old", "value": "keep"}]})
    before = db.get_asset_card("asset-1")
    remote.get_asset_tree_collection.side_effect = MpVmApiError("timeout")
    process()
    remote.remove_assets.assert_not_called()
    assert db.get_asset_card("asset-1") == before


def test_current_job_can_save_to_rebound_card_and_remove_only_remote_id(remote):
    db.upsert_asset_card({"asset_id": "old-local", "root": {"data": {"fqdn": "host.invalid"}}})
    remote.get_asset_tree_root.return_value["data"]["fqdn"] = "host.invalid"
    process()
    remote.remove_assets.assert_called_once_with("test", ["asset-1"])
    assert not db.asset_card_exists("asset-1")
    assert db.get_asset_card_summary("old-local")["stats"]["remote_asset_id"] == "asset-1"


def test_no_removal_when_storage_fails_after_collection(remote, monkeypatch):
    monkeypatch.setattr(cards, "upsert_asset_card", Mock(side_effect=RuntimeError("write failed")))
    process()
    remote.remove_assets.assert_not_called()
    assert postprocess.update_scan_postprocess_item.call_args.kwargs["status"] == "build_failed"


def test_no_total_uses_actual_offset_and_terminal_empty_page(remote):
    remote.get_asset_tree_collection.side_effect = [{"items": [1, 2]}, {"items": [3]}, {"items": []}]
    process()
    assert [call.kwargs["offset"] for call in remote.get_asset_tree_collection.call_args_list] == [0, 2, 3]
    remote.remove_assets.assert_called_once()


@pytest.mark.parametrize("total", [5000, 10000])
def test_exact_page_boundary_preserves_all_items(remote, total):
    remote.auth = SimpleNamespace(api_url="https://fixture.invalid")
    remote.get_asset_tree_collection.side_effect = lambda *args, limit, offset, **kwargs: {
        "items": list(range(offset, offset + limit)), "count": total,
    }
    card = main.build_asset_card(
        client=remote, token="test", asset_id="asset-1", timeline_timestamp=1,
        limit_per_collection=5000, max_items_per_collection=5000, max_depth=64,
    )
    assert card["stats"]["complete"] is True
    collection = card["collections"][0]
    assert [item["value"] for item in collection["items"]] == list(range(total))
    assert remote.get_asset_tree_collection.call_count == total // 5000


def test_docker_missing_last_page_blocks_removal(remote, monkeypatch):
    monkeypatch.setattr(asset_vulnerability_snapshot, "build_docker_vulnerability_source", build_docker_vulnerability_source)
    monkeypatch.setattr("app.mpvm.docker_vulnerabilities.render_docker_vulnerability_pdql", lambda *_: "fixture")
    remote.create_pdql_token.return_value = "pdql"
    remote.fetch_asset_grid_data.return_value = {"records": []}
    remote.fetch_asset_grid_group_data.side_effect = [
        {"records": [{"name": "first"}], "totalCount": 2},
        {"records": [], "totalCount": 2},
    ]
    process()
    assert remote.fetch_asset_grid_group_data.call_count == 2
    remote.remove_assets.assert_not_called()
    assert db.get_asset_card_summary("asset-1")["stats"]["complete"] is False


@pytest.mark.parametrize("scenario", ["complete", "already_removed", "missing", "legacy", "warning", "new_failure"])
def test_export_cannot_bypass_card_check(remote, scenario):
    process()
    remote.remove_assets.assert_called_once()
    remote.reset_mock()
    ids = ["asset-1"]
    if scenario == "complete":
        # A newly committed snapshot is eligible. The already consumed one is not.
        db.upsert_asset_card(db.get_asset_card("asset-1"))
    elif scenario == "new_failure":
        remote.get_asset_tree_collection.side_effect = MpVmApiError("timeout")
        process()
    elif scenario != "already_removed":
        ids.append("asset-2")
        if scenario != "missing":
            stats = {} if scenario == "legacy" else {
                "remote_asset_id": "asset-2", "complete": True, "warnings": ["incomplete"],
            }
            db.upsert_asset_card({"asset_id": "asset-2", "stats": stats})
    result = scanner_task_launch.remove_assets_after_export(
        client=remote, token="test", csv_text="", import_run_id=None,
        utc_offset=None, group_ids=[], include_nested_groups=False, asset_ids=ids,
        timeout_minutes=1, poll_seconds=1,
    )
    if scenario == "complete":
        remote.remove_assets.assert_called_once_with("test", ids)
        assert result["status"] == "completed"
    else:
        remote.remove_assets.assert_not_called()
        assert result["status"] == "skipped"
        with db.connect() as conn:
            assert conn.execute("SELECT status FROM asset_removal_operations").fetchone()["status"] == "skipped"


def test_vulnerability_pages_are_not_limited_to_5000(remote):
    remote.get_asset_vulnerabilities_header.return_value = {"osSoftVulnerabilitiesCount": 5001}
    remote.get_asset_vulnerability_groups.side_effect = lambda _, kind, __: (
        {"items": [{"id": "group", "vulnerabilitiesCount": 5001}], "vulnerabilitiesCount": 5001}
        if kind == "HostOSVulnerabilities" else {"items": []}
    )
    remote.get_asset_vulnerability_collection.side_effect = lambda *args, limit, offset: [
        {"id": str(i), "name": f"test-{i}"} for i in range(offset, min(offset + limit, offset + 800, 5001))
    ]
    process()
    remote.remove_assets.assert_called_once()
    assert [call.kwargs["offset"] for call in remote.get_asset_vulnerability_collection.call_args_list] == [
        0, 800, 1600, 2400, 3200, 4000, 4800,
    ]
    with db.connect() as conn:
        assert conn.execute("SELECT count(*) AS n FROM asset_card_vulnerabilities").fetchone()["n"] == 5001


def test_large_drop_requires_consistent_header_but_accepts_confirmed_change(remote):
    def collect(count, header):
        remote.get_asset_vulnerabilities_header.return_value = {"osSoftVulnerabilitiesCount": header}
        remote.get_asset_vulnerability_groups.side_effect = lambda _, kind, __: (
            {"items": [{"id": "g", "vulnerabilitiesCount": count}], "vulnerabilitiesCount": count}
            if kind == "HostOSVulnerabilities" else {"items": [], "vulnerabilitiesCount": 0}
        )
        remote.get_asset_vulnerability_collection.side_effect = lambda *args, limit, offset: [
            {"id": str(i), "name": f"test-{i}"} for i in range(offset, min(offset + limit, count))
        ]
        return asset_card_builder.build_asset_card(
            client=remote, token="test", asset_id="asset-1", timeline_timestamp=None,
            limit_per_collection=1000, max_items_per_collection=5000, max_depth=5,
        )

    full = collect(2168, 2168)
    assert full["stats"]["complete"] and db.upsert_asset_card(full)
    for header in (2168, None, False, 0):
        partial = collect(32, header)
        assert not partial["stats"]["complete"]
        assert db.upsert_asset_card(partial) is None
        with db.connect() as conn:
            assert conn.execute("SELECT count(*) AS n FROM asset_card_vulnerabilities").fetchone()["n"] == 2168
    fixed = collect(32, 32)
    assert fixed["stats"]["complete"] and db.upsert_asset_card(fixed)
    with db.connect() as conn:
        assert conn.execute("SELECT count(*) AS n FROM asset_card_vulnerabilities").fetchone()["n"] == 32
    remote.remove_assets.assert_not_called()


def test_guard_held_until_remote_poll_finishes(remote):
    from concurrent.futures import ThreadPoolExecutor

    from app.repositories.asset_cards import build_jobs

    def try_other_worker():
        return build_jobs.create_asset_card_build_job(
            "other", trace_id=None, operation="refresh", asset_id="asset-1", request={"asset_id": "asset-1"},
        )

    def poll(*args, **kwargs):
        with ThreadPoolExecutor(1) as other:
            assert other.submit(try_other_worker).result(timeout=10) is None
        return True, "done", {}

    remote.wait_for_asset_removal.side_effect = poll
    process()
    assert postprocess.update_scan_postprocess_item.call_args.kwargs["status"] == "completed"
    assert try_other_worker()
