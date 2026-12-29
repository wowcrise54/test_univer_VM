"""Card module contracts shared by direct and background collection."""
import threading
from collections import Counter
from types import SimpleNamespace

import pytest

from app.modules.assets.resources import AssetResources
from app.modules.assets.rows import CardRows
from app.modules.assets.source import AssetTreeSource
from app.modules.assets.tree import traverse_tree
from app.mpvm_identity import binding


def source(client=None, *, executor=None, resources=None):
    warnings = []
    adapter = AssetTreeSource(
        resources or AssetResources(), client, executor, "synthetic", "https://fixture.invalid", "point",
        False, 2, 10, Counter(), warnings.append,
    )
    return adapter, warnings


def test_tree_requests_refill_free_workers_while_preserving_order_and_errors(monkeypatch):
    from app.services import asset_card_builder as builder

    ready = threading.Event()
    resources = AssetResources(
        semaphore=threading.BoundedSemaphore(2),
        client_factory=lambda _: SimpleNamespace(session=SimpleNamespace(close=lambda: None)),
    )
    monkeypatch.setattr(builder, "resources", lambda: resources)
    outstanding = []
    executor = builder.AssetCardRequestExecutor(
        auth=None, token="synthetic", workers=2,
        on_progress=lambda discovered, completed: outstanding.append(discovered - completed),
    )

    def slow(_client):
        assert ready.wait(timeout=3), "worker left idle until the first batch finished"
        return "first"

    def failure(_client):
        raise ValueError("second")

    def release(_client):
        ready.set()
        return "third"

    try:
        results = executor.map_labeled_settled([
            ("tree_node", slow), ("tree_collection", failure), ("tree_node", release),
        ])
    finally:
        executor.close()
    assert results[0] == ("first", None)
    assert results[1][0] is None and isinstance(results[1][1], ValueError)
    assert results[2] == ("third", None)
    assert executor.discovered == executor.completed == 3
    assert executor.peak_active <= 2
    assert max(outstanding) <= 2
    assert executor.request_counts == {"tree_node": 2, "tree_collection": 1}


def test_cancel_after_refill_stops_new_requests_and_keeps_manual_progress(monkeypatch):
    from app.services import asset_card_builder as builder

    resources = AssetResources(client_factory=lambda _: SimpleNamespace(session=SimpleNamespace(close=lambda: None)))
    monkeypatch.setattr(builder, "resources", lambda: resources)
    executor = builder.AssetCardRequestExecutor(auth=None, token="synthetic", workers=1)

    def stop(_client):
        executor.record_request_started()
        executor.cancel_event.set()
        executor.record_request_completed()

    try:
        with pytest.raises(builder.AssetCardBuildCancelled):
            executor.map_settled(
                [lambda _: None, stop, lambda _: pytest.fail("scheduled after cancellation")],
                count_progress=False, label="vulnerability_collection",
            )
    finally:
        executor.close()
    assert executor.discovered == executor.completed == 1
    assert executor.request_counts == {"vulnerability_collection": 2}


def test_nested_rows_keep_indices_and_parent_without_technical_fields():
    rows = CardRows([])
    rows.add_embedded_data_rows({
        "data": {"type": "Hidden", "rules": [{"data": {"port": 443, "object_id": "technical"}}, None],
                 "more": {"hasItems": True}, "flags": {"enabled": False}}
    }, "asset.network", "Host", "parent")
    by_path = {row["path"]: row for row in rows.rows}
    assert sorted(by_path) == [
        "asset.network.flags", "asset.network.flags.enabled", "asset.network.more",
        "asset.network.rules", "asset.network.rules[0]", "asset.network.rules[0].port", "asset.network.rules[1]",
    ]
    assert by_path["asset.network.rules[0].port"]["value"] == "443"
    assert by_path["asset.network.flags.enabled"]["value"] == "false"
    assert by_path["asset.network.rules[1]"]["value"] == "null"
    assert {row["parent_object_id"] for row in rows.rows} == {"parent"}


def test_missing_metadata_and_interrupted_owner_release_all_waiters():
    resources = AssetResources()
    adapter, warnings = source(resources=resources)
    adapter.metadata_for_types(["Host", "Host"])
    assert len(warnings) == 1 and not resources.inflight
    assert "direct MP VM client" in warnings[0]
    value, error = adapter.run_operations([("node", lambda remote: None)])[0]
    assert value is None and isinstance(error, RuntimeError)

    class Interrupted:
        def map_labeled_settled(self, _operations):
            self.waiters = list(resources.inflight.values())
            raise RuntimeError("interrupted")

    executor = Interrupted()
    adapter, _ = source(executor=executor, resources=resources)
    with pytest.raises(RuntimeError, match="interrupted"):
        adapter.metadata_for_types(["Host", "File"])
    assert not resources.inflight
    assert len(executor.waiters) == 2 and all(waiter.is_set() for waiter in executor.waiters)


def test_failed_shared_load_is_visible_to_a_waiting_collector():
    adapter, warnings = source()
    key = (f"{binding()}:{adapter.api_url}", "Host")
    finished = threading.Event()
    finished.set()
    adapter.resources.inflight[key] = finished
    adapter.metadata_for_types(["Host"])
    assert adapter.metadata_cache["Host"] == {}
    assert warnings == ["metadata Host: unavailable after concurrent load"]


def test_metadata_cache_evicts_oldest_and_honors_disabled_storage():
    client = SimpleNamespace(get_asset_metadata=lambda _, name: {"name": name})
    adapter, warnings = source(client)
    adapter.metadata_for_types([str(i) for i in range(129)])
    assert not warnings
    assert len(adapter.resources.cache) == 128
    assert {key[1] for key in adapter.resources.cache} == {str(i) for i in range(1, 129)}
    other, _ = source(client, resources=AssetResources(ttl=0))
    other.metadata_for_types(["Host"])
    assert not other.resources.cache and other.metadata_cache["Host"]["name"] == "Host"


def test_repeated_references_fetch_one_node_and_do_not_follow_cycles():
    class Client:
        requested = []

        def get_asset_metadata(self, _token, name):
            return {"name": name}

        def get_asset_tree_node(self, _token, name, key, _point):
            self.requested.append(key)
            return {"objectId": key, "type": name, "data": {"back": {"objectId": "h", "type": "Host"}}}

    item = {"type": "Device", "objectId": "d"}
    root = {"type": "Host", "objectId": "h", "data": {"a": item, "b": item}}
    client = Client()
    adapter, warnings = source(client)
    nodes = []
    traverse_tree(adapter, root, "h", 5, nodes, [], [])
    assert not warnings
    assert client.requested == ["d"]
    assert [row["object_id"] for row in nodes] == ["d"]


def test_cutoff_produces_warnings_for_explicit_and_metadata_only_collections():
    client = SimpleNamespace(get_asset_metadata=lambda *_: {
        "properties": [{"name": "other", "isCollection": True}],
    })
    adapter, warnings = source(client)
    root = {"type": "Host", "objectId": "h", "data": {
        "files": {"hasItems": True}, "device": {"objectId": "d", "type": "Device"},
    }}
    traverse_tree(adapter, root, "h", 0, [], [], [])
    assert sorted(warnings) == [
        "max depth reached before collection asset.files",
        "max depth reached before collection asset.other",
        "max depth reached before node asset.device",
    ]
    assert adapter.stats["node_requests"] == adapter.stats["collection_requests"] == 0


def test_window_refills_before_slow_request_and_retains_order(monkeypatch):
    from app.services import asset_card_builder as builder

    ready = threading.Event()
    resources = AssetResources(
        semaphore=threading.BoundedSemaphore(2),
        client_factory=lambda _: SimpleNamespace(session=SimpleNamespace(close=lambda: None)),
    )
    monkeypatch.setattr(builder, "resources", lambda: resources)
    executor = builder.AssetCardRequestExecutor(auth=None, token="", workers=2)

    def slow(_):
        assert ready.wait(3)
        return "first"

    def fail(_):
        raise ValueError("middle")

    try:
        results = executor.map_labeled_settled([
            ("one", slow), ("two", fail), ("three", lambda _: ready.set() or "third"),
        ])
        assert results[0] == ("first", None)
        assert isinstance(results[1][1], ValueError)
        assert results[2] == ("third", None)
        assert executor.discovered == executor.completed == 3
        assert executor.peak_active <= 2
    finally:
        executor.close()
