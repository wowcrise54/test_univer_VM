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


@pytest.mark.parametrize("os_name,mode,skip", [
    ("Ubuntu", "linux", True), ("Windows Server", "linux", False), ("", "linux", False),
    ("Linux", "off", False), ("Windows Server", "all", True),
])
def test_only_literal_false_can_skip_a_collection(monkeypatch, os_name, mode, skip):
    calls = []
    data = {"empty": {"hasItems": False}, "null": {"hasItems": None}, "zero": {"hasItems": 0},
            "string": {"hasItems": "false"}, "unknown": {}, "yes": {"hasItems": True}}

    def fetch(_token, _kind, _obj, name, *_args, **_kwargs):
        calls.append(name)
        return {"items": [1], "count": 1} if name == "yes" else {"items": [], "count": 0}

    client = SimpleNamespace(
        get_asset_metadata=lambda *_: {"properties": [
            {"name": name, "isCollection": True, "title": name.upper()} for name in [*data, "metadataOnly"]
        ]}, get_asset_tree_collection=fetch,
    )
    adapter, warnings = source(client, resources=AssetResources(empty_collections=mode))
    adapter.windows_asset = "Windows" in os_name
    monkeypatch.setattr(AssetTreeSource, "_sample", lambda *_: False)
    root = {"type": "Host", "objectId": "h", "data": {**data, "osName": os_name}}
    collections, rows = [], []
    traverse_tree(adapter, root, "h", 3, [], collections, rows)
    assert not warnings
    assert set(calls) == (set(data) | {"metadataOnly"}) - ({"empty"} if skip else set())
    assert adapter.stats["empty_collections_skipped"] == int(skip)
    assert adapter.stats["collection_requests"] == len(calls)
    empty = next(c for c in collections if c["name"] == "empty")
    assert empty == {"name": "empty", "title": "EMPTY", "type": None, "kind": None, "path": "asset.empty",
                     "parent_type": "Host", "parent_object_id": "h", "items": [], "count": 0,
                     "fetched_count": 0, "truncated": False}
    assert any(r["path"] == "asset.empty" for r in rows)


def test_metadata_cache_does_not_cross_apply_windows_filter():
    resources = AssetResources()
    calls = []

    def metadata(*_args):
        calls.append(1)
        return {"properties": [{"name": "Bios"}, {"name": "files"}]}

    for windows in (True, False, True):
        adapter, warnings = source(SimpleNamespace(get_asset_metadata=metadata), resources=resources)
        adapter.windows_asset = windows
        adapter.metadata_for_types(["Host"])
        assert not warnings
        assert len(adapter.metadata_cache["Host"]["properties"]) == (1 if windows else 2)
    assert len(calls) == 1


@pytest.mark.parametrize("trusted,different", [(False, True), (True, False), (True, True)])
def test_full_item_comparison_does_not_hide_nested_references(monkeypatch, trusted, different):
    calls = []
    items = [{"objectId": obj, "type": "Package", "data": {"version": "1"}} for obj in ("a", "b")]

    def node(_token, kind, obj, _point):
        calls.append(obj)
        data = {"version": "1"} if kind == "Package" else {}
        if obj == "a" and different:
            data["child"] = {"type": "Device", "objectId": "nested"}
        return {"objectId": obj, "type": kind, "data": data}

    client = SimpleNamespace(get_asset_metadata=lambda *_: {"properties": []}, get_asset_tree_node=node,
                             get_asset_tree_collection=lambda *_a, **_kw: {"items": items, "count": 2})
    adapter, warnings = source(client, resources=AssetResources(
        full_node_types=frozenset({"Package"}) if trusted else frozenset(),
    ))
    monkeypatch.setattr(AssetTreeSource, "_sample", lambda *_: False)
    root = {"type": "Host", "objectId": "h", "data": {"packages": {"hasItems": True}}}
    traverse_tree(adapter, root, "h", 4, [], [], [])
    assert ("nested" in calls) == different
    assert ("b" in calls) == (not trusted or different)
    assert bool(warnings) == (trusted and different)
    checks = adapter.stats["full_node_checks"]["Package"]
    assert checks["different"] == int(different)
    assert checks.get("different_links", 0) == checks.get("missing_properties", 0) == int(different)
    assert checks["reused"] == int(trusted and not different)


@pytest.mark.parametrize("mode,late_mismatch,expected", [
    ("auto", False, ["a", "c"]), ("auto", True, ["a", "c", "d"]),
    ("off", False, list("abcd")), ("", False, list("abcd")),
])
def test_full_page_reuse_keeps_children_and_checks_each_page(monkeypatch, mode, late_mismatch, expected):
    packages = [{"type": "Package", "objectId": key, "data": {
        "version": key, "files": {"hasItems": True}, "owner": {"type": "User", "objectId": "u"},
    }} for key in "abcd"]
    calls = []

    def collection(_t, _kind, obj, name, _point, *, full, offset, limit):
        assert full
        items = packages if name == "packages" else [obj]
        return {"items": items[offset:offset + limit], "count": len(items)}

    def node(_t, kind, obj, _point):
        calls.append(obj)
        if kind == "User":
            return {"type": kind, "objectId": obj, "data": {}}
        if late_mismatch and obj == "c":
            return {**packages[2], "displayName": "additional configuration"}
        return next(dict(item) for item in packages if item["objectId"] == obj)

    def metadata(_t, kind):
        return {"properties": [{"name": "version"}, {"name": "owner"}, {"name": "files", "isCollection": True}]
                if kind == "Package" else []}

    client = SimpleNamespace(get_asset_tree_collection=collection, get_asset_tree_node=node, get_asset_metadata=metadata)
    adapter, warnings = source(client, resources=AssetResources(full_node_types=frozenset(mode.split())))
    monkeypatch.setattr(AssetTreeSource, "_sample", lambda *_: False)
    nodes, collections, rows = [], [], []
    root = {"type": "Host", "objectId": "h", "data": {"packages": {"hasItems": True}}}
    traverse_tree(adapter, root, "h", 4, nodes, collections, rows)
    assert warnings == (["node asset.packages[2]: full collection item differs after reuse"] if late_mismatch else [])
    assert calls == [*expected, "u"]
    assert len(nodes) == 5 and len(collections) == 5
    assert [item["node"]["data"] for item in collections[0]["items"]] == [p["data"] for p in packages]
    if late_mismatch:
        assert collections[0]["items"][2]["node"]["displayName"] == "additional configuration"
    assert [r["value"] for r in rows if r["path"].endswith(".version")] == list("abcd")
    assert adapter.stats["full_node_checks"]["Package"]["reused"] == 4 - len(expected)


@pytest.mark.parametrize("case", [
    "missing", "unknown", "schema", "truncated", "more", "shape", "sample", "mismatch", "error", "wrong_type", "short",
])
def test_auto_full_items_fall_back_to_node_reads(monkeypatch, case):
    items = [{"type": "Package", "objectId": key, "data": {"name": key, "version": "1"}} for key in "abc"]
    actual = {item["objectId"]: {**item, "data": dict(item["data"])} for item in items}
    properties = [{"name": "name"}, {"name": "version"}]
    if case == "missing":
        for item in items:
            del item["data"]["version"]
    elif case == "unknown":
        properties = []
    elif case == "schema":
        properties.append({"name": "links", "isCollection": True})
    elif case in ("truncated", "more"):
        items[1]["truncated" if case == "truncated" else "hasMore"] = True
    elif case == "shape":
        items[1]["data"]["version"] = {"hasItems": False}
    elif case == "mismatch":
        actual["c"]["data"]["version"] = "2"
    elif case == "wrong_type":
        actual["a"]["type"] = "Other"
    elif case == "short":
        actual["a"]["truncated"] = True
    calls = []

    def node(_t, _kind, obj, _point):
        calls.append(obj)
        if case == "error" and obj == "a":
            raise RuntimeError("interrupted")
        return actual[obj]

    client = SimpleNamespace(get_asset_metadata=lambda *_: {"properties": properties}, get_asset_tree_node=node,
                             get_asset_tree_collection=lambda *_a, **_kw: {"items": items, "count": 3})
    adapter, warnings = source(client)
    adapter.limit_per_collection = 3
    monkeypatch.setattr(AssetTreeSource, "_sample", lambda _, key: case == "sample" or (
        case == "mismatch" and key.endswith("|c")
    ))
    nodes = []
    root = {"type": "Host", "objectId": "h", "data": {"packages": {"hasItems": True}}}
    traverse_tree(adapter, root, "h", 4, nodes, [], [])
    assert bool(warnings) == (case in {"error", "wrong_type", "short"})
    assert sorted(calls) == (["a", "b"] if case in ("truncated", "more", "shape") else list("abc"))
    assert {n["object_id"]: n["data"] for n in nodes} == {
        key: item["data"] for key, item in actual.items() if case != "error" or key != "a"
    }


def test_false_hint_with_count_is_verified_even_outside_sample(monkeypatch):
    client = SimpleNamespace(get_asset_metadata=lambda *_: {"properties": []},
                             get_asset_tree_collection=lambda *_a, **_kw: {"items": [1], "count": 1})
    adapter, warnings = source(client)
    monkeypatch.setattr(AssetTreeSource, "_sample", lambda *_: False)
    root = {"type": "Host", "objectId": "h", "data": {"osName": "Linux", "files": {"hasItems": False, "count": 1}}}
    collections = []
    traverse_tree(adapter, root, "h", 3, [], collections, [])
    assert collections[0]["fetched_count"] == 1
    assert warnings and adapter.stats["empty_collection_mismatches"] == 1


def test_alias_cannot_hide_a_nonempty_collection(monkeypatch):
    client = SimpleNamespace(
        get_asset_metadata=lambda *_: {"properties": [
            {"name": name, "collectionName": "items", "isCollection": True} for name in ("a", "b")
        ]},
        get_asset_tree_collection=lambda *_a, **_kw: {"items": [1], "count": 1},
    )
    adapter, warnings = source(client)
    monkeypatch.setattr(AssetTreeSource, "_sample", lambda *_: False)
    root = {"type": "Linux", "objectId": "h", "data": {"a": {"hasItems": False}, "b": {"hasItems": True}}}
    collections = []
    traverse_tree(adapter, root, "h", 3, [], collections, [])
    assert not warnings
    assert len(collections) == adapter.stats["collection_requests"] == 1
    assert collections[0]["items"][0]["value"] == 1


def test_slow_collection_does_not_block_another_page_or_child(monkeypatch):
    from app.services import asset_card_builder as builder

    child, last_page = threading.Event(), threading.Event()

    def fetch(_token, _kind, _obj, name, _point, *, offset, **kwargs):
        if name == "a":
            assert child.wait(3) and last_page.wait(3)
            return {"count": 1, "items": [0]}
        if offset:
            last_page.set()
            return {"count": 2, "items": [1]}
        return {"count": 2, "items": [{"type": "Leaf", "objectId": "l"}]}

    client = SimpleNamespace(
        get_asset_tree_collection=fetch, get_asset_metadata=lambda *_: {"properties": []},
        get_asset_tree_node=lambda *_: child.set() or {"type": "Leaf", "objectId": "l", "data": {}},
        session=SimpleNamespace(close=lambda: None),
    )
    resources = AssetResources(semaphore=threading.BoundedSemaphore(2), client_factory=lambda _: client)
    monkeypatch.setattr(builder, "resources", lambda: resources)
    executor = builder.AssetCardRequestExecutor(auth=None, token="", workers=2)
    adapter, warnings = source(executor=executor, resources=resources)
    root = {"type": "Host", "objectId": "h", "data": {n: {"hasItems": True} for n in ("a", "b")}}
    collections = []
    try:
        traverse_tree(adapter, root, "h", 4, [], collections, [])
    finally:
        executor.close()
    assert not warnings
    assert [c["fetched_count"] for c in collections] == [1, 2]
    assert executor.discovered == executor.completed == 6


def test_ready_branches_cross_levels_and_keep_the_canonical_path(monkeypatch):
    from app.services import asset_card_builder as builder

    ready = threading.Event()
    calls = Counter()

    def node(_t, kind, obj, _point):
        calls[obj] += 1
        if obj == "a":
            assert ready.wait(3)
        data = {"shared": {"type": "Branch", "objectId": "c"}} if obj in {"a", "b"} else {
            "leaves": {"hasItems": True}, "back": {"objectId": "h", "type": "Host"},
        }
        return {"objectId": obj, "type": kind, "data": data}

    def collection(*args, **kwargs):
        calls["leaves"] += 1
        ready.set()
        return {"items": ["value"], "count": 1}

    client = SimpleNamespace(
        get_asset_tree_collection=collection, get_asset_metadata=lambda *_: {"properties": []},
        get_asset_tree_node=node, session=SimpleNamespace(close=lambda: None),
    )
    resources = AssetResources(semaphore=threading.BoundedSemaphore(2), client_factory=lambda _: client)
    monkeypatch.setattr(builder, "resources", lambda: resources)
    executor = builder.AssetCardRequestExecutor(auth=None, token="", workers=2)
    adapter, warnings = source(executor=executor, resources=resources)
    root = {"type": "Host", "objectId": "h", "data": {n: {"type": "Branch", "objectId": n} for n in ("a", "b")}}
    nodes, collections = [], []
    try:
        traverse_tree(adapter, root, "h", 4, nodes, collections, [])
    finally:
        executor.close()
    assert not warnings
    assert calls == {"a": 1, "b": 1, "c": 1, "leaves": 1}
    assert [n["path"] for n in nodes] == ["asset.a", "asset.a.shared", "asset.b"]
    assert collections[0]["path"] == "asset.a.shared.leaves"
    assert collections[0]["items"] == [{"path": "asset.a.shared.leaves[0]", "value": "value"}]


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
