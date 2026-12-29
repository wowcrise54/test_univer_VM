"""Opt-in synthetic comparison. Only run on disposable test-postgres."""
import json
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from math import ceil
from os import getenv
from threading import BoundedSemaphore
from time import perf_counter, process_time, sleep
from types import SimpleNamespace

import pytest

from app import db
from app.modules.assets.resources import AssetResources
from app.modules.assets.source import AssetTreeSource
from app.modules.assets.tree import traverse_tree
from app.repositories.asset_cards import cards
from app.repositories.asset_cards.search_index import build_asset_card_search_rows
from app.services import asset_card_builder as builder
from app.services import mpvm_capacity

pytestmark = pytest.mark.integration
SAMPLES = {
    "srv-ptedr03": (152260, 678388),
    "srv-ptedr02": (154751, 688313),
    "srv-ptsandbox02": (121196, None),
    "srv-edrsiem01": (67732, 389377),
}


def test_metadata_reuse():
    """Measure local traversal of identical schemas without network or database latency."""
    root = {"type": "Host", "objectId": "h", "data": {"osName": "Linux", "software": {"hasItems": True}}}
    fields = {f"field{i}": str(i) for i in range(12)}
    groups = {f"group{i}": {"hasItems": False} for i in range(6)}
    props = [{"name": name, "isCollection": name in groups} for name in (*fields, *groups)]
    items = [{"objectId": str(i), "type": "Package", "data": {**fields, **groups}} for i in range(200)]

    def page(_t, _kind, _obj, name, _point, *, limit, offset, full):
        batch = items if name == "software" else []
        return {"items": batch[offset:offset + limit], "count": len(batch)}

    client = SimpleNamespace(
        get_asset_metadata=lambda _t, kind: {"properties": props if kind == "Package" else []},
        get_asset_tree_collection=page,
        get_asset_tree_node=lambda _t, _kind, key, _point: dict(items[int(key)]),
    )
    resources = AssetResources()
    elapsed = cpu = 0.0
    calls = hits = 0
    expected = None
    for _ in range(12):
        stats, warnings = Counter(), []
        source = AssetTreeSource(resources, client, None, "", "https://benchmark.invalid", "point",
                                 False, 20, None, stats, warnings.append)
        nodes, collections, rows = [], [], []
        start, started_cpu = perf_counter(), process_time()
        traverse_tree(source, root, "h", 5, nodes, collections, rows)
        cpu += process_time() - started_cpu
        elapsed += perf_counter() - start
        calls += stats["metadata_requests"]
        hits += stats["metadata_cache_hits"]
        assert not warnings and len(nodes) == len(items) and stats["full_node_checks"]["Package"]["reused"]
        result = (source.metadata_cache, nodes, collections, rows)
        if expected is None:
            expected = result
        assert result == expected
    assert calls == 2
    print("METADATA", calls, "hits", hits, "seconds", round(elapsed, 3), "cpu", round(cpu, 3),
          "digest", sha256(json.dumps(expected, sort_keys=True).encode()).hexdigest())


def test_tree_requests(test_db, monkeypatch):
    """Local source with real PostgreSQL admission. No network calls to MP VM."""
    root = {"type": "Host", "objectId": "h", "data": {"osName": "Linux", "software": {"hasItems": True}}}
    packages = [{"objectId": str(i), "type": "Software", "displayName": f"pkg-{i}",
                 "data": {"name": f"pkg-{i}", "version": "1", "ports": {"hasItems": i % 10 == 0},
                          "files": {"hasItems": False}}} for i in range(120)]
    expected = None
    for workers, mode, reuse in [(4, "off", False), (4, "linux", False), (6, "linux", False),
                                 (8, "linux", False), (6, "linux", True)]:
        waits, durations = [], []

        def request(value, waits=waits, durations=durations):
            queued = perf_counter()
            with mpvm_capacity.permit("https://benchmark.invalid"):
                started = perf_counter()
                waits.append(1000 * (started - queued))
                sleep(0.028)
                durations.append(1000 * (perf_counter() - started))
            return value

        def collection(_t, _kind, _id, name, _point, *, limit, offset, full):
            assert full
            items = packages if name == "software" else [443] if name == "ports" and int(_id) % 10 == 0 else []
            return request({"items": items[offset:offset+limit], "count": len(items)})

        def metadata(_t, kind):
            props = [{"name": "name"}, {"name": "version"}, {"name": "ports", "isCollection": True},
                     {"name": "files", "isCollection": True}]
            return request({"properties": props if kind == "Software" else []})

        client = SimpleNamespace(
            get_asset_metadata=metadata,
            get_asset_tree_node=lambda _t, _kind, key, _point: request(dict(packages[int(key)])),
            get_asset_tree_collection=collection, session=SimpleNamespace(close=lambda: None),
        )
        resources = AssetResources(semaphore=BoundedSemaphore(20), client_factory=lambda _, client=client: client,
                                   empty_collections=mode, full_node_types=frozenset({"auto"}) if reuse else frozenset())
        monkeypatch.setattr(builder, "resources", lambda resources=resources: resources)
        executor = builder.AssetCardRequestExecutor(auth=None, token="", workers=workers)
        stats = {"nodes": 0, "collections": 0, "metadata_requests": 0, "collection_requests": 0, "node_requests": 0}
        warnings = []
        source = AssetTreeSource(resources, None, executor, "", "https://benchmark.invalid", "point",
                                 False, 40, None, stats, warnings.append)
        nodes, collections, rows = [], [], []
        start, cpu = perf_counter(), process_time()
        try:
            traverse_tree(source, root, "h", 5, nodes, collections, rows)
        finally:
            executor.close()
        elapsed, used = perf_counter() - start, process_time() - cpu
        card = {"asset_id": "h", "root": root, "nodes": nodes, "collections": collections, "table_rows": rows}
        result = (card, source.metadata_cache, build_asset_card_search_rows(card))
        if expected is None:
            expected = result
        assert result == expected and not warnings
        assert executor.discovered == executor.completed == len(durations)
        checks = stats["full_node_checks"]["Software"]
        assert checks["compared"] == stats["node_requests"] == executor.request_counts["tree_node"]
        assert checks["compared"] + checks["reused"] == len(packages) and not checks["different"]
        assert checks["reused"] >= 110 if reuse else checks["reused"] == 0
        assert len(durations) + stats.get("empty_collections_skipped", 0) + checks["reused"] == 365
        assert executor.peak_active <= workers
        print("TREE", workers, mode, "node_calls", stats["node_requests"], "reused", checks["reused"],
              "calls", len(durations), "elapsed", round(elapsed, 3), "cpu", round(used, 3),
              "mean_ms", round(sum(durations)/len(durations), 2), "p95_ms", round(sorted(durations)[ceil(.95*len(durations))-1], 2),
              "permit_ms", round(sum(waits)/len(waits), 2), "shape", len(nodes), len(collections), len(rows))


@pytest.mark.parametrize("slots, workers", [(1, 4), (1, 6), (1, 8), (2, 4), (2, 6)])
def test_tree_schedule(monkeypatch, slots, workers):
    resources = AssetResources(
        semaphore=BoundedSemaphore(20),
        client_factory=lambda _: SimpleNamespace(session=SimpleNamespace(close=lambda: None)),
    )
    monkeypatch.setattr(builder, "resources", lambda: resources)

    def simulate(requests):
        executor = builder.AssetCardRequestExecutor(auth=None, token="", workers=workers)
        try:
            count = requests // int(getenv("CARD_BENCH_REQUEST_DIVISOR", "1000"))
            calls = [lambda _, i=i: sleep(0.012 if i % 11 == 0 else 0.002) for i in range(count)]
            executor.map(calls)
            assert executor.completed == len(calls)
            assert executor.peak_active <= workers
        finally:
            executor.close()

    start = perf_counter()
    with ThreadPoolExecutor(slots) as pool:
        list(pool.map(simulate, (n for n, _ in SAMPLES.values())))
    print("SCHEDULE", slots, workers, round(perf_counter() - start, 3))


@pytest.mark.parametrize("name", [name for name, (_, rows) in SAMPLES.items() if rows])
def test_repeat_save(test_db, name):
    size = SAMPLES[name][1] // int(getenv("CARD_BENCH_ROW_DIVISOR", "100"))
    card = {
        "asset_id": name,
        "root": {"data": {"hostname": name}},
        "table_rows": [{"path": f"asset.files[{i}]", "value": str(i)} for i in range(size)],
        "collections": [{"path": "asset.files", "items": list(range(size))}],
    }
    durations = []
    for _ in range(3):
        start = perf_counter()
        assert cards.upsert_asset_card(card)
        durations.append(round(perf_counter() - start, 3))
    print("SAVE", name, size, durations, card["stats"].get("skipped_sections", []))


def _snapshot(index, scan):
    remote = f"remote-{index}-{scan}"
    group_id = f"group-{remote}"
    obj = remote if index % 2 else group_id
    findings = 3825 if index < 10 else 3824
    rows = 25536 if index < 9 else 25533
    return {
        "asset_id": remote,
        "root": {"objectId": remote, "data": {"hostname": f"host-{index}", "osName": "Ubuntu"}},
        "nodes": [{"path": "asset.disk", "object_id": remote, "data": {"size": 20}}],
        "collections": [{
            "path": "asset.software", "name": "software", "parent_object_id": remote,
            "items": [{"data": {"name": f"editor-{i}", "version": "1"}, "object_id": f"{remote}-{i}"}
                      for i in range(1500)],
        }],
        "table_rows": [{"path": f"asset.files[{i}]", "value": str(i), "raw": scan,
                        "parent_object_id": remote if index % 2 else "stable"} for i in range(rows)],
        "vulnerabilities": {
            "sources": [{"source": "software", "collection_type": "HostSoftVulnerabilities", "groups": [{
                "collection_id": group_id, "name": "Linux",
                "items": [{
                    "vulnerability_id": f"p-{i}", "vulnerability_instance_id": f"{remote}-{i}", "object_id": obj,
                    "description_key": f"p-{i}_{obj}", "fixed_version": "2", "status": "active",
                    "cve_name": f"CVE-2025-{10000+i}", "package_name": "lib", "package_version": "1",
                } for i in range(findings)],
            }]}],
            "stats": {"findings": findings},
        },
        "stats": {"complete": True, "remote_asset_id": remote},
    }


def _finding_ids(asset_id):
    with db.connect() as conn:
        return {r["id"] for r in conn.execute(
            "SELECT id FROM asset_card_vulnerabilities WHERE asset_id=%s", (asset_id,),
        )}


@pytest.mark.parametrize("index", range(12))
def test_recreated_host(test_db, index):
    """12 independent pairs, 45,898 findings and 306,423 table rows per pass."""
    saved = cards.upsert_asset_card(_snapshot(index, 1))
    with db.connect() as conn:
        conn.execute("ANALYZE asset_card_table_rows")
        conn.execute("ANALYZE asset_card_vulnerabilities")
    old = _finding_ids(saved["asset_id"])
    repeat = _snapshot(index, 2)
    start = perf_counter()
    assert cards.upsert_asset_card(repeat)
    elapsed = perf_counter() - start
    new = _finding_ids(saved["asset_id"])
    print("REBIND", index, len(old & new), len(new), round(elapsed, 3), repeat["stats"]["save_stages_ms"])
    assert len(new) == repeat["vulnerabilities"]["stats"]["findings"]
    assert old == new
    assert repeat["stats"]["finding_changes"]["rebound_matches"] == len(new)
    assert repeat["stats"]["finding_changes"]["removed"] == repeat["stats"]["finding_changes"]["inserted"] == 0
    decisions = repeat["stats"]["section_decisions"]
    assert decisions["nodes"] == decisions["collections"] == "references_only"
    assert decisions["table_rows"] == ("references_only" if index % 2 else "reused")
    if not index % 2:
        assert "table_rows" in repeat["stats"]["skipped_sections"]
    assert repeat["stats"]["section_decisions"]["search"] == "remote_id_only"
    unchanged = cards.upsert_asset_card(_snapshot(index, 2))["stats"]
    assert set(unchanged["section_decisions"].values()) == {"reused"}
    assert "counts_after" not in unchanged["save_stages_ms"]
