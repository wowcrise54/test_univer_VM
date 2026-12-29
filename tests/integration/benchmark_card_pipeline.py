"""Opt-in synthetic comparison. Only run on disposable test-postgres."""
from concurrent.futures import ThreadPoolExecutor
from os import getenv
from threading import BoundedSemaphore
from time import perf_counter, sleep
from types import SimpleNamespace

import pytest

from app import db
from app.modules.assets.resources import AssetResources
from app.repositories.asset_cards import cards
from app.services import asset_card_builder as builder

pytestmark = pytest.mark.integration
SAMPLES = {
    "srv-ptedr03": (152260, 678388),
    "srv-ptedr02": (154751, 688313),
    "srv-ptsandbox02": (121196, None),
    "srv-edrsiem01": (67732, 389377),
}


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
