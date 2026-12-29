"""Opt-in synthetic comparison. Only run on disposable test-postgres."""
from concurrent.futures import ThreadPoolExecutor
from os import getenv
from threading import BoundedSemaphore
from time import perf_counter, sleep
from types import SimpleNamespace

import pytest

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
