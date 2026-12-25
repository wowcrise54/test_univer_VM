"""Compare equivalent read paths on the same machine and synthetic snapshot."""
import os
from statistics import median
from threading import Event
from time import perf_counter

from app.persistence.connection import connect
from app.repositories import risk_projection
from app.repositories.risk import RiskRepository


def test_projection_and_source_agree_on_large_repeated_keys(test_db):
    with connect() as conn:
        conn.execute("""
            INSERT INTO asset_cards(asset_id,display_name,first_seen,last_seen)
            SELECT 'host-'||i,'Host '||i,now()::text,now()::text FROM generate_series(1,400) i
        """)
        conn.execute("""
            INSERT INTO remediation_cases(
                case_id,asset_id,vulnerability_key,severity,cvss_score,status,first_seen_at,due_at
            )
            SELECT i||'-'||k, 'host-'||i, 'issue-'||k,
                (ARRAY['critical','high','medium','low'])[(k%4)+1],
                (k%10), CASE WHEN i%7=0 THEN 'resolved' ELSE 'open' END,
                now() - (i%120)*interval '1 day' - interval '1 minute',
                now() + (k-50)*interval '1 day' - interval '1 minute'
            FROM generate_series(1,400) i CROSS JOIN generate_series(1,100) k
        """)
        conn.execute("ANALYZE remediation_cases")
    repository = RiskRepository()
    expected = repository.compute_summary()
    assert expected["total"] == 34300
    started = perf_counter()
    assert risk_projection.refresh(Event()) == "full"
    full = perf_counter() - started
    assert risk_projection.read() == expected
    direct, cached = [], []
    for _ in range(5):
        for fn, durations in [(repository.compute_summary, direct), (repository.summary, cached)]:
            start = perf_counter()
            assert fn() == expected
            durations.append(perf_counter() - start)
    with connect() as conn:
        conn.execute("UPDATE remediation_cases SET status='resolved' WHERE vulnerability_key='issue-1'")
    assert risk_projection.read() is None
    started = perf_counter()
    assert risk_projection.refresh(Event()) == "incremental"
    delta = perf_counter() - started
    assert risk_projection.read() == repository.compute_summary()
    print(f"40000 cases, medians (ms) direct={median(direct)*1000:.2f} projected={median(cached)*1000:.2f}, "
          f"full build={full*1000:.2f}, single key={delta*1000:.2f}")
    if os.getenv("MPVM_ENFORCE_PERFORMANCE") == "1":
        assert median(cached) < 0.7 * median(direct)
        assert delta < full or delta < 0.05
