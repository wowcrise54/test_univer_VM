"""Explicit Docker benchmark: pytest -s tests/integration/benchmark_dashboard_writes.py."""

import json
from statistics import median
from time import perf_counter

import pytest

from app import db
from app.repositories.asset_cards.cache import replace_asset_card_cache
from app.repositories.vulnerabilities import VulnerabilityAnalyticsRepository
from app.repositories.vulnerability_dashboard import refresh_dashboard, refresh_primary


def _flush():
    for refresh in (refresh_primary, refresh_dashboard):
        for _ in range(1000):
            if not refresh():
                break
        else:
            pytest.fail(f"{refresh.__name__} did not drain its queue")


def _lsn():
    with db.connect() as conn:
        return int(conn.execute("SELECT pg_current_wal_insert_lsn() - '0/0' AS n").fetchone()["n"])


@pytest.mark.integration
def test_population_plans(test_db):
    """Compare host access and ranking costs on the same six populations per asset."""
    with db.connect() as conn:
        conn.execute("""
            INSERT INTO asset_cards(asset_id, display_name, asset_type, first_seen, last_seen)
            SELECT 'a'||i, 'web', 'host', '2026-01-01', '2026-01-01'
            FROM generate_series(1,25000) i
        """)
        conn.execute("""
            INSERT INTO vulnerability_dashboard_population_hosts
                (origin, scope, asset_id, severity_rank, cvss_score, finding_count,
                 unique_vulnerabilities, high_risk_vulnerabilities, sources)
            SELECT o, s, asset_id, 2, 8, 1001 + hashtext(asset_id) % 1000, 10, 5, ARRAY['software']
            FROM asset_cards CROSS JOIN unnest(ARRAY['','software','fix:no']) o
            CROSS JOIN unnest(ARRAY['','high']) s
        """)
        conn.execute("ANALYZE asset_cards")
        conn.execute("ANALYZE vulnerability_dashboard_population_hosts")
        queries = {
            "assets": """SELECT * FROM vulnerability_dashboard_population_hosts
                         WHERE asset_id=ANY(ARRAY['a1','a24101'])""",
            "top": """SELECT dh.*, c.display_name FROM vulnerability_dashboard_population_hosts dh
                      JOIN asset_cards c USING(asset_id) WHERE origin='' AND scope=''
                      ORDER BY finding_count DESC, high_risk_vulnerabilities DESC,
                               unique_vulnerabilities DESC, asset_id LIMIT 8""",
            "write": """UPDATE vulnerability_dashboard_population_hosts
                        SET finding_count=finding_count+1 WHERE asset_id='a24101'""",
        }
        for label, query in queries.items():
            plan = conn.execute("EXPLAIN (ANALYZE, BUFFERS, WAL, FORMAT JSON) " + query).fetchone()["QUERY PLAN"][0]
            root = plan["Plan"]
            print(label, plan["Execution Time"], "ms", root["Shared Hit Blocks"], "hits",
                  root["Shared Read Blocks"], "reads", root["WAL Bytes"], "WAL bytes")
        conn.rollback()


@pytest.mark.timeout(1200)
@pytest.mark.integration
def test_large_cve_changes(test_db):
    """Measure a key change against a larger population with shared selectors."""
    with db.connect() as conn:
        conn.execute("""
            INSERT INTO asset_cards(asset_id, display_name, asset_type, first_seen, last_seen)
            SELECT 'a'||i, 'web', 'host', '2026-01-01', '2026-01-01' FROM generate_series(1,2500) i
        """)
        conn.execute("""
            INSERT INTO asset_card_vulnerability_groups
                (asset_id, source_type, collection_type, collection_id, name, group_order, updated_at)
            SELECT asset_id, 'software', 'software', 'pkg', 'pkg', 0, '2026-01-01' FROM asset_cards
        """)
        conn.execute("""
            INSERT INTO asset_card_vulnerabilities
                (asset_id,group_id,vulnerability_instance_id,vulnerability_id,cve_name,severity,updated_at)
            SELECT g.asset_id,g.id,n::text,'v'||(400*(g.id%20)+n),
                   'CVE-2026-'||(10000+400*(g.id%20)+n),'high','2026-01-01'
            FROM asset_card_vulnerability_groups g CROSS JOIN generate_series(1,400) n
        """)
        conn.execute("ANALYZE asset_card_vulnerabilities")
    measure_seeded_dashboard()
    verify_rebuild()


def verify_rebuild():
    """Compare published projections, including all arrays, in both directions."""
    with db.connect() as conn:
        tables = {"rows": "*", "summary": "origin,scope,payload", "population_hosts": "*"}
        if conn.execute("SELECT to_regclass('vulnerability_dashboard_parts') AS p").fetchone()["p"]:
            tables.update(details="*", refs="*")
        for table, columns in tables.items():
            conn.execute(f"CREATE TEMP TABLE saved_{table} ON COMMIT DROP AS "
                         f"SELECT {columns} FROM vulnerability_dashboard_{table}")
        with db.connect() as writer:
            writer.execute("INSERT INTO vulnerability_dashboard_dirty(writer,fixes_only) VALUES(pg_current_xact_id(),false)")
        assert refresh_dashboard()
        for table, columns in tables.items():
            assert not conn.execute(f"""
                WITH rebuilt AS (SELECT {columns} FROM vulnerability_dashboard_{table})
                (TABLE saved_{table} EXCEPT ALL TABLE rebuilt)
                UNION ALL (TABLE rebuilt EXCEPT ALL TABLE saved_{table}) LIMIT 1
            """).fetchone(), table
        print("REBUILD MATCH", list(tables))


def measure_seeded_dashboard():
    """Reuse only the synthetic million-row fixture in the disposable benchmark cluster."""
    with db.connect() as conn:
        if conn.execute("""
            SELECT current_database()='mpvm_test' AND count(*)=1000000
                AND bool_and(asset_id ~ '^a[0-9]+$' AND vulnerability_id ~ '^v[0-9]+$') AS fixture
            FROM asset_card_vulnerabilities
        """).fetchone()["fixture"] is not True:
            pytest.fail("Expected the disposable million-finding fixture in mpvm_test")
        conn.execute("""
            UPDATE asset_card_vulnerabilities SET cve_name='CVE-2026-'||(10000+substr(vulnerability_id,2)::int),
                severity='high' WHERE asset_id='a1' AND vulnerability_instance_id::int <= 41
        """)
        conn.execute("""
            TRUNCATE vulnerability_dashboard_rows, vulnerability_dashboard_population_hosts,
                     vulnerability_dashboard_summary, vulnerability_dashboard_primary,
                     vulnerability_dashboard_edits, vulnerability_dashboard_changes, vulnerability_dashboard_dirty
        """)
        if conn.execute("SELECT to_regclass('vulnerability_dashboard_parts') AS p").fetchone()["p"]:
            conn.execute("TRUNCATE vulnerability_dashboard_parts, vulnerability_dashboard_details, vulnerability_dashboard_refs")
        conn.execute("INSERT INTO vulnerability_dashboard_dirty(writer, fixes_only) VALUES(pg_current_xact_id(),false)")
        conn.execute("INSERT INTO vulnerability_dashboard_changes(rebuild) VALUES(true)")
        conn.execute("ANALYZE asset_card_vulnerabilities")
    initial = perf_counter()
    wal = _lsn()
    _flush()
    print('BUILD', perf_counter()-initial, _lsn()-wal, flush=True)
    for i in range(5):
        before = _lsn()
        start = perf_counter()
        with db.connect() as conn:
            conn.execute("""
                UPDATE asset_card_vulnerabilities SET cve_name=%s
                WHERE asset_id='a1' AND vulnerability_instance_id='1'
            """, (f"CVE-2026-{90000+i}",))
        saved = perf_counter()
        _flush()
        end = perf_counter()
        print("BENCH large", round((saved-start)*1000, 2), round((end-start)*1000, 2), _lsn()-before)
        with db.connect() as conn:
            totals = conn.execute("""
                SELECT payload->'totals' AS totals FROM vulnerability_dashboard_summary
                WHERE origin='' AND scope=''
            """).fetchone()["totals"]
            assert (totals["findings"], totals["unique_vulnerabilities"], totals["unique_cves"]) == (1000000, 8000, 8001)
    for i in range(5):
        before = _lsn()
        start = perf_counter()
        with db.connect() as conn:
            conn.execute("""
                UPDATE asset_card_vulnerabilities SET severity=%s
                WHERE asset_id='a1' AND vulnerability_instance_id::int BETWEEN 2 AND 41
            """, ("high" if i % 2 else "critical",))
        saved = perf_counter()
        _flush()
        print("BENCH batch", round((saved-start)*1000, 2), round((perf_counter()-start)*1000, 2), _lsn()-before)
        with db.connect() as conn:
            row = conn.execute("""
                SELECT payload->'totals' AS totals FROM vulnerability_dashboard_summary
                WHERE origin='' AND scope='critical'
            """).fetchone()["totals"]
            assert (row["findings"] or 0) == (0 if i % 2 else 40)
    with db.connect() as conn:
        print("SIZE", conn.execute("""
            SELECT sum(pg_total_relation_size(oid)) AS bytes FROM pg_class WHERE relkind='r'
            AND relname IN ('vulnerability_dashboard_rows','vulnerability_dashboard_parts',
                'vulnerability_dashboard_details','vulnerability_dashboard_refs')
        """).fetchone()["bytes"])
    repo = VulnerabilityAnalyticsRepository()
    for label, read in (("summary", repo.summary), ("page", lambda: repo.list(source="software", limit=50))):
        times = []
        for _ in range(11):
            start = perf_counter()
            result = read()
            times.append((perf_counter()-start)*1000)
            assert (result["totals"]["findings"] == 1000000 if label == "summary" else len(result["rows"]) == 50)
        print("READ", label, round(median(times[1:]), 2))


def _seed():
    items = [
        {"vulnerability_instance_id": str(n), "vulnerability_id": f"v{n}",
         "cve_name": f"CVE-2026-{10000+n}", "level": "high", "name": f"issue {n}"}
        for n in range(400)
    ]
    card = {"vulnerabilities": {"sources": [{"source": "docker", "collection_type": "docker",
            "groups": [{"collection_id": "web", "name": "web", "items": items}]}]}}
    with db.connect() as conn:
        conn.execute("""
            INSERT INTO asset_cards(asset_id, display_name, asset_type, first_seen, last_seen)
            SELECT 'a'||i, 'web', 'host', '2026-01-01', '2026-01-01' FROM generate_series(1,30) i
        """)
        for i in range(1, 31):
            replace_asset_card_cache(conn, f"a{i}", card, "2026-01-01")
        conn.execute("""
            INSERT INTO vulnerability_passports(internal_id, name, severity, first_seen, last_seen)
            VALUES ('circl:sample', 'Sample', 'critical', 'test', 'test')
        """)
        conn.execute("ANALYZE asset_card_vulnerabilities")
    _flush()
    return items, card


@pytest.mark.integration
def test_card_save(test_db):
    items, card = _seed()
    card.update(asset_id="a1", display_name="web", asset_type="host")
    for i in range(3):
        for event in ("save_same", "save_edit"):
            if event == "save_edit":
                items[i]["level"] = "critical"
            before = _lsn()
            start = perf_counter()
            assert db.upsert_asset_card(card)
            saved = perf_counter()
            _flush()
            end = perf_counter()
            print("BENCH", event, round((saved-start)*1000, 2), round((end-start)*1000, 2), _lsn()-before)
            with db.connect() as conn:
                assert conn.execute("SELECT findings FROM vulnerability_dashboard_primary").fetchone()["findings"] == 12000


@pytest.mark.integration
def test_writes(test_db):
    items, card = _seed()
    for i in range(3):
        for event in ("same", "edit", "cti", "suppress", "restore"):
            before = _lsn()
            start = perf_counter()
            with db.connect() as conn:
                if event == "cti":
                    data = {"matches": [{"passport_id": "circl:sample", "cve": "CVE-2026-9999",
                                         "package": "web", "version": str(i)}]}
                    conn.execute("""
                        INSERT INTO wazuh_asset_assessments(asset_id,inventory_at,checked_at,result)
                        SELECT asset_id,last_seen,now(),%s::jsonb FROM asset_cards WHERE asset_id='a1'
                        ON CONFLICT (asset_id) DO UPDATE SET result=excluded.result
                    """, (json.dumps(data),))
                else:
                    if event == "edit":
                        items[i]["level"] = "critical"
                    elif event == "suppress":
                        items.append({"vulnerability_instance_id": "extra", "cve_name": "CVE-2026-9999"})
                    elif event == "restore":
                        items.pop()
                    replace_asset_card_cache(conn, "a1", card, f"2026-02-0{i+1}")
                changed = conn.execute("""
                    SELECT n_tup_ins+n_tup_upd+n_tup_del AS n FROM pg_stat_xact_user_tables
                    WHERE relname='asset_card_vulnerabilities'
                """).fetchone()["n"]
            saved = perf_counter()
            _flush()
            end = perf_counter()
            print("BENCH", event, round((saved-start)*1000, 2), round((end-start)*1000, 2),
                  _lsn()-before, changed)
            with db.connect() as conn:
                assert conn.execute("SELECT findings FROM vulnerability_dashboard_primary").fetchone()["findings"] == (
                    12000 if i == 0 and event in ("same", "edit") else 12001
                )
