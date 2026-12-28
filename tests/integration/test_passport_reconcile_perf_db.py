"""Passport reconciliation is scoped to relevant passports; field catalog is per asset."""
import itertools
import json

import pytest

from app import db
from app.persistence import codecs
from app.repositories.passports import catalog as passport_catalog

pytestmark = pytest.mark.integration


def _passport(conn, internal_id, name, cves, now, detail=None):
    conn.execute(
        """
        INSERT INTO vulnerability_passports(internal_id, name, cves_json, raw_record_json, raw_detail_json, first_seen, last_seen)
        VALUES (%s, %s, %s, %s, %s, %s, %s)
        """,
        (internal_id, name, json.dumps([{"displayName": c} for c in cves]), "{}", detail, now, now),
    )


def _finding(conn, asset_id, group_id, instance, vulnerability_id, cve, now):
    return conn.execute(
        """
        INSERT INTO asset_card_vulnerabilities(asset_id, group_id, vulnerability_instance_id, vulnerability_id, cve_name, updated_at)
        VALUES (%s, %s, %s, %s, %s, %s) RETURNING id
        """,
        (asset_id, group_id, instance, vulnerability_id, cve, now),
    ).fetchone()["id"]


def test_empty_card_removes_old_links_without_running_matcher(test_db, monkeypatch):
    from app.repositories.asset_cards import cache

    with db.connect() as conn:
        conn.execute("INSERT INTO asset_cards(asset_id,first_seen,last_seen) VALUES('a','1','1')")
        group = conn.execute("""
            INSERT INTO asset_card_vulnerability_groups
                (asset_id,source_type,collection_type,collection_id,group_order,updated_at)
            VALUES('a','os','os','g',0,'1') RETURNING id
        """).fetchone()["id"]
        _passport(conn, "direct", "direct", [], "1")
        _finding(conn, "a", group, "one", "direct", None, "1")
        assert db.reconcile_asset_card_vulnerability_passport_links(conn, None, "1") == 1
        monkeypatch.setattr(cache, "_reconcile_locked", lambda *a, **k: pytest.fail("No findings left to match"))
        cache.replace_asset_card_cache(conn, "a", {}, "2")
        assert not conn.execute("SELECT FROM asset_card_vulnerabilities WHERE asset_id='a'").fetchone()
        assert not conn.execute("SELECT FROM asset_card_vulnerability_passports").fetchone()


def test_background_repair_skips_busy_cards_preserves_links_and_retries_gaps(test_db):
    from app.persistence import locks
    from app.repositories.asset_cards.passport_links import repair_missing_links

    with db.connect() as conn:
        conn.execute("INSERT INTO asset_cards(asset_id,first_seen,last_seen) VALUES('a','1','1')")
        group = conn.execute("""
            INSERT INTO asset_card_vulnerability_groups
                (asset_id,source_type,collection_type,collection_id,group_order,updated_at)
            VALUES('a','os','os','g',0,'1') RETURNING id
        """).fetchone()["id"]
        missing = _finding(conn, "a", group, "one", "late", None, "1")
        direct = _finding(conn, "a", group, "two", "direct", "CVE-2025-1234", "1")
        fallback = _finding(conn, "a", group, "three", None, "CVE-2025-1234", "1")
        existing = _finding(conn, "a", group, "four", "direct", None, "1")
        _passport(conn, "direct", "direct", [], "1")
        _passport(conn, "generic", "generic", ["CVE-2025-1234"], "1")
        conn.execute("""
            INSERT INTO asset_card_vulnerability_passports
                (asset_vulnerability_id, passport_internal_id, match_method, linked_at)
            VALUES (%s, 'generic', 'cve_generic', 'original')
        """, (existing,))
    with db.connect() as conn:
        locks._lock_vulnerability_passport_writes(conn)
        assert repair_missing_links(0) is None
    with db.connect() as conn:
        conn.execute("SELECT FROM asset_cards WHERE asset_id='a' FOR UPDATE")
        assert repair_missing_links(0) == (fallback, 3, 0)
    assert repair_missing_links(0, 1) == (missing, 1, 0)
    assert repair_missing_links(missing) == (fallback, 2, 2)
    assert repair_missing_links(fallback) == (fallback, 0, 0)
    assert repair_missing_links(0) == (missing, 1, 0)
    with db.connect() as conn:
        rows = {r["asset_vulnerability_id"]: r for r in conn.execute("SELECT * FROM effective_passport_links")}
        assert rows[existing]["linked_at"] == "original"
        assert rows[existing]["passport_internal_id"] == "generic"
        assert rows[direct]["match_method"] == "vulner_id"
        assert rows[fallback]["match_method"] == "cve_generic"
        _passport(conn, "late", "late", [], "2")
    assert repair_missing_links(0) == (missing, 1, 1)
    assert repair_missing_links(0) == (0, 0, 0)


def test_link_freshness_follows_scope_and_operation_order(test_db, monkeypatch):
    from app.repositories.asset_cards import passport_links

    monkeypatch.setattr(passport_links, "_RECONCILE_FULL_CHUNK_FINDINGS", 1)
    reconcile = db.reconcile_asset_card_vulnerability_passport_links

    def stamps():
        return {
            (row["asset_id"], pid): row["linked_at"]
            for pid in ("P1", "P2")
            for row in db.list_asset_card_links_for_vulnerability_passport(pid)
        }

    def versions(conn):
        return [r["ctid"] for r in conn.execute(
            "SELECT ctid::text FROM asset_card_vulnerability_passports ORDER BY asset_vulnerability_id"
        )]

    with db.connect() as conn:
        for pid in ("P1", "P2"):
            _passport(conn, pid, pid, [], "start")
        for asset in ("a", "b"):
            conn.execute("INSERT INTO asset_cards(asset_id,first_seen,last_seen) VALUES(%s,'1','1')", (asset,))
            group = conn.execute("""
                INSERT INTO asset_card_vulnerability_groups
                    (asset_id,source_type,collection_type,collection_id,group_order,updated_at)
                VALUES(%s,'os','os','g',0,'1') RETURNING id
            """, (asset,)).fetchone()
            for pid in ("P1", "P2"):
                _finding(conn, asset, group["id"], asset + pid, pid, None, "1")
        assert reconcile(conn, None, "z") == 4
        initial = versions(conn)
        assert reconcile(conn, None, "a", asset_id="a") == 2
        assert versions(conn) == initial
    expected = {("a", "P1"): "a", ("a", "P2"): "a", ("b", "P1"): "z", ("b", "P2"): "z"}
    assert stamps() == expected
    with db.connect() as conn:
        assert reconcile(conn, ["P1"], "x") == 2
        targeted = versions(conn)
        assert sum(a != b for a, b in zip(initial, targeted, strict=True)) == 2
        assert reconcile(conn, ["P1"], "x") == 2
        assert versions(conn) == targeted
    expected.update({("a", "P1"): "x", ("b", "P1"): "x"})
    assert stamps() == expected
    with pytest.raises(RuntimeError), db.connect() as conn:
        assert reconcile(conn, None, "rollback") == 4
        raise RuntimeError
    assert stamps() == expected
    with db.connect() as conn:
        assert reconcile(conn, None, "a") == 4
        assert versions(conn) == targeted
    assert stamps() == dict.fromkeys(expected, "a")


def test_reconcile_links_by_id_and_by_cve_and_ignores_unrelated_passports(test_db):
    now = db.now_utc()
    with db.connect() as conn:
        conn.execute(
            "INSERT INTO asset_cards(asset_id,display_name,os_name,first_seen,last_seen) VALUES('a','a','Ubuntu 22.04',%s,%s)",
            (now, now),
        )
        group_id = conn.execute(
            """
            INSERT INTO asset_card_vulnerability_groups(asset_id,source_type,collection_type,collection_id,group_order,updated_at)
            VALUES('a','host','c','g1',0,%s) RETURNING id
            """,
            (now,),
        ).fetchone()["id"]
        _passport(conn, "P-ID", "by id", ["CVE-1-1"], now)
        _passport(conn, "P-GENERIC", "generic", ["CVE-2-2"], now)
        _passport(conn, "P-UBUNTU", "ubuntu fix", ["CVE-2-2"], now, detail="ubuntu")
        _passport(conn, "P-DEBIAN", "debian fix", ["CVE-2-2"], now, detail="debian")
        _passport(conn, "P-OTHER", "unrelated", ["CVE-9-9"], now)
        _passport(conn, "P-NOCVE", "no cve", [], now)
        f1 = _finding(conn, "a", group_id, "i1", "P-ID", None, now)
        f2 = _finding(conn, "a", group_id, "i2", None, "cve-2-2", now)
        f3 = _finding(conn, "a", group_id, "i3", None, "CVE-404", now)
        db.reconcile_asset_card_vulnerability_passport_links(conn, None, now, asset_id="a")
        links = {
            r["asset_vulnerability_id"]: (r["passport_internal_id"], r["match_method"])
            for r in conn.execute("SELECT * FROM asset_card_vulnerability_passports").fetchall()
        }
    assert links[f1] == ("P-ID", "vulner_id")
    assert links[f2] == ("P-UBUNTU", "cve_os")
    assert f3 not in links


def test_search_field_catalog_matches_search_index_and_is_replaced_per_asset(test_db):
    now = db.now_utc()
    with db.connect() as conn:
        for asset_id, host in (("a", "alpha"), ("b", "beta")):
            conn.execute(
                "INSERT INTO asset_cards(asset_id,display_name,hostname,first_seen,last_seen) VALUES(%s,%s,%s,%s,%s)",
                (asset_id, asset_id, host, now, now),
            )
            db.replace_asset_card_search_index(
                conn, asset_id, {"asset_id": asset_id, "display_name": asset_id, "hostname": host}, now
            )
        # Re-indexing must not duplicate catalog rows.
        db.replace_asset_card_search_index(conn, "a", {"asset_id": "a", "hostname": "alpha2"}, now)
    fields = {(r["field_path"], r["value_type"]): r for r in db.list_asset_card_search_fields(q="hostname")["rows"]}
    host = fields[("asset.hostname", "text")]
    assert host["asset_count"] == 2
    assert host["sample_value"] == "alpha2"
    expected = {
        (r["field_path"], r["value_type"]): r["asset_count"]
        for r in db.list_asset_card_search_fields(limit=500)["rows"]
    }
    with db.connect() as conn:
        raw = conn.execute(
            "SELECT field_path, value_type, COUNT(DISTINCT asset_id) AS n FROM asset_card_search_fields GROUP BY 1, 2"
        ).fetchall()
    assert {(r["field_path"], r["value_type"]): r["n"] for r in raw} == expected


def test_passport_cve_table_follows_passport_writes_and_tolerates_bad_json(test_db):
    now = db.now_utc()

    def cves():
        with db.connect() as conn:
            return sorted(
                (r["passport_internal_id"], r["cve_name"])
                for r in conn.execute("SELECT * FROM vulnerability_passport_cves").fetchall()
            )

    with db.connect() as conn:
        _passport(conn, "P1", "one", ["cve-1-1", "CVE-1-1", "CVE-2-2"], now)
        _passport(conn, "P2", "none", [], now)
        conn.execute(
            "INSERT INTO vulnerability_passports(internal_id, cves_json, first_seen, last_seen) VALUES ('BAD', 'not json', %s, %s)",
            (now, now),
        )
    assert cves() == [("P1", "CVE-1-1"), ("P1", "CVE-2-2")]
    with db.connect() as conn:
        conn.execute("UPDATE vulnerability_passports SET cves_json = %s WHERE internal_id = 'P1'", (json.dumps(["cve-3-3"]),))
    assert cves() == [("P1", "CVE-3-3")]
    with db.connect() as conn:
        conn.execute("DELETE FROM vulnerability_passports WHERE internal_id = 'P1'")
    assert cves() == []


def test_passport_os_family_follows_passport_text(test_db):
    now = db.now_utc()

    def family(internal_id):
        with db.connect() as conn:
            row = conn.execute(
                "SELECT os_family FROM vulnerability_passport_os_family WHERE passport_internal_id = %s",
                (internal_id,),
            ).fetchone()
        return row["os_family"] if row else "missing"

    with db.connect() as conn:
        _passport(conn, "W", "Windows fix", [], now)
        _passport(conn, "G", "generic", [], now)
        _passport(conn, "D", "generic", [], now, detail="patched in Debian")
    assert (family("W"), family("G"), family("D")) == ("windows", None, "debian")
    with db.connect() as conn:
        conn.execute("UPDATE vulnerability_passports SET raw_detail_json = 'red hat advisory' WHERE internal_id = 'D'")
    assert family("D") == "rhel"


def _links(conn):
    return {
        r["asset_vulnerability_id"]: r["passport_internal_id"]
        for r in conn.execute("SELECT * FROM asset_card_vulnerability_passports").fetchall()
    }


def test_reconcile_limited_to_changed_passports_leaves_other_links_alone(test_db):
    now = db.now_utc()
    with db.connect() as conn:
        conn.execute(
            "INSERT INTO asset_cards(asset_id,display_name,os_name,first_seen,last_seen) VALUES('a','a','Ubuntu 22.04',%s,%s)",
            (now, now),
        )
        group_id = conn.execute(
            """
            INSERT INTO asset_card_vulnerability_groups(asset_id,source_type,collection_type,collection_id,group_order,updated_at)
            VALUES('a','host','c','g1',0,%s) RETURNING id
            """,
            (now,),
        ).fetchone()["id"]
        _passport(conn, "OLD", "generic", ["CVE-1-1"], now)
        _passport(conn, "OTHER", "other", ["CVE-9-9"], now)
        changed = _finding(conn, "a", group_id, "i1", None, "CVE-1-1", now)
        untouched = _finding(conn, "a", group_id, "i2", None, "CVE-9-9", now)
        # A deliberately stale link: only a full relink would repair it.
        conn.execute(
            "INSERT INTO asset_card_vulnerability_passports VALUES (%s, 'OLD', 'stale', %s)", (untouched, now)
        )
        db.reconcile_asset_card_vulnerability_passport_links(conn, None, now, asset_id="a")
        assert _links(conn) == {changed: "OLD", untouched: "OTHER"}
        conn.execute(
            "INSERT INTO asset_card_vulnerability_passports VALUES (%s, 'OLD', 'stale', %s) ON CONFLICT DO NOTHING", (untouched, now)
        )
        conn.execute("DELETE FROM asset_card_vulnerability_passports WHERE asset_vulnerability_id = %s", (untouched,))
        conn.execute(
            "INSERT INTO asset_card_vulnerability_passports VALUES (%s, 'OLD', 'stale', %s)", (untouched, now)
        )
        _passport(conn, "NEW", "ubuntu fix", ["CVE-1-1"], now, detail="ubuntu")
        assert db.reconcile_asset_card_vulnerability_passport_links(conn, ["NEW"], now) == 1
        links = _links(conn)
    assert links[changed] == "NEW"
    assert links[untouched] == "OLD"


def test_reconcile_without_scope_relinks_every_asset_in_chunks(test_db, monkeypatch):
    monkeypatch.setattr(db, "_RECONCILE_FULL_CHUNK_FINDINGS", 1)
    now = db.now_utc()
    with db.connect() as conn:
        _passport(conn, "P", "generic", ["CVE-1-1"], now)
        findings = []
        for asset in ("a", "b", "c"):
            conn.execute("INSERT INTO asset_cards(asset_id,display_name,first_seen,last_seen) VALUES(%s,%s,%s,%s)", (asset, asset, now, now))
            group_id = conn.execute(
                """
                INSERT INTO asset_card_vulnerability_groups(asset_id,source_type,collection_type,collection_id,group_order,updated_at)
                VALUES(%s,'host','c','g',0,%s) RETURNING id
                """,
                (asset, now),
            ).fetchone()["id"]
            findings.append(_finding(conn, asset, group_id, f"i-{asset}", None, "CVE-1-1", now))
        assert db.reconcile_asset_card_vulnerability_passport_links(conn, None, now) == 3
        assert set(_links(conn)) == set(findings)


def test_upsert_passports_saves_in_batches_and_reports_progress(test_db, monkeypatch):
    monkeypatch.setattr(passport_catalog, "PASSPORT_SAVE_BATCH_SIZE", 2)
    events = []
    result = db.upsert_vulnerability_passports(
        [{"internal_id": f"P{i}", "name": f"n{i}"} for i in range(5)],
        progress=lambda stage, done, total: events.append((stage, done, total)),
    )
    assert result["saved"] == 5
    assert [e for e in events if e[0] == "save"] == [("save", 2, 5), ("save", 4, 5), ("save", 5, 5)]
    with db.connect() as conn:
        assert conn.execute("SELECT COUNT(*) AS n FROM vulnerability_passports").fetchone()["n"] == 5


def _passport_state(internal_id):
    with db.connect() as conn:
        return conn.execute(
            "SELECT last_seen, source_pdql, name FROM vulnerability_passports WHERE internal_id = %s",
            (internal_id,),
        ).fetchone()


def _cve_rows():
    with db.connect() as conn:
        return sorted(
            (r["passport_internal_id"], r["cve_name"])
            for r in conn.execute("SELECT * FROM vulnerability_passport_cves").fetchall()
        )


def test_upsert_rewrites_only_changed_passports(test_db, monkeypatch):
    ticks = itertools.count()
    monkeypatch.setattr(codecs, "now_utc", lambda: f"2026-11-04T10:00:00.{next(ticks):06d}+00:00")
    passports = [
        {"internal_id": "P1", "name": "one", "cves": [{"displayName": "CVE-1-1"}]},
        {"internal_id": "P2", "name": "two", "cves": [{"displayName": "CVE-2-2"}]},
    ]
    first = db.upsert_vulnerability_passports(passports, source_pdql="q1")
    assert first["saved"] == 2 and first["changed"] == 2
    assert _cve_rows() == [("P1", "CVE-1-1"), ("P2", "CVE-2-2")]
    seen_before = _passport_state("P1")["last_seen"]

    # A trigger run would restore the deleted rows; unchanged passports must not run it.
    with db.connect() as conn:
        conn.execute("DELETE FROM vulnerability_passport_cves")
    again = db.upsert_vulnerability_passports(passports, source_pdql="q2")
    assert again["saved"] == 2 and again["changed"] == 0 and again["passport_links"] == 0
    assert _cve_rows() == []
    state = _passport_state("P1")
    assert state["last_seen"] != seen_before and state["source_pdql"] == "q2"

    passports[1] = {"internal_id": "P2", "name": "two", "cves": [{"displayName": "CVE-3-3"}]}
    changed = db.upsert_vulnerability_passports(passports, source_pdql="q2")
    assert changed["changed"] == 1
    assert _cve_rows() == [("P2", "CVE-3-3")]


def test_upsert_tolerates_repeated_internal_ids(test_db):
    result = db.upsert_vulnerability_passports(
        [{"internal_id": "P1", "name": "old"}, {"internal_id": "P1", "name": "new"}]
    )
    assert result["saved"] == 1
    assert _passport_state("P1")["name"] == "new"


def test_reconcile_of_very_many_passports_relinks_every_asset_instead(test_db, monkeypatch):
    monkeypatch.setattr(db, "_RECONCILE_TARGETED_MAX_PASSPORTS", 1)
    now = db.now_utc()
    with db.connect() as conn:
        conn.execute("INSERT INTO asset_cards(asset_id,display_name,first_seen,last_seen) VALUES('a','a',%s,%s)", (now, now))
        group_id = conn.execute(
            """
            INSERT INTO asset_card_vulnerability_groups(asset_id,source_type,collection_type,collection_id,group_order,updated_at)
            VALUES('a','host','c','g',0,%s) RETURNING id
            """,
            (now,),
        ).fetchone()["id"]
        _passport(conn, "P1", "one", ["CVE-1-1"], now)
        _passport(conn, "P2", "two", ["CVE-2-2"], now)
        _passport(conn, "OTHER", "other", ["CVE-9-9"], now)
        unrelated = _finding(conn, "a", group_id, "i-other", None, "CVE-9-9", now)
        # Only a relink of every finding (not just those of P1/P2) removes this stale link.
        conn.execute("INSERT INTO asset_card_vulnerability_passports VALUES (%s, 'P1', 'stale', %s)", (unrelated, now))
        db.reconcile_asset_card_vulnerability_passport_links(conn, ["P1", "P2"], now)
        assert _links(conn) == {unrelated: "OTHER"}


def _catalog_passport(internal_id, version="1.0", external_id="PT-1", name="fix"):
    return {
        "internal_id": internal_id, "external_id": external_id, "name": name,
        "package_id": "pkg", "package_version": version, "cves": [{"displayName": "CVE-1-1"}],
    }


def _seed_asset_with_finding(vulnerability_id):
    now = db.now_utc()
    with db.connect() as conn:
        conn.execute("INSERT INTO asset_cards(asset_id,display_name,first_seen,last_seen) VALUES('a','a',%s,%s)", (now, now))
        group_id = conn.execute(
            """
            INSERT INTO asset_card_vulnerability_groups(asset_id,source_type,collection_type,collection_id,group_order,updated_at)
            VALUES('a','host','c','g',0,%s) RETURNING id
            """,
            (now,),
        ).fetchone()["id"]
        return _finding(conn, "a", group_id, "i1", vulnerability_id, "CVE-1-1", now)


def _passport_ids():
    with db.connect() as conn:
        return sorted(r["internal_id"] for r in conn.execute("SELECT internal_id FROM vulnerability_passports").fetchall())


def _link_of(finding_id):
    with db.connect() as conn:
        row = conn.execute(
            "SELECT passport_internal_id FROM asset_card_vulnerability_passports WHERE asset_vulnerability_id = %s",
            (finding_id,),
        ).fetchone()
    return row["passport_internal_id"] if row else None


def test_complete_refresh_replaces_reissued_passport_and_moves_detail_and_links(test_db):
    db.upsert_vulnerability_passports([_catalog_passport("OLD")])
    db.upsert_vulnerability_passport_detail("OLD", {"name": "fix", "howToFix": "update"})
    finding = _seed_asset_with_finding("OLD")
    with db.connect() as conn:
        db.reconcile_asset_card_vulnerability_passport_links(conn, None, db.now_utc())
    assert _link_of(finding) == "OLD"

    # MP VM re-issued the passport under a new internalId with a bumped package version.
    result = db.upsert_vulnerability_passports([_catalog_passport("NEW", version="2.0")], full_catalog=True)

    assert result["replaced"] == 1 and result["stale"] == 0
    assert _passport_ids() == ["NEW"]
    assert _link_of(finding) == "NEW"
    assert db.get_vulnerability_passport("NEW")["raw_detail"]["howToFix"] == "update"


def test_complete_refresh_heals_duplicates_left_by_earlier_refreshes(test_db):
    # Both rows are already stored: the old one is no longer reported by MP VM.
    db.upsert_vulnerability_passports([_catalog_passport("OLD"), _catalog_passport("NEW", version="2.0")])
    finding = _seed_asset_with_finding(None)
    with db.connect() as conn:
        db.reconcile_asset_card_vulnerability_passport_links(conn, None, db.now_utc())

    result = db.upsert_vulnerability_passports([_catalog_passport("NEW", version="2.0")], full_catalog=True)

    assert result["replaced"] == 1
    assert _passport_ids() == ["NEW"]
    assert _link_of(finding) == "NEW"


def test_partial_refresh_keeps_passports_it_cannot_prove_are_gone(test_db):
    db.upsert_vulnerability_passports([_catalog_passport("OLD")])
    result = db.upsert_vulnerability_passports([_catalog_passport("NEW", version="2.0")])
    assert result["replaced"] == 0 and _passport_ids() == ["NEW", "OLD"]


def test_complete_refresh_reports_but_keeps_passports_without_successor(test_db):
    db.upsert_vulnerability_passports([_catalog_passport("GONE", external_id="PT-9"), _catalog_passport("OLD")])
    result = db.upsert_vulnerability_passports([_catalog_passport("NEW", version="2.0")], full_catalog=True)
    assert result["replaced"] == 1 and result["stale"] == 1
    assert _passport_ids() == ["GONE", "NEW"]
