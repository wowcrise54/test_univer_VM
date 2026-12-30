"""Cross-process save markers and projection freshness on disposable PostgreSQL."""
import json
from threading import Event
from unittest.mock import Mock

import pytest

from app import db
from app.repositories import risk_projection
from app.repositories.asset_cards import cards, link_progress, save_state
from app.repositories.risk import RiskRepository
from app.services import passport_link_repair


def sample():
    return {
        "asset_id": "delta-a",
        "root": {"objectId": "delta-a", "data": {"hostname": "test", "osName": "Ubuntu", "osVersion": "22.04"}},
        "nodes": [{"path": "asset.device", "data": {"name": "ssd"}}],
        "collections": [{"path": "asset.software", "name": "software", "count": 1, "fetched_count": 1,
                         "items": [{"path": "asset.software[0]", "data": {"name": "Editor", "version": "1"}}]}],
        "table_rows": [{"path": "same", "value": "a"}, {"path": "same", "value": "b"}],
        "vulnerabilities": {"sources": [{"source": "os", "collection_type": "os", "groups": [{
            "collection_id": "os-1", "name": "Linux", "items": [{
                "vulnerability_id": "P-1", "vulnerability_instance_id": "instance",
            }],
        }]}]},
        "stats": {"complete": True},
    }


def events():
    with db.connect() as conn:
        return conn.execute("SELECT count(*) n FROM runtime_outbox WHERE topic='AssetInventoryUpdated'").fetchone()["n"]


def structure(host):
    child = f"{host}-package"
    return {
        "asset_id": host, "root": {"objectId": host, "data": {"fqdn": "worker.test"}},
        "stats": {"complete": True, "remote_asset_id": host},
        "nodes": [{"path": "asset.packages[0]", "object_id": child, "data": {"name": "lib"}}],
        "collections": [{"path": "asset.packages", "name": "packages", "parent_object_id": host,
                         "items": [{"path": "asset.packages[0]", "object_id": child, "data": {"name": "lib"},
                                    "node": {"objectId": child, "data": {"version": "1"}}}]}],
        "table_rows": [{"path": "same", "value": "host-a", "parent_object_id": host},
                       {"path": "same", "value": None, "parent_object_id": child}],
    }


def test_recreated_host_updates_only_structure_references(test_db, monkeypatch):
    from app.repositories.asset_cards import cache
    from scripts.compare_card_snapshots import compare

    def identities(conn):
        return [conn.execute(f"SELECT id FROM asset_card_{table} ORDER BY id").fetchall()
                for table in ("nodes", "collections", "collection_items", "table_rows")]

    decisions = compare(structure("host-a"), structure("host-b"))["normalized_sections"]
    assert all(decisions[k] == "references_only" for k in ("nodes", "collections", "table_rows"))
    db.upsert_asset_card(structure("host-a"))
    with db.connect() as conn:
        original = identities(conn)
    monkeypatch.setattr(cache, "_merge_structure", Mock(side_effect=AssertionError("full merge")))
    for host in ("host-b", "host-c"):
        card = structure(host)
        saved = db.upsert_asset_card(card)
        assert saved["asset_id"] == "host-a"
        with db.connect() as conn:
            assert identities(conn) == original
            parent = conn.execute("SELECT * FROM asset_cards").fetchone()
            loaded = cards.load_asset_card_structure(conn, "host-a")
            for key in ("nodes", "collections", "table_rows"):
                assert saved["stats"]["section_decisions"][key] == "references_only"
                assert loaded[key] == json.loads(parent[key + "_json"]) == card[key]
            assert conn.execute("""SELECT 1 FROM asset_card_collections c JOIN asset_cards a USING(asset_id)
                                   WHERE c.parent_object_id=a.root_json::jsonb->>'objectId'""").fetchone()
            for table in ("nodes", "collection_items"):
                assert conn.execute(f"SELECT object_id FROM asset_card_{table}").fetchone()["object_id"] == host + "-package"
            assert [r["parent_object_id"] for r in conn.execute(
                "SELECT parent_object_id FROM asset_card_table_rows ORDER BY row_order"
            )] == [host, host + "-package"]
        repeat = db.upsert_asset_card(structure(host))
        assert set(repeat["stats"]["section_decisions"].values()) == {"reused"}


def test_real_structure_changes_and_invalidated_outputs_force_merge(test_db):
    db.upsert_asset_card(structure("host-a"))
    card = structure("host-b")
    card["nodes"][0]["data"]["objectId"] = "business-value"
    card["collections"][0]["items"][0]["node"]["data"]["version"] = "2"
    card["table_rows"].reverse()
    decisions = db.upsert_asset_card(card)["stats"]["section_decisions"]
    with db.connect() as conn:
        loaded = cards.load_asset_card_structure(conn, "host-a")
        for key in ("nodes", "collections", "table_rows"):
            assert decisions[key] == "content_changed"
            assert loaded[key] == card[key]
        conn.execute("DELETE FROM asset_card_collection_items")
        conn.execute("UPDATE asset_card_nodes SET object_id='stale'")
        conn.execute("UPDATE asset_card_save_state SET sizes=jsonb_set(sizes,'{table_rows}','99')")
    card["asset_id"] = card["stats"]["remote_asset_id"] = card["root"]["objectId"] = "host-c"
    card["collections"][0]["parent_object_id"] = "host-c"
    card["table_rows"][1]["parent_object_id"] = "host-c"
    decisions = db.upsert_asset_card(card)["stats"]["section_decisions"]
    assert decisions["table_rows"] == "count_mismatch:table_rows"
    assert decisions["nodes"] == decisions["collections"] == "invalidated"
    with db.connect() as conn:
        assert cards.load_asset_card_structure(conn, "host-a") == {k: card[k] for k in ("nodes", "collections", "table_rows")}
        assert conn.execute("SELECT object_id FROM asset_card_nodes").fetchone()["object_id"] == "host-b-package"


def test_structure_refresh_rolls_back_with_the_save(test_db, monkeypatch):
    old = structure("host-a")
    db.upsert_asset_card(old)
    monkeypatch.setattr(cards, "assert_owner", Mock(side_effect=RuntimeError("lease lost")))
    with pytest.raises(RuntimeError, match="lease lost"):
        db.upsert_asset_card(structure("host-b"))
    with db.connect() as conn:
        assert cards.load_asset_card_structure(conn, "host-a") == {key: old[key] for key in ("nodes", "collections", "table_rows")}


def test_snapshot_comparison_reports_only_counts_and_known_fields():
    from scripts.compare_card_snapshots import compare

    before, after = sample(), sample()
    before["nodes"][0]["raw"] = "private-content"
    after["nodes"][0]["data"]["private-field"] = "private-value"
    after["vulnerabilities"]["sources"][0]["groups"][0]["items"][0]["vulnerability_instance_id"] = "private-id"
    result = compare(before, after)
    assert result["distinct_instance_ids"] == {"before": 1, "after": 1, "shared": 0}
    assert result["positional_changes"]["nodes[].raw"] == 1
    assert result["normalized_sections"]["vulnerabilities"] == "content_changed"
    assert "private" not in json.dumps(result)
    assert compare(before, sample())["normalized_sections"]["nodes"] == "reused"


def test_normalized_documents_and_selective_counts(test_db, monkeypatch):
    card = sample()
    card["nodes"][0]["data"].update(size=1, raw_record={"id": 123})
    card["collections"][0]["items"][0]["raw"] = 1
    card["table_rows"][0]["raw_value"] = 1
    card["vulnerabilities"]["sources"][0]["groups"][0]["items"][0]["raw_detail"] = 1
    db.upsert_asset_card(card)
    repeat = sample()
    repeat["nodes"][0]["data"] = {"size": 1, "name": "ssd"}
    spy = Mock(wraps=save_state.sizes)
    monkeypatch.setattr(save_state, "sizes", spy)
    result = db.upsert_asset_card(repeat)
    assert set(result["stats"]["section_decisions"].values()) == {"reused"}
    assert spy.call_count == 1
    assert "build_search" not in result["stats"]["save_stages_ms"]
    repeat["table_rows"].reverse()
    db.upsert_asset_card(repeat)
    assert "table_rows" not in spy.call_args_list[-2].args[-1]
    assert spy.call_args.args[-1] == {"table_rows"}
    with db.connect() as conn:
        assert [r["value_text"] for r in conn.execute(
            "SELECT value_text FROM asset_card_table_rows ORDER BY row_order"
        )] == ["b", "a"]
        assert conn.execute("SELECT sizes FROM asset_card_save_state").fetchone()["sizes"] == save_state.sizes(
            conn, "delta-a"
        )


def test_counts_skip_changed_findings_but_repair_missing_unchanged_rows(test_db, monkeypatch):
    card = sample()
    db.upsert_asset_card(card)
    spy = Mock(wraps=save_state.sizes)
    monkeypatch.setattr(save_state, "sizes", spy)
    card["vulnerabilities"]["sources"][0]["groups"][0]["items"][0]["status"] = "active"
    db.upsert_asset_card(card)
    before, after = spy.call_args_list
    assert before.args[-1] == {"nodes", "collections", "table_rows", "search", "inventory"}
    assert after.args[-1] == {"vulnerabilities", "links"}
    with db.connect() as conn:
        conn.execute("DELETE FROM asset_card_vulnerabilities WHERE asset_id='delta-a'")
    saved = db.upsert_asset_card(card)
    assert saved["stats"]["section_decisions"]["vulnerabilities"] == "count_mismatch:vulnerabilities"
    assert saved["stats"]["finding_changes"]["inserted"] == 1
    with db.connect() as conn:
        assert conn.execute("SELECT sizes FROM asset_card_save_state").fetchone()["sizes"] == save_state.sizes(
            conn, "delta-a"
        )
    assert set(db.upsert_asset_card(card)["stats"]["section_decisions"].values()) == {"reused"}


@pytest.mark.parametrize("source,reference", [("os", "host"), ("software", "host"), ("software", "group")])
def test_recreated_host_retains_unique_finding_and_updates_search_and_link(test_db, source, reference):
    with db.connect() as conn:
        conn.execute("""INSERT INTO vulnerability_passports(internal_id,name,first_seen,last_seen)
                        VALUES ('P-1','demo','1','1')""")
    card = sample()
    section = card["vulnerabilities"]["sources"][0]
    section.update(source=source, collection_type="HostSoftVulnerabilities" if source == "software" else "HostOSVulnerabilities")
    group = section["groups"][0]
    for remote in ("delta-a", "delta-b", "delta-c"):
        card["asset_id"] = card["root"]["objectId"] = card["stats"]["remote_asset_id"] = remote
        card["nodes"][0]["object_id"] = remote
        card["collections"][0]["parent_object_id"] = remote
        group["collection_id"] = f"group-{remote}"
        obj = remote if reference == "host" else group["collection_id"]
        description = f"P-1_{obj}" if source == "software" else "static-description"
        group["items"][0].update(vulnerability_instance_id=f"instance-{remote}", object_id=obj,
                                 description_key=description, package_name="lib", package_version="1")
        saved = db.upsert_asset_card(card)
        assert saved["asset_id"] == "delta-a"
        stats = saved["stats"]
        with db.connect() as conn:
            row = conn.execute("""SELECT f.id, f.group_id, g.collection_id, f.vulnerability_json, f.vulnerability_instance_id,
                                  f.object_id, f.description_key, l.passport_internal_id, l.linked_at
                                  FROM asset_card_vulnerabilities f
                                  JOIN asset_card_vulnerability_groups g ON g.id=f.group_id
                                  JOIN effective_passport_links l ON l.asset_vulnerability_id=f.id""").fetchone()
            assert row["collection_id"] == group["collection_id"]
            assert row["passport_internal_id"] == "P-1"
            assert row["linked_at"] == saved["last_seen"]
            assert row["object_id"] == obj
            assert row["description_key"] == json.loads(row["vulnerability_json"])["description_key"] == description
            assert json.loads(row["vulnerability_json"])["vulnerability_instance_id"] == (
                row["vulnerability_instance_id"]
            ) == f"instance-{remote}"
            assert conn.execute("""SELECT value_text FROM asset_card_search_fields
                                   WHERE field_path='asset.assetId'""").fetchall() == [{"value_text": remote}]
            assert conn.execute("""SELECT sample_value FROM asset_card_search_field_catalog
                                   WHERE field_path='asset.assetId'""").fetchall() == [{"sample_value": remote}]
        if remote == "delta-a":
            first = row["id"]
            original_group = row["group_id"]
        else:
            assert row["id"] == first
            assert row["group_id"] == original_group
            assert stats["finding_changes"] == {
                "instance_matches": 0, "rebound_matches": 1, "anonymous_matches": 0,
                "updated": 1, "removed": 0, "inserted": 0, "reference_updates": 1,
            }
            assert stats["section_decisions"]["search"] == "remote_id_only"
            assert "write_search_fields" not in stats["save_stages_ms"]
            assert "software" not in stats["save_stages_ms"]
    card["nodes"][0]["object_id"] = "new-component"
    db.upsert_asset_card(card)
    assert card["stats"]["section_decisions"]["search"] == "reused"
    assert "nodes" in card["stats"]["save_stages_ms"]


@pytest.mark.parametrize("change", ["custom", "suffix", "missing", "component", "ambiguous", "status", "docker"])
def test_description_key_is_not_a_blanket_exemption(test_db, change):
    card = sample()
    section = card["vulnerabilities"]["sources"][0]
    section["source"] = "docker" if change == "docker" else "software"
    group = section["groups"][0]
    for remote in ("delta-a", "delta-b"):
        card["asset_id"] = card["root"]["objectId"] = card["stats"]["remote_asset_id"] = remote
        group["collection_id"] = f"group-{remote}"
        obj = f"component-{remote}" if change == "component" else remote
        item = {"vulnerability_id": "P-1", "object_id": obj, "vulnerability_instance_id": f"instance-{remote}",
                "description_key": f"P-1_{obj}", "status": "active"}
        if change == "custom":
            item["description_key"] = f"other_{obj}"
        if change == "suffix":
            item["description_key"] += "_extra"
        if change == "missing" and remote == "delta-b":
            item.pop("description_key")
        if change == "status" and remote == "delta-b":
            item["status"] = "resolved"
        group["items"] = [item]
        if change == "ambiguous":
            group["items"].append({**item, "vulnerability_instance_id": f"other-{remote}"})
        saved = db.upsert_asset_card(card)
    changes = saved["stats"]["finding_changes"]
    assert changes["rebound_matches"] == 0
    assert changes["removed"] == changes["inserted"] == len(group["items"])


@pytest.mark.parametrize("change", ["ambiguous", "different_package", "different_object", "same_host", "no_key", "renamed"])
def test_unsafe_rebinding_does_not_inherit_ids(test_db, change):
    card = sample()
    items = card["vulnerabilities"]["sources"][0]["groups"][0]["items"]
    if change == "ambiguous":
        items.append({**items[0], "vulnerability_instance_id": "second"})
    if change == "no_key":
        items[0].pop("vulnerability_id")
    db.upsert_asset_card(card)
    if change != "same_host":
        card["asset_id"] = card["root"]["objectId"] = card["stats"]["remote_asset_id"] = "new"
    if change == "different_package":
        items[0]["package_version"] = "2"
    if change == "different_object":
        items[0]["object_id"] = "other-component"
    if change == "renamed":
        card["vulnerabilities"]["sources"][0]["groups"][0]["name"] = "Different group"
    for item in items:
        item["vulnerability_instance_id"] += "-new"
    stats = db.upsert_asset_card(card)["stats"]
    assert stats["finding_changes"]["rebound_matches"] == 0
    assert stats["finding_changes"]["removed"] == stats["finding_changes"]["inserted"] == len(items)


@pytest.mark.parametrize("reason", ["anonymous", "duplicate_name", "existing_key"])
def test_recreated_groups_do_not_steal_another_group_identity(test_db, reason):
    card = sample()
    groups = card["vulnerabilities"]["sources"][0]["groups"]
    if reason == "anonymous":
        groups[0]["items"][0].pop("vulnerability_instance_id")
    else:
        groups.append({"collection_id": "os-2", "name": "Linux" if reason == "duplicate_name" else "Other",
                       "items": []})
    db.upsert_asset_card(card)
    with db.connect() as conn:
        old = {r["collection_id"]: r["id"] for r in conn.execute(
            "SELECT id,collection_id FROM asset_card_vulnerability_groups")}
    card["asset_id"] = card["root"]["objectId"] = "delta-b"
    groups[0]["collection_id"] = "os-2" if reason == "existing_key" else "os-3"
    del groups[1:]
    db.upsert_asset_card(card)
    with db.connect() as conn:
        group, = conn.execute("SELECT id,collection_id FROM asset_card_vulnerability_groups")
        assert group["collection_id"] == groups[0]["collection_id"]
        assert group["id"] != old["os-1"]
        if reason == "existing_key":
            assert group["id"] == old["os-2"]


def test_row_diagnostics_distinguish_references_order_and_json(test_db):
    card = sample()
    card["table_rows"] = [{"path": f"p{i}", "value": "same", "parent_object_id": "a"} for i in range(5)]
    db.upsert_asset_card(card)
    rows = card["table_rows"]
    rows[0], rows[1] = rows[1], rows[0]
    rows[2]["parent_object_id"] = "b"
    rows[3]["timestamp"] = "technical"
    rows[4]["title"] = "changed"
    rows.append({"path": "extra"})
    assert db.upsert_asset_card(card)["stats"]["table_row_changes"] == {
        "updated": 5, "inserted": 1, "removed": 0, "value": 0,
        "path": 2, "parent_id": 1, "metadata": 1, "json_only": 1,
    }
    assert not db.upsert_asset_card(card)["stats"]["table_row_changes"]
    del rows[4:]
    assert db.upsert_asset_card(card)["stats"]["table_row_changes"]["removed"] == 2


def test_repeat_and_independent_changes(test_db):
    card = sample()
    first = db.upsert_asset_card(card)
    assert events() == 1
    assert risk_projection.refresh(Event()) == "full"
    card["stats"]["elapsed"] = 100
    card["timeline_timestamp"] = 1767225600
    second = db.upsert_asset_card(card)
    assert second["last_seen"] != first["last_seen"]
    assert risk_projection.refresh(Event()) == "current"
    assert not set(card["stats"]["save_stages_ms"]) & {
        "table_rows", "nodes", "collections", "findings", "build_search", "write_search", "software",
    }
    assert len(db.get_asset_card_history("delta-a")) == 2
    card["table_rows"][1]["value"] = None
    db.upsert_asset_card(card)
    assert "table_rows" in card["stats"]["save_stages_ms"]
    assert card["stats"]["table_row_changes"] == {
        "updated": 1, "inserted": 0, "removed": 0, "value": 1,
        "path": 0, "parent_id": 0, "metadata": 0, "json_only": 0,
    }
    assert "build_search" not in card["stats"]["save_stages_ms"]
    with db.connect() as conn:
        assert [r["value_text"] for r in conn.execute(
            "SELECT value_text FROM asset_card_table_rows ORDER BY row_order"
        )] == ["a", None]
    card["nodes"][0]["data"]["name"] = "new disk"
    db.upsert_asset_card(card)
    assert "nodes" in card["stats"]["save_stages_ms"]
    assert "write_search" in card["stats"]["save_stages_ms"]
    assert "collections" not in card["stats"]["save_stages_ms"]
    assert "software" not in card["stats"]["save_stages_ms"]
    assert events() == 1
    card["collections"][0]["items"][0]["data"]["version"] = "2"
    db.upsert_asset_card(card)
    assert events() == 2
    with db.connect() as conn:
        assert conn.execute("SELECT soft_version FROM asset_card_software_inventory").fetchone()["soft_version"] == "2"
    assert risk_projection.refresh(Event()) == "current"


def test_repair_incomplete_outputs_and_algorithm_changes(test_db, monkeypatch):
    card = sample()
    db.upsert_asset_card(card)
    with db.connect() as conn:
        before = save_state.sizes(conn, "delta-a")
        for table in ("asset_card_search_fields", "asset_card_search_field_catalog",
                      "asset_card_nodes", "asset_card_table_rows", "asset_card_software_inventory"):
            assert conn.execute(f"DELETE FROM {table} WHERE ctid=(SELECT ctid FROM {table} LIMIT 1)").rowcount == 1
    db.upsert_asset_card(card)
    with db.connect() as conn:
        assert save_state.sizes(conn, "delta-a") == before
    monkeypatch.setattr(save_state, "SEARCH_VERSION", 9000)
    db.upsert_asset_card(card)
    assert "write_search" in card["stats"]["save_stages_ms"]
    assert "table_rows" not in card["stats"]["save_stages_ms"]


def test_matcher_freshness_and_catalog_invalidation(test_db, monkeypatch):
    from app.repositories.asset_cards import cache

    card = sample()
    spy = Mock(wraps=cache._reconcile_locked)
    monkeypatch.setattr(cache, "_reconcile_locked", spy)
    db.upsert_asset_card(card)
    db.upsert_asset_card(card)
    assert spy.call_count == 1
    with db.connect() as conn:
        conn.execute("""INSERT INTO vulnerability_passports(internal_id,name,first_seen,last_seen)
                        VALUES ('P-1','demo','1','1')""")
    db.upsert_asset_card(card)
    fresh = db.upsert_asset_card(card)
    assert spy.call_count == 2
    with db.connect() as conn:
        assert conn.execute("SELECT linked_at FROM effective_passport_links").fetchone()["linked_at"] == fresh["last_seen"]
        conn.execute("DELETE FROM asset_card_vulnerability_passports")
    db.upsert_asset_card(card)
    assert spy.call_count == 3
    card["root"]["data"]["osVersion"] = "24.04"
    db.upsert_asset_card(card)
    assert spy.call_count == 4
    monkeypatch.setattr(save_state, "MATCH_VERSION", 9000)
    db.upsert_asset_card(card)
    assert spy.call_count == 5
    card["vulnerabilities"] = {}
    db.upsert_asset_card(card)
    with db.connect() as conn:
        assert not conn.execute("SELECT FROM effective_passport_links").fetchone()


def test_save_marker_rollback_and_incomplete_card(test_db, monkeypatch):
    card = sample()
    saved = db.upsert_asset_card(card)
    card["stats"]["complete"] = False
    card["table_rows"] = []
    assert db.upsert_asset_card(card) is None
    card["stats"]["complete"] = True
    with monkeypatch.context() as patch:
        patch.setattr(cards, "assert_owner", Mock(side_effect=RuntimeError("lease lost")))
        with pytest.raises(RuntimeError, match="lease lost"):
            db.upsert_asset_card(card)
    with db.connect() as conn:
        assert conn.execute("SELECT saved_at FROM asset_card_save_state").fetchone()["saved_at"] == saved["last_seen"]
        assert conn.execute("SELECT count(*) AS n FROM asset_card_table_rows").fetchone()["n"] == 2
    db.upsert_asset_card(card)
    assert "table_rows" in card["stats"]["save_stages_ms"]
    assert len(db.get_asset_card_history("delta-a")) == 2


def test_assessment_reuse_does_not_refresh_rule_age_or_revive_stale_data(test_db):
    card = sample()
    db.upsert_asset_card(card)
    with db.connect() as conn:
        stamp = conn.execute("""
            INSERT INTO wazuh_asset_assessments(asset_id,inventory_at,checked_at,result)
            SELECT asset_id,last_seen,now()-interval '2 hours',
                   jsonb_build_object('inventory_at',last_seen,'matches','[]'::jsonb)
            FROM asset_cards RETURNING checked_at
        """).fetchone()["checked_at"]
    saved = db.upsert_asset_card(card)
    with db.connect() as conn:
        row = conn.execute("SELECT * FROM wazuh_asset_assessments").fetchone()
        assert row["checked_at"] == stamp
        assert row["inventory_at"] == row["result"]["inventory_at"] == saved["last_seen"]
    card["root"]["data"]["osVersion"] = "24.04"
    db.upsert_asset_card(card)
    db.upsert_asset_card(card)
    with db.connect() as conn:
        assert conn.execute("SELECT inventory_at FROM wazuh_asset_assessments").fetchone()["inventory_at"] == saved["last_seen"]


def test_stats_and_labels_do_not_invalidate_risk_but_evidence_does(test_db):
    db.upsert_asset_card(sample())
    with db.connect() as conn:
        conn.execute("""INSERT INTO vulnerability_passports(internal_id,name,first_seen,last_seen)
                        VALUES ('P-1','demo','1','1')""")
        conn.execute("""INSERT INTO remediation_cases(case_id,asset_id,vulnerability_key,passport_internal_id,
                        severity,cvss_score,status) VALUES('case','delta-a','first','P-1','high',10,'open')""")
    assert risk_projection.refresh(Event()) == "full"
    prior = RiskRepository().snapshot_revision()
    with db.connect() as conn:
        conn.execute("UPDATE asset_cards SET display_name='renamed',stats_json='{}'")
        conn.execute("UPDATE vulnerability_passports SET name='different'")
        conn.execute("UPDATE remediation_cases SET last_seen_at=now(), version=version+1")
    assert RiskRepository().snapshot_revision() == prior
    assert risk_projection.refresh(Event()) == "current"
    with db.connect() as conn:
        conn.execute("""UPDATE vulnerability_passports SET raw_detail_json='{"exploit":true}'""")
    assert risk_projection.read() is None
    assert risk_projection.refresh(Event()) == "full"
    assert risk_projection.read() == RiskRepository().compute_summary()


def test_restart_resumes_review_and_keeps_cooldown(test_db, monkeypatch):
    phase, cursor, version, delay = link_progress.load()
    assert (phase, cursor, delay) == ("repair", 0, 0)
    link_progress.save(version, "review", 42, 0)
    with pytest.raises(link_progress.ConcurrentProgress):
        link_progress.save(version, "repair", 1, 0)
    worker = passport_link_repair.PassportLinkRepairScheduler(Mock())
    monkeypatch.setattr(passport_link_repair, "repair_missing_links", lambda *_: pytest.fail("repair already completed"))
    review = Mock(return_value={"after_id": 42})
    monkeypatch.setattr(passport_link_repair, "review_existing_links", review)
    monkeypatch.setattr(worker._stop, "wait", lambda seconds: worker.stop())
    worker._loop()
    review.assert_called_once_with(42, replace=False)
    phase, cursor, _, delay = link_progress.load()
    assert (phase, cursor) == ("repair", 0)
    assert 3500 < delay <= 3600
    restarted = passport_link_repair.PassportLinkRepairScheduler(Mock())
    wait = Mock(return_value=True)
    monkeypatch.setattr(restarted._stop, "wait", wait)
    restarted._loop()
    assert wait.call_args.args[0] > 3500
