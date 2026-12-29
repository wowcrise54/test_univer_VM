"""Recreated hosts must preserve Docker row identity without crossing container boundaries."""
import pytest

from app import db
from app.mpvm.docker_vulnerabilities import _docker_groups, normalize_docker_vulnerability_record

pytestmark = pytest.mark.integration


def finding(host, container="container-a", image="image-1", package="lib (1.0)", status="active"):
    return normalize_docker_vulnerability_record({
        "@Host": {"id": host, "name": "worker"},
        "Docker": "Docker Engine",
        "Container": "worker-service",
        "ContainerId": container,
        "ImageId": image,
        "Q.Package": package,
        "Q.Vulner": {"internalId": "P-42", "id": f"source-{host}", "name": "CVE-2025-1234"},
        "Q.VulnerStatus": {"value": status},
    })


def card(host, *findings):
    return {
        "asset_id": host, "root": {"objectId": host, "data": {"fqdn": "worker.test"}},
        "stats": {"complete": True, "remote_asset_id": host},
        "vulnerabilities": {
            "sources": [{"source": "docker", "collection_type": "DockerContainerVulnerabilities",
                         "groups": _docker_groups(list(findings))}],
            "stats": {"findings": len(findings)},
        },
    }


def rows():
    with db.connect() as conn:
        return conn.execute("""
            SELECT f.id, f.asset_id, f.vulnerability_instance_id, f.vulnerability_json::jsonb AS doc,
                   g.collection_id, d.container_name, l.passport_internal_id, l.linked_at
            FROM asset_card_vulnerabilities f
            JOIN asset_card_vulnerability_groups g ON g.id=f.group_id
            LEFT JOIN vulnerability_docker_fields d ON d.finding_id=f.id
            LEFT JOIN effective_passport_links l ON l.asset_vulnerability_id=f.id
            ORDER BY g.collection_id, f.id
        """).fetchall()


def test_docker_recreation_keeps_ids_and_refreshes_remote_data(test_db):
    with db.connect() as conn:
        conn.execute("""INSERT INTO vulnerability_passports(internal_id,name,first_seen,last_seen)
                        VALUES ('P-42','demo','1','1')""")
    containers = ["container-a", "container-b"]
    before = {}
    for host in ("host-1", "host-2", "host-3"):
        incoming = {c: finding(host, c) for c in containers}
        saved = db.upsert_asset_card(card(host, *incoming.values()))
        assert saved["asset_id"] == "host-1"
        stored = rows()
        assert len(stored) == 2
        for row in stored:
            expected = incoming[row["collection_id"]]
            assert row["asset_id"] == "host-1"
            assert row["doc"] == expected
            assert row["vulnerability_instance_id"] == expected["vulnerability_instance_id"]
            assert row["container_name"] == expected["container_name"]
            assert row["passport_internal_id"] == "P-42"
            assert row["linked_at"] == saved["last_seen"]
        ids = {row["collection_id"]: row["id"] for row in stored}
        if before:
            assert ids == before
            changes = saved["stats"]["finding_changes"]
            assert changes["rebound_matches"] == changes["updated"] == 2
            assert changes["instance_matches"] == changes["inserted"] == changes["removed"] == 0
        before = ids
        containers.reverse()
    repeat = db.upsert_asset_card(card(host, *incoming.values()))
    assert repeat["stats"]["section_decisions"]["vulnerabilities"] == "reused"


def test_docker_recreation_matches_only_the_surviving_container(test_db):
    a, b = "host-1", "host-2"
    db.upsert_asset_card(card(a, finding(a, "old"), finding(a, "retained")))
    previous = {row["collection_id"]: row["id"] for row in rows()}
    changes = db.upsert_asset_card(card(b, finding(b, "retained"), finding(b, "new")))["stats"]["finding_changes"]
    current = {row["collection_id"]: row["id"] for row in rows()}
    assert current["retained"] == previous["retained"]
    assert current["new"] not in previous.values()
    assert changes["rebound_matches"] == changes["inserted"] == changes["removed"] == 1


@pytest.mark.parametrize("change", ["container", "image", "package", "version", "status", "name_only",
                                   "no_image", "no_version", "ambiguous", "wrong_host", "other_field",
                                   "ambiguous_old", "incomplete_old"])
def test_docker_recreation_rejects_weak_or_changed_identity(test_db, change):
    old, new = "host-1", "host-2"
    options = {
        "name_only": {"container": ""}, "no_image": {"image": ""}, "no_version": {"package": "lib"},
    }.get(change, {})
    original = finding(old, **options)
    originals = [original]
    if change == "ambiguous_old":
        originals.append({**original, "vulnerability_instance_id": "docker:older"})
    first = card(old, *originals)
    if change == "incomplete_old":
        first["stats"]["complete"] = False
    db.upsert_asset_card(first)
    old_ids = {row["id"] for row in rows()}
    assert len(old_ids) == len(originals)
    options.update({
        "container": {"container": "new-container"}, "image": {"image": "image-2"},
        "package": {"package": "other (1.0)"}, "version": {"package": "lib (2.0)"},
        "status": {"status": "resolved"},
    }.get(change, {}))
    item = finding(new, **options)
    if change == "wrong_host":
        item["asset_id"] = "unrelated"
    if change == "other_field":
        item["vendor"] = "new-vendor"
    items = [item]
    if change == "ambiguous":
        items.append({**item, "vulnerability_instance_id": "docker:other", "source_vulnerability_instance_id": "other"})
    changes = db.upsert_asset_card(card(new, *items))["stats"]["finding_changes"]
    assert changes["rebound_matches"] == 0
    assert changes["removed"] == len(originals)
    assert changes["inserted"] == len(items)
    assert old_ids.isdisjoint(row["id"] for row in rows())
