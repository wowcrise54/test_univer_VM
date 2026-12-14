from datetime import UTC, datetime
from threading import Event
from unittest.mock import patch

import pytest
import requests
from psycopg.types.json import Jsonb

from app import db
from app.api.asset_cards import local_asset_circl_matches
from app.services import circl_sync
from app.services.wazuh_asset_scheduler import reconcile_due_assets

pytestmark = pytest.mark.integration


@pytest.fixture(autouse=True)
def stub_debian_tracker(monkeypatch):
    monkeypatch.setattr(circl_sync, "load_debian_rules", lambda session: {})


def test_restore_catalog_from_passport_is_idempotent(test_db):
    cve = "CVE-2099-11111"
    stamp = datetime.now(UTC)
    detail = dict(state="PUBLISHED", updated_at=stamp.isoformat(), affected=[], cvss=[], solutions=[])
    with db.connect() as conn:
        circl_sync.save_records(conn, [(cve, stamp, detail)], Event())
        conn.execute("DELETE FROM circl_vulnerabilities WHERE cve = %s", (cve,))
        before = conn.execute("SELECT raw_detail_json, last_seen FROM vulnerability_passports").fetchall()
    rules = {cve: {("debian", "bookworm", "example"): [{"default_status": "unknown", "versions": []}]}}
    assert circl_sync.restore_catalog(Event(), debian_rules=rules) == 1
    assert circl_sync.restore_catalog(Event()) == 0
    with db.connect() as conn:
        assert conn.execute("SELECT raw_detail_json, last_seen FROM vulnerability_passports").fetchall() == before
        assert conn.execute("SELECT cve FROM circl_package_rules").fetchall() == [{"cve": cve}]


def test_debian_tracker_rules_assess_saved_bookworm_inventory(test_db, monkeypatch):
    cve = "CVE-2099-55555"
    tracker = {"example": {cve: {"releases": {
        "bookworm": {"status": "resolved", "fixed_version": "2.0-1+deb12u2"},
        "trixie": {"status": "resolved", "fixed_version": "0"},
        "sid": {"status": "open"},
    }}}}
    asset = "debian-tracker-test"
    db.upsert_asset_card({
        "asset_id": asset,
        "root": {"objectId": asset, "data": {"osName": "Debian", "osVersion": "12.15"}},
        "collections": [{
            "name": "packages", "path": "packages", "parent_object_id": asset,
            "count": 2, "fetched_count": 2, "truncated": False,
            "items": [{"type": "OperatingSystem.UNIX.Linux.Debian.DebianPackage",
                       "data": {"name": "example", "version": version}}
                      for version in ("2.0-1+deb12u1", "2.0-1+deb12u2")],
        }],
    })
    with db.connect() as conn:
        conn.execute("INSERT INTO circl_sync_state (source, snapshot_at) VALUES ('cvelistv5', now())")
        conn.execute(
            "INSERT INTO circl_vulnerabilities (cve, source_updated_at, detail) VALUES (%s, %s, %s)",
            (cve, datetime.now(UTC), Jsonb({"state": "PUBLISHED"})),
        )
    monkeypatch.setattr(circl_sync, "load_debian_rules", lambda session: circl_sync.debian_tracker_rules(tracker))
    monkeypatch.setattr(circl_sync, "import_updates", lambda *args: None)
    with requests.Session() as session:
        circl_sync.synchronize(session, Event())
        monkeypatch.setattr(circl_sync.circl, "catalog_page", lambda *args: pytest.fail("unexpected full reindex"))
        circl_sync.synchronize(session, Event())
    with db.connect() as conn:
        releases = conn.execute("SELECT release FROM circl_package_rules WHERE cve = %s", (cve,)).fetchall()
        assert [row["release"] for row in releases] == ["bookworm"]
        for identifier, detail in [("legacy", {}), ("new", {"affected": [{"package": {"name": "example"}}]})]:
            conn.execute(
                "INSERT INTO circl_osv_advisories (source, advisory_id, modified, cves, detail) "
                "VALUES ('osv_ubuntu', %s, now(), %s, %s)", (identifier, [cve], Jsonb(detail)),
            )
    reconcile_due_assets(Event())
    result = local_asset_circl_matches(asset)
    assert result["package_metadata"]["parsed"] == 2
    assert result["package_metadata"]["debian"] == 2
    assert result["osv_metadata"] == {"bulletins": 2, "with_affected": 1}
    assert result["evaluated_packages"] == 2
    assert [(match["cve"], match["version"]) for match in result["matches"]] == [(cve, "2.0-1+deb12u1")]


def test_circl_import_updates_existing_passport_without_new_source_timestamp(test_db):
    cve = "CVE-2026-1234"
    record = {
        "cveMetadata": {"cveId": cve, "state": "PUBLISHED", "dateUpdated": "2026-01-02T00:00:00Z"},
        "containers": {"cna": {
            "references": [{"url": "https://example.com/advisory"}],
            "workarounds": [{"value": "Disable the affected feature"}],
            "metrics": [{"cvssV3_1": {
                "version": "3.1", "baseScore": 4.0, "vectorString": "CVSS:3.1/AV:L",
            }}],
        }},
    }
    _, updated, detail = circl_sync.normalize(record)
    legacy = {key: value for key, value in detail.items() if key not in {"references", "workarounds", "cvss"}}
    legacy["cvss"] = [{"version": "3.1", "baseScore": 4.0}]
    passport_id = f"circl:{cve}"

    with db.connect() as conn:
        assert circl_sync.save_records(conn, [(cve, updated, legacy)], Event())
    assert db.get_vulnerability_passport(passport_id)["raw_detail"]["references"] is None

    with db.connect() as conn:
        assert circl_sync.save_records(conn, [(cve, updated, detail)], Event())
    raw = db.get_vulnerability_passport(passport_id)["raw_detail"]
    assert raw["references"] == ["https://example.com/advisory"]
    assert raw["workarounds"] == ["Disable the affected feature"]
    assert raw["cvss"][0]["vectorString"] == "CVSS:3.1/AV:L"


def test_reindex_saved_accountsservice_rule_and_assess_dpkg_versions(test_db, monkeypatch):
    cve = "CVE-2026-61897"
    detail = {
        "state": "PUBLISHED",
        "affected": [{
            "vendor": "Canonical",
            "packageName": "accountsservice",
            "platforms": ["Ubuntu 24.04 LTS"],
            "defaultStatus": "unaffected",
            "versions": [{
                "version": "23.13.9-2ubuntu6",
                "lessThan": "23.13.9-8ubuntu7",
                "status": "affected",
                "versionType": "dpkg",
            }],
        }],
    }
    with db.connect() as conn:
        conn.execute(
            """
            INSERT INTO circl_sync_state (source, snapshot_at, platform_rule_cursor)
            VALUES ('cvelistv5', now(), '')
            """,
        )
        conn.execute(
            "INSERT INTO circl_vulnerabilities (cve, source_updated_at, detail) VALUES (%s, now(), %s)",
            (cve, Jsonb(detail)),
        )

    def reject_network(*args, **kwargs):
        pytest.fail("Reindexing the saved catalog must not need CIRCL HTTP")

    monkeypatch.setattr(circl_sync, "import_updates", lambda *args: None)
    with requests.Session() as session:
        monkeypatch.setattr(session, "get", reject_network)
        circl_sync.synchronize(session, Event())

    with db.connect() as conn:
        state = conn.execute("SELECT platform_rule_cursor FROM circl_sync_state WHERE source = 'cvelistv5'").fetchone()
        assert state["platform_rule_cursor"] is None

    asset_id = "circl-accountsservice-test"
    db.upsert_asset_card({
        "asset_id": asset_id,
        "root": {"objectId": asset_id, "data": {"osName": "Ubuntu", "osVersion": "24.04.5"}},
        "collections": [{
            "name": "packages", "path": "packages", "parent_object_id": asset_id,
            "count": 2, "fetched_count": 2, "truncated": False,
            "items": [
                {"type": "OperatingSystem.UNIX.Linux.Debian.UbuntuPackage",
                 "data": {"name": "accountsservice", "version": version}}
                for version in ("23.13.9-2ubuntu6", "23.13.9-8ubuntu7")
            ],
        }],
    })
    reconcile_due_assets(Event())

    result = local_asset_circl_matches(asset_id)
    assert result["inventory_complete"]
    assert not result["pending"]
    assert result["evaluated_packages"] == 2
    assert result["unknown_assessments"] == 0
    assert [(match["passport_id"], match["package"], match["version"]) for match in result["matches"]] == [
        (f"circl:{cve}", "accountsservice", "23.13.9-2ubuntu6"),
    ]


@pytest.mark.parametrize(
    ("cve", "vendor", "package", "platforms", "os_name", "os_version", "lower", "fixed", "installed"),
    [
        ("CVE-2025-5054", "Canonical", "apport", ["Linux"], "Ubuntu", "24.04", "2.28.1",
         "2.28.1-0ubuntu3.6", "2.28.1-0ubuntu3.5"),
        # Model the i386 restriction independently of the Debian release version.
        ("CVE-2099-21711", "Debian", "nodejs", ["i386"], "Debian", "12", "0",
         "18.20.4+dfsg-1~deb12u3", "18.20.4+dfsg-1~deb12u2"),
    ],
)
def test_reindex_vendor_package_scopes(
    test_db, monkeypatch, cve, vendor, package, platforms, os_name, os_version, lower, fixed, installed,
):
    detail = {
        "state": "PUBLISHED",
        "affected": [{
            "vendor": vendor, "packageName": package, "platforms": platforms,
            "versions": [{"version": lower, "lessThan": fixed, "status": "affected", "versionType": "dpkg"}],
        }],
    }
    with db.connect() as conn:
        conn.execute(
            "INSERT INTO circl_sync_state (source, snapshot_at, platform_rule_cursor) VALUES ('cvelistv5', now(), '')",
        )
        conn.execute(
            "INSERT INTO circl_vulnerabilities (cve, source_updated_at, detail) VALUES (%s, now(), %s)",
            (cve, Jsonb(detail)),
        )
    ubuntu_response = {"id": cve, "packages": [{"name": package, "statuses": [
        {"release_codename": "noble", "status": "released", "description": fixed},
    ]}]}
    monkeypatch.setattr(circl_sync, "import_updates", lambda *args: None)
    with requests.Session() as session, patch.object(session, "get") as get:
        response = get.return_value.__enter__.return_value
        response.status_code = 200
        response.json.return_value = ubuntu_response
        circl_sync.synchronize(session, Event())
        assert get.call_count == (1 if vendor == "Canonical" else 0)

    for architecture in ("i386", "amd64", ""):
        asset_id = f"{package}-{architecture or 'unknown'}"
        db.upsert_asset_card({
            "asset_id": asset_id,
            "root": {"objectId": asset_id, "data": {"osName": os_name, "osVersion": os_version}},
            "collections": [{
                "name": "packages", "path": "packages", "parent_object_id": asset_id,
                "count": 1, "fetched_count": 1, "truncated": False,
                "items": [{
                    "type": f"OperatingSystem.UNIX.Linux.Debian.{os_name}Package",
                    "data": {"name": package, "version": installed, "architecture": architecture},
                }],
            }],
        })
    reconcile_due_assets(Event())

    matched = local_asset_circl_matches(f"{package}-i386")
    assert matched["evaluated_packages"] == 1
    assert [item["passport_id"] for item in matched["matches"]] == [f"circl:{cve}"]
    if platforms == ["i386"]:
        different = local_asset_circl_matches(f"{package}-amd64")
        missing = local_asset_circl_matches(f"{package}-unknown")
        assert different["matches"] == missing["matches"] == []
        assert different["unknown_assessments"] == 0
        assert missing["unknown_assessments"] == 1
