import json
from datetime import UTC, datetime
from threading import Event
from unittest.mock import MagicMock

import pytest

from app import db
from app.services import circl_coverage, circl_osv, circl_sync, circl_windows, wazuh_asset_match
from app.services.wazuh_asset_scheduler import reconcile_due_assets

pytestmark = pytest.mark.integration
CVE = "CVE-2099-1111"


def publish(record, source, detail=None):
    with db.connect() as conn:
        circl_sync.save_records(conn, [(CVE, datetime.now(UTC), detail or {"state": "PUBLISHED"})], Event())
    session = MagicMock()
    reply = session.get.return_value.__enter__.return_value
    reply.headers = {}
    reply.status_code = 200
    reply.iter_lines.return_value = [json.dumps(record)]
    circl_osv.sync_source(session, source, Event())


def evaluate(os_name, version, packages, metadata=None):
    with db.connect() as conn:
        return wazuh_asset_match._assess_asset(conn, "asset", source="circl", inventory={
            "os_name": os_name, "os_version": version, "packages": packages,
            "metadata": metadata, "complete": True, "last_seen": "test",
        })


def advisory(ecosystem, name, fixed, purl=""):
    return {"id": "test-123", "modified": "2026-01-03T00:00:00Z", "upstream": [CVE],
            "affected": [{"package": {"name": name, "ecosystem": ecosystem, "purl": purl},
                          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}]}


@pytest.mark.parametrize(("source", "family", "os_name"), [
    ("osv_rocky", "Rocky Linux", "Rocky Linux"), ("osv_almalinux", "AlmaLinux", "AlmaLinux OS"),
])
def test_rpm_release_epoch_arch_and_distribution(test_db, source, family, os_name):
    record = advisory(f"{family}:9", "sample", "1:2.1-3.el9", "pkg:rpm/vendor/sample?arch=x86_64")
    publish(record, source)
    packages = [("sample", "2.1", "amd64"), ("sample", "2.0", "aarch64")]
    meta = [{"name": "sample", "version": "2.1", "arch": "amd64", "epoch": "1", "release": "2.el9"}]
    result = evaluate(os_name, "9.5", packages, meta)
    assert len(result["matches"]) == 1
    assert result["skip_reasons"] == {"incompatible_build": 1}
    meta[0]["release"] = "3.el9"
    assert not evaluate(os_name, "9.5", packages, meta)["matches"]
    assert evaluate(os_name, "8.9", packages, meta)["evaluated_packages"] == 0
    assert not evaluate("CentOS", "7", packages, meta)["matches"]


def test_declared_source_and_pgdg_are_separate_from_standard_distro(test_db):
    detail = {"state": "PUBLISHED", "references": [f"https://www.postgresql.org/support/security/{CVE}/"],
              "affected": [{"vendor": "n/a", "product": "PostgreSQL", "versions": [
                  {"version": "17", "lessThan": "17.12", "status": "affected", "versionType": "rpm"}]}]}
    publish(advisory("Ubuntu:24.04:LTS", "source", "2.0", "pkg:deb/ubuntu/source?arch=source"),
            "osv_ubuntu", detail)
    installed = [("binary", "1.5", "amd64"), ("binary", "1.5~bpo12+1", "amd64"),
                 ("postgresql-17", "17.11-1.pgdg24.04+1", "amd64"),
                 ("postgresql-17", "17.12-1.pgdg24.04+1", "amd64"),
                 ("postgresql-17", "17.11-1ubuntu1", "amd64")]
    metadata = [dict(name=n, version=v, arch=a, source="source", source_version="1.5")
                for n, v, a in installed if n == "binary"]
    result = evaluate("Ubuntu", "24.04", installed, metadata)
    assert result["evaluated_packages"] == 3
    assert result["skip_reasons"] == {"incompatible_build": 2}
    assert {(m["package"], m["version"]) for m in result["matches"]} == {
        ("binary", "1.5"), ("postgresql-17", "17.11-1.pgdg24.04+1"),
    }
    assert any(m.get("review_required") for m in result["matches"])


def test_ubuntu_open_end_only_matches_explicit_builds_and_source_versions(test_db):
    record = advisory("Ubuntu:24.04:LTS", "sample", "3", "pkg:deb/ubuntu/sample@2?arch=source&distro=noble")
    record["id"] = "UBUNTU-" + CVE
    item = record["affected"][0]
    item["ranges"][0]["events"].pop()
    item["versions"] = ["1.0", "2", "1.0+ppa1"]
    item["ecosystem_specific"] = {"binaries": [
        {"binary_name": "libsample", "binary_version": "2"},
        {"binary_name": "other", "binary_version": "10"},
    ]}
    publish(record, "osv_ubuntu")
    packages = [("libsample", version, "amd64") for version in ("1.0", "1.0-0", "1.1", "1.0+ppa1", "3")]
    packages += [("other", "2", "amd64"), ("sample", "2", "amd64"), ("extra", "8", "amd64")]
    metadata = [dict(name="extra", version="8", arch="amd64", source="sample (2)")]
    result = evaluate("Ubuntu", "24.04", packages, metadata)
    assert result["evaluated_packages"] == 2
    assert result["skip_reasons"]["version_not_listed"] == 3
    assert {(m["package"], m["version"]) for m in result["matches"]} == {("libsample", "1.0"), ("extra", "8")}
    assert all(m["rules"][0][0]["osv_listed"] for m in result["matches"])
    assert not evaluate("Ubuntu", "22.04", packages, metadata)["matches"]
    for source in ("unrelated", "sample (3)"):
        meta = [dict(name="libsample", version="1.0", arch="amd64", source=source)]
        assert not evaluate("Ubuntu", "24.04", packages[:1], meta)["evaluated_packages"]


def test_microsoft_cve_product_and_fix_scope(test_db):
    record = {
        "document": {"tracking": {"id": "ms-1", "status": "final", "current_release_date": "2026-01-03T00:00:00Z"}},
        "product_tree": {"branches": [{"name": "Windows Server 2022", "branches": [{
            "category": "product_version_range", "name": "<10.0.20348.100", "product": {"product_id": "p"},
        }]}]},
        "vulnerabilities": [{"cve": CVE, "product_status": {"known_affected": ["p"]},
                             "remediations": [{"category": "vendor_fix", "product_ids": ["p"],
                                               "details": "10.0.20348.100:Security Update:KB1234567"}]}],
    }
    publish(record, "csaf_microsoft")
    for key, version, update in [("old", "99", ""), ("fixed", "100", ""), ("patched", "99", "KB1234567"),
                                 ("other", "99", ""), ("partial", "", "")]:
        data = {"osName": "Windows Server 2019" if key == "other" else "Windows Server 2022",
                "osVersion": "10.0.20348" + ("." + version if version else ""),
                "architecture": "amd64", "installationType": "Server"}
        db.upsert_asset_card({"asset_id": key, "root": {"objectId": key, "data": data},
                              "collections": [{"name": "updates", "path": "updates", "parent_object_id": key,
                                               "count": 1, "fetched_count": 1, "truncated": False,
                                               "items": [{"type": "Windows.Update", "data": {"name": update}}]}]})
    reconcile_due_assets(Event())
    for key in ("old", "fixed", "patched", "other", "partial"):
        result = wazuh_asset_match.load_asset_assessment(key, source="circl")
        assert not result["pending"]
        assert bool(result["matches"]) == (key == "old")
        assert result["evaluated_packages"] == int(key in {"old", "fixed", "patched"})
        catalogs = {row["source"]: row for row in result["catalogs"]}
        assert catalogs["csaf_microsoft"]["updated_at"]
        assert catalogs["csaf_microsoft"]["age_hours"] == 0
        assert catalogs["csaf_microsoft"]["rules_ready"]
        assert catalogs["osv_ubuntu"]["updated_at"] is None
        assert sum(result["skip_reasons"].values()) + result["evaluated_packages"] == 1
        if key == "partial":
            assert result["skip_reasons"] == {"missing_revision": 1}
    report = circl_coverage.report()
    assert report["coverage"]["windows"]["covered"] == 3
    assert report["all"]["new_fleet_cves"] == 1
    assert report["all"]["new_pairs"] == 1


def test_fleet_difference_is_not_the_union_of_per_host_differences():
    second = "CVE-2099-2222"
    result = circl_coverage.compare({("a", CVE)}, {("a", CVE), ("b", CVE), ("a", second), ("b", second)})
    assert result["new_fleet_cves"] == 1
    assert result["cves_new_on_any_asset"] == 2
    assert result["assets_with_new_pairs"] == 2
    assert result["new_pairs"] == 3


def test_coverage_counts_unique_pairs_and_separates_invalid_rows(test_db):
    packages = [("libdemo", "1", "amd64"), ("libdemo", "1", "arm64"),
                ("linux-headers-1", "1", ""), ("missing", None, "")]
    result = evaluate("Ubuntu", "24.04", packages)
    assert result["skip_reasons"] == {"no_rule": 1, "kernel_auxiliary": 1}
    assert result["invalid_package_rows"] == 1
    assert result["packages"] == 2
    assert evaluate("Ubuntu", "17.10", packages)["skip_reasons"] == {"unsupported_platform": 2}
    with db.connect() as conn:
        incomplete = wazuh_asset_match._assess_asset(conn, "asset", source="circl", inventory={
            "os_name": "Ubuntu", "os_version": "24.04", "packages": packages,
            "complete": False, "last_seen": "test",
        })
    assert incomplete["skip_reasons"] == {"incomplete_inventory": 2}


def test_windows_kernel_revision_requires_installed_kb_on_same_branch(test_db):
    record = {
        "document": {"tracking": {"id": "ms-10", "status": "final", "current_release_date": "2026-01-03T00:00:00Z"}},
        "product_tree": {"branches": [{"name": "Windows 10 Version 21H2 for x64-based Systems", "branches": [{
            "category": "product_version_range", "name": "<10.0.19044.7663", "product": {"product_id": "p"},
        }]}]},
        "vulnerabilities": [{"cve": CVE, "product_status": {"known_affected": ["p"]},
                             "remediations": [{"category": "vendor_fix", "product_ids": ["p"],
                                               "details": "10.0.19044.7663:Security Update",
                                               "url": "https://support.microsoft.com/help/1234567"}]}],
    }
    record["product_tree"]["branches"] = [{
        "category": "vendor", "name": "Microsoft", "branches": record["product_tree"]["branches"],
    }]
    publish(record, "csaf_microsoft")
    for key, revision in (("matching", 7663), ("different", 7500)):
        data = {"osName": "Windows 10", "osVersion": "10.0.19044", "kernelVersion": f"10.0.19041.{revision}",
                "architecture": "x64", "installationType": "Client"}
        db.upsert_asset_card({"asset_id": key, "root": {"objectId": key, "data": data},
                              "collections": [{"name": "updates", "path": "updates", "parent_object_id": key,
                                               "count": 1, "fetched_count": 1, "truncated": False,
                                               "items": [{"type": "OperatingSystem.Windows.Update",
                                                          "data": {"updateId": "KB1234567"}}]}]})
    reconcile_due_assets(Event())
    for key in ("matching", "different"):
        result = wazuh_asset_match.load_asset_assessment(key, source="circl")
        assert result["inventory_complete"] == (key == "matching")
        assert result["evaluated_packages"] == 1
        assert not result["matches"]
    record["vulnerabilities"][0]["product_status"]["known_affected"] = ["other"]
    assert circl_windows.windows_rules(record, [CVE]) == []
