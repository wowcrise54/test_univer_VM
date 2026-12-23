import pytest

from app.services.circl_osv_rules import intervals, package_rules
from app.services.wazuh_asset_match import applies_to_version


def test_explicit_ubuntu_versions_require_trusted_release_and_cve_identity():
    cve = "CVE-2099-1111"
    package = {"name": "sample", "ecosystem": "Ubuntu:24.04:LTS"}
    item = {"package": package, "versions": ["2", "1", "2"]}
    record = {"id": "UBUNTU-" + cve, "affected": [item]}
    rule, = package_rules("osv_ubuntu", record, [cve])
    assert rule["versions"][0]["listed_versions"] == ["1", "2"]
    assert not package_rules("osv_ubuntu", record, [])
    assert not package_rules("osv_ubuntu", record, ["CVE-2099-2222"])
    for versions in ([], ["1", None], "1", ["*"]):
        assert not package_rules("osv_ubuntu", dict(record, affected=[dict(item, versions=versions)]), [cve])
    for ranges in ([{"type": "GIT"}], [{"type": "ECOSYSTEM", "events": [{"fixed": "1"}]}]):
        assert not package_rules("osv_ubuntu", dict(record, affected=[dict(item, ranges=ranges)]), [cve])
    package["purl"] = "pkg:deb/ubuntu/sample@2?distro=jammy"
    assert not package_rules("osv_ubuntu", record, [cve])


def test_osv_disjoint_intervals_and_inclusive_endpoint():
    rules = intervals([{"type": "ECOSYSTEM", "events": [
        {"introduced": "0"}, {"fixed": "1.1"}, {"introduced": "2"}, {"last_affected": "2.1"},
    ]}], False)
    assert [applies_to_version(v, "unaffected", rules) for v in ("1", "1.1", "2", "2.1", "2.2")] == [
        True, False, True, True, False,
    ]


@pytest.mark.parametrize("events", [
    [{"introduced": "0"}], [{"fixed": "1"}], [{"introduced": "0"}, {"limit": "1"}],
    [{"introduced": "0"}, {"introduced": "2"}, {"fixed": "3"}],
    [{"introduced": "0"}, {"fixed": "1.module_el8"}],
])
def test_osv_incomplete_or_unscoped_module_ranges_are_skipped(events):
    assert not intervals([{"type": "ECOSYSTEM", "events": events}], True)


def test_osv_requires_matching_distro_and_one_cve():
    ranges = [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:2.4-3.el9"}]}]
    record = {"id": "ALSA-2099:001", "affected": [
        {"package": {"name": "example", "ecosystem": "AlmaLinux:9"}, "ranges": ranges},
        {"package": {"name": "example", "ecosystem": "Ubuntu:Pro:24.04:LTS"}, "ranges": ranges},
    ]}
    cves = ["CVE-2099-1111"]
    assert not package_rules("osv_ubuntu", record, cves)
    assert not package_rules("osv_almalinux", record, [])
    assert not package_rules("osv_almalinux", record, [*cves, "CVE-2099-2222"])
    rule, = package_rules("osv_almalinux", record, cves)
    assert rule["release"] == "cpe:/o:almalinux:almalinux:9"
    assert applies_to_version("1:2.4-2.el9", "unaffected", rule["versions"], rpm=True)
    assert not applies_to_version("1:2.4-3.el9", "unaffected", rule["versions"], rpm=True)
