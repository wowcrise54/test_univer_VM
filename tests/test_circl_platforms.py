import pytest
import requests

from app.services.circl_sync import normalize, package_providers
from app.services.wazuh_asset_match import extract_rules, platform_for


@pytest.mark.parametrize(("os_name", "version", "vendor", "platform"), [
    ("Ubuntu", "20.04.6", "Canonical", "Ubuntu 20.04 LTS"),
    ("Ubuntu", "22.04.5", "Canonical", "Ubuntu 22.04 LTS"),
    ("Ubuntu", "24.04.5", "Canonical", "Ubuntu 24.04 LTS"),
    ("Ubuntu", "26.04.1", "Canonical", "Ubuntu 26.04 LTS"),
    ("Debian", "12.15", "Debian", "Debian 12"),
    ("Debian", "13.8", "Debian", "Debian 13"),
    ("AlmaLinux", "8.10", "AlmaLinux", "AlmaLinux 8"),
    ("AlmaLinux", "9.9", "AlmaLinux", "AlmaLinux 9"),
    ("CentOS", "7.9", "Red Hat", "Red Hat Enterprise Linux 7"),
])
def test_explicit_circl_rules_match_inventory_platform(os_name, version, vendor, platform):
    providers = package_providers({"affected": [{
        "vendor": vendor, "packageName": "example", "platforms": [platform],
        "defaultStatus": "affected",
    }]})
    [rule] = extract_rules(providers)
    assert rule[:2] == platform_for(os_name, version)
    assert rule[2:] == ("example", "affected", [])


def test_normalize_preserves_circl_passport_sections():
    advisory = "https://example.com/advisory"
    record = {
        "cveMetadata": {"cveId": "CVE-2026-1234", "state": "PUBLISHED"},
        "containers": {
            "cna": {
                "references": [{"url": advisory}, {"url": "javascript:alert(1)"}],
                "workarounds": [{"value": "Disable the affected feature"}],
                "metrics": [{"cvssV3_1": {
                    "version": "3.1", "baseScore": 0, "vectorString": "CVSS:3.1/AV:L",
                }}],
            },
            "adp": [{"references": [{"url": advisory}, {"url": "https://example.org/update"}]}],
        },
    }

    _, _, detail = normalize(record)

    assert detail["references"] == [advisory, "https://example.org/update"]
    assert detail["workarounds"] == ["Disable the affected feature"]
    assert detail["cvss"][0]["vectorString"] == "CVSS:3.1/AV:L"


@pytest.mark.parametrize("platform", [
    "cpe:/o:canonical:ubuntu_linux:24.04",
    "cpe:2.3:o:canonical:ubuntu_linux:24.04:*:*:*:*:*:*:*",
    "cpe:2.3:o:canonical:ubuntu_linux:24.04:lts:*:*:*:*:*:*",
])
def test_ubuntu_os_cpe_identifies_noble(platform):
    providers = package_providers({"affected": [{
        "vendor": "Canonical", "packageName": "apport", "platforms": [platform],
    }]})
    assert providers[0]["affected"][0]["platforms"] == ["noble"]


def test_canonical_apport_linux_matches_only_its_vendor_fix_version():
    focal = {"version": "2.20.11", "lessThan": "2.20.11-0ubuntu27.28", "versionType": "dpkg", "status": "affected"}
    noble = {"version": "2.28.1", "lessThan": "2.28.1-0ubuntu3.6", "versionType": "dpkg", "status": "affected"}
    detail = {"affected": [{
        "vendor": "Canonical", "packageName": "apport", "platforms": ["Linux"], "versions": [focal, noble],
    }]}
    fixed_releases = {("apport", focal["lessThan"]): {"focal"}, ("apport", noble["lessThan"]): {"noble"}}
    providers = package_providers(detail, fixed_releases)
    assert {
        item["platforms"][0]: item["versions"]
        for provider in providers for item in provider["affected"]
    } == {"focal": [focal], "noble": [noble]}
    assert package_providers(detail, {("another-package", noble["lessThan"]): {"noble"}}) == []


def test_canonical_linux_lookup_failure_skips_inference():
    def fail(_cve):
        raise requests.ConnectionError("down")

    providers = package_providers({"affected": [{
        "vendor": "Canonical", "packageName": "apport", "platforms": ["Linux"],
        "versions": [{
            "version": "2.28.1", "lessThan": "2.28.1-0ubuntu3.6",
            "versionType": "dpkg", "status": "affected",
        }],
    }]}, lookup=fail, cve="CVE-2025-5054")
    assert providers == []


def test_debian_i386_is_an_architecture_and_version_identifies_bookworm():
    providers = package_providers({"affected": [{
        "vendor": "Debian", "packageName": "nodejs", "platforms": ["i386"],
        "versions": [{
            "version": "0", "lessThan": "18.20.4+dfsg-1~deb12u3", "versionType": "dpkg", "status": "affected",
        }],
    }]})
    assert providers[0]["affected"][0]["platforms"] == ["bookworm"]
    assert providers[0]["architectures"] == ["i386"]
