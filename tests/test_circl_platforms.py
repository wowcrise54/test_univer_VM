import pytest

from app.services.circl_sync import package_providers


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


def test_debian_i386_is_an_architecture_and_version_identifies_bookworm():
    providers = package_providers({"affected": [{
        "vendor": "Debian", "packageName": "nodejs", "platforms": ["i386"],
        "versions": [{
            "version": "0", "lessThan": "18.20.4+dfsg-1~deb12u3", "versionType": "dpkg", "status": "affected",
        }],
    }]})
    assert providers[0]["affected"][0]["platforms"] == ["bookworm"]
    assert providers[0]["architectures"] == ["i386"]
