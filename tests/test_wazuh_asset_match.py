from app.services.wazuh_asset_match import applies_to_version, extract_rules, platform_for


def test_vendor_rules_compare_full_deb_versions():
    rules = extract_rules([{
        "providerMetadata": {"shortName": "canonical"},
        "affected": [{
            "vendor": "canonical",
            "product": "example",
            "platforms": ["noble"],
            "defaultStatus": "unaffected",
            "versions": [{
                "status": "affected", "version": "0",
                "lessThan": "1:2.0-1ubuntu2~24.04.2", "versionType": "custom",
            }],
        }],
    }])
    assert platform_for("Ubuntu", "24.04.5") == ("canonical", "noble")
    assert platform_for("Debian", "12.15") == ("debian", "bookworm")
    vendor, release, name, default, versions = rules[0]
    assert (vendor, release, name) == ("canonical", "noble", "example")
    assert applies_to_version("1:2.0-1ubuntu2~24.04.1", default, versions) is True
    assert applies_to_version("1:2.0-1ubuntu2~24.04.2", default, versions) is False
    assert applies_to_version("invalid", default, versions) is None


def test_focal_and_trixie_rules_are_imported():
    for os_name, version, vendor, release in (
        ("Ubuntu", "20.04.6", "canonical", "focal"),
        ("Debian", "13.8", "debian", "trixie"),
    ):
        assert platform_for(os_name, version) == (vendor, release)
        assert extract_rules([{
            "providerMetadata": {"shortName": vendor},
            "affected": [{
                "vendor": vendor,
                "product": "example",
                "platforms": [release],
                "defaultStatus": "affected",
            }],
        }]) == [(vendor, release, "example", "affected", [])]


def test_almalinux_8_rules_are_separate_from_9():
    release = "cpe:/o:almalinux:almalinux:8"
    assert platform_for("AlmaLinux", "8.10") == ("almalinux", release)
    assert platform_for("AlmaLinux", "9.9") != ("almalinux", release)
    assert extract_rules([{
        "providerMetadata": {"shortName": "almalinux"},
        "affected": [{"vendor": "almalinux", "product": "httpd", "platforms": [release]}],
    }]) == [("almalinux", release, "httpd", "unknown", [])]


def test_almalinux_rules_compare_rpm_epoch_and_release():
    platform = "cpe:/o:almalinux:almalinux:9"
    rules = extract_rules([{
        "providerMetadata": {"shortName": "almalinux"},
        "affected": [{
            "vendor": "almalinux",
            "product": "httpd",
            "platforms": [platform],
            "defaultStatus": "unaffected",
            "versions": [{
                "status": "affected", "version": "0",
                "lessThan": "0:2.4.53-7.el9_1.10", "versionType": "rpm",
            }],
        }],
    }])
    assert platform_for("AlmaLinux", "9.9") == ("almalinux", platform)
    vendor, release, package, default, versions = rules[0]
    assert (vendor, release, package) == ("almalinux", platform, "httpd")
    assert applies_to_version("2.4.53-7.el9_1.9", default, versions, rpm=True) is True
    assert applies_to_version("0:2.4.53-7.el9_1.10", default, versions, rpm=True) is False
    assert applies_to_version("1:2.4.50-7.el9", default, versions, rpm=True) is False


def test_centos_7_uses_wazuh_red_hat_7_rules():
    platform = "cpe:/o:redhat:enterprise_linux:7"
    assert platform_for("CentOS", "7.9") == ("redhat", platform)
    assert platform_for("CentOS", "8") is None
    assert extract_rules([{
        "providerMetadata": {"shortName": "redhat"},
        "affected": [{
            "vendor": "redhat",
            "product": "NetworkManager",
            "platforms": [platform, "cpe:/o:redhat:enterprise_linux:8"],
            "defaultStatus": "unaffected",
        }],
    }]) == [("redhat", platform, "NetworkManager", "unaffected", [])]
