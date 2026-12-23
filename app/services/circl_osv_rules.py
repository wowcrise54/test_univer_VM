"""Translate unambiguous distro OSV intervals into native package rules."""

from typing import Any
from urllib.parse import parse_qs, urlsplit

from .circl_windows import windows_rules
from .wazuh_asset_match import PACKAGE, PLATFORMS, RPM_PACKAGE, RPM_VERSION, VERSION

RELEASES = {
    ("osv_ubuntu", f"Ubuntu:{version}:LTS"): release
    for (family, version), (_, release) in PLATFORMS.items() if family == "ubuntu"
} | {
    ("osv_almalinux", f"AlmaLinux:{version}"): release
    for (family, version), (_, release) in PLATFORMS.items() if family == "almalinux"
} | {
    ("osv_rocky", f"Rocky Linux:{version}"): release
    for (family, version), (_, release) in PLATFORMS.items() if family == "rocky"
}


def intervals(ranges: list, rpm: bool) -> list[dict[str, str]]:
    """Keep complete ECOSYSTEM intervals only. Open ends can represent unknown fixes."""
    result = []
    pattern = RPM_VERSION if rpm else VERSION
    for span in ranges:
        if span.get("type") != "ECOSYSTEM":
            continue
        lower = None
        for event in span.get("events") or []:
            if not isinstance(event, dict) or len(event) != 1:
                return []
            kind, value = next(iter(event.items()))
            if not isinstance(value, str) or not pattern.fullmatch(value) or (rpm and ".module" in value):
                return []
            if kind == "introduced" and lower is None:
                lower = value
            elif kind in ("fixed", "last_affected") and lower is not None:
                bound = "lessThan" if kind == "fixed" else "lessThanOrEqual"
                result.append({"version": lower, bound: value, "status": "affected",
                               "versionType": "rpm" if rpm else "dpkg"})
                lower = None
            else:
                return []
        if lower is not None:
            return []
    return result


def _ubuntu_listed(item: dict[str, Any], release: str) -> dict[str, Any] | None:
    """Only positive evidence for enumerated builds. Never extrapolate an open end."""
    ranges = item.get("ranges", [])
    if ranges != [] and ranges != [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]:
        return None
    listed = item.get("versions")
    if not isinstance(listed, list) or not listed or not all(isinstance(v, str) and VERSION.fullmatch(v) for v in listed):
        return None
    package = item["package"]
    source = package.get("name")
    if not isinstance(source, str) or not PACKAGE.fullmatch(source):
        return None
    qualifiers = parse_qs(urlsplit(package.get("purl") or "").query)
    if qualifiers.get("distro", [release]) != [release]:
        return None
    arches = qualifiers.get("arch", [])
    binaries = (item.get("ecosystem_specific") or {}).get("binaries") or []
    versions = sorted(set(listed))
    rule: dict[str, Any] = {"listed_versions": versions, "versionType": "dpkg", "status": "affected"}
    names = set()
    if binaries or arches in (["source"], ["src"]):
        # A binary using its own numbering scheme cannot inherit the source list.
        names.add("src:" + source)
        rule["osv_source"] = source
        for binary in binaries:
            name = binary.get("binary_name")
            if isinstance(name, str) and PACKAGE.fullmatch(name) and binary.get("binary_version") in versions:
                names.add(name)
    else:
        names.add(source)
    if arches and not set(arches) <= {"src", "source", "all"}:
        rule["arch"] = ",".join(arches)
    return {"release": release, "packages": sorted(names), "versions": [rule]}


def package_rules(source: str, record: dict[str, Any], cves: list[str]) -> list[dict[str, Any]]:
    if source == "csaf_microsoft":
        return windows_rules(record, cves)
    # Never multiply a multi-CVE bulletin by its entire list of packages.
    if not cves or source not in ("osv_ubuntu", "osv_almalinux", "osv_rocky"):
        return []
    rpm = source != "osv_ubuntu"
    if len(cves) > 1:
        targets = {((item.get("package") or {}).get("ecosystem"), (item.get("package") or {}).get("name"))
                   for item in record.get("affected") or []}
        if not rpm or len(targets) != 1:
            return []
    if not rpm and record["id"].startswith("LSN-"):
        return []
    result = []
    for item in record.get("affected") or []:
        package = item.get("package") or {}
        ecosystem = package.get("ecosystem")
        if not isinstance(ecosystem, str):
            continue
        release = RELEASES.get((source, ecosystem))
        if not release:
            continue
        versions = intervals(item.get("ranges") or [], rpm)
        if not versions:
            if not rpm and record["id"].upper() == "UBUNTU-" + cves[0]:
                if listed := _ubuntu_listed(item, release):
                    result.append(listed)
            continue
        metadata = item.get("ecosystem_specific") or {}
        binaries = metadata.get("binaries") or []
        qualifiers = parse_qs(urlsplit(package.get("purl") or "").query)
        arch = qualifiers.get("arch", [])
        if arch and not set(arch) <= {"src", "source", "noarch", "all"}:
            for version in versions:
                version["arch"] = ",".join(arch)
        if binaries and not rpm:
            # A binary on a different version track cannot use the source bounds.
            fixed = versions[-1].get("lessThan")
            names = {b.get("binary_name") for b in binaries if fixed and b.get("binary_version") == fixed}
        elif set(arch).intersection({"source", "src"}):
            name = package.get("name")
            if isinstance(name, str) and (RPM_PACKAGE if rpm else PACKAGE).fullmatch(name):
                result.append({"release": release, "packages": ["src:" + name], "versions": versions})
            continue
        else:
            names = {package.get("name")}
        pattern = RPM_PACKAGE if rpm else PACKAGE
        packages = sorted(n for n in names if isinstance(n, str) and pattern.fullmatch(n))
        if binaries and not rpm and set(arch).intersection({"source", "src"}):
            name = package.get("name")
            if isinstance(name, str) and PACKAGE.fullmatch(name):
                packages.append("src:" + name)
        if packages:
            result.append({"release": release, "packages": packages, "versions": versions})
    if len(cves) > 1:
        return [dict(rule, cve=cve) for rule in result for cve in cves]
    return result
