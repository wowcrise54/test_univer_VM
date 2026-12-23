"""Match local Linux package inventories against local Wazuh CTI rules."""

import re
import subprocess
from collections import Counter, defaultdict
from ctypes import CDLL, c_char_p, c_int, c_void_p
from ctypes.util import find_library
from datetime import datetime
from functools import lru_cache
from threading import Event
from typing import Any

import psycopg

from ..persistence import connection, schema
from ..repositories.asset_cards import wazuh_match
from . import circl_packages, circl_windows

PLATFORMS = {
    ("ubuntu", "20.04"): ("canonical", "focal"),
    ("ubuntu", "22.04"): ("canonical", "jammy"),
    ("ubuntu", "24.04"): ("canonical", "noble"),
    ("ubuntu", "26.04"): ("canonical", "resolute"),
    ("debian", "12"): ("debian", "bookworm"),
    ("debian", "13"): ("debian", "trixie"),
    ("almalinux", "8"): ("almalinux", "cpe:/o:almalinux:almalinux:8"),
    ("almalinux", "9"): ("almalinux", "cpe:/o:almalinux:almalinux:9"),
    ("almalinux", "10"): ("almalinux", "cpe:/o:almalinux:almalinux:10"),
    **{("rocky", v): ("rocky", f"cpe:/o:rocky:rocky:{v}") for v in ("8", "9", "10")},
    # Wazuh uses the Red Hat 7 feed for CentOS 7.
    ("centos", "7"): ("redhat", "cpe:/o:redhat:enterprise_linux:7"),
}
PACKAGE = re.compile(r"[a-z0-9][a-z0-9+.-]+")
RPM_PACKAGE = re.compile(r"[a-zA-Z0-9_][a-zA-Z0-9_+.-]*")
RPM_VENDORS = {"almalinux", "redhat", "rocky"}
VERSION = re.compile(r"(?:[0-9]+:)?[0-9][a-zA-Z0-9.+~:-]*")
RPM_VERSION = re.compile(r"(?:[0-9]+:)?[a-zA-Z0-9._+~^]+(?:-[a-zA-Z0-9._+~^]+)?")
STATUSES = {"affected": True, "unaffected": False, "unknown": None}
PackageRule = tuple[str, str, str, str, list[dict[str, Any]]]

# Distro kernel advisories list every binary built from the kernel source.
# Development files and companion tools cannot establish kernel exposure.
KERNEL_AUXILIARY = re.compile(
    r"^(?:linux-(?:libc-dev|tools|cloud-tools|perf|headers|buildinfo|doc|source)"
    r"|kernel-(?:tools|headers|devel|doc|debug-devel))(?:-|$)"
)


def platform_for(os_name: str | None, os_version: str | None) -> tuple[str, str] | None:
    name = (os_name or "").strip().lower()
    name = {"rocky linux": "rocky", "rockylinux": "rocky", "almalinux os": "almalinux"}.get(name, name)
    version = (os_version or "").strip().split(".")
    return PLATFORMS.get((name, ".".join(version[:2]) if name == "ubuntu" else version[0]))


def extract_rules(providers: list[Any]) -> list[PackageRule]:
    rules = []
    for provider in providers:
        if not isinstance(provider, dict):
            continue
        metadata = provider.get("providerMetadata")
        vendor = metadata.get("shortName") if isinstance(metadata, dict) else None
        if not isinstance(vendor, str):
            continue
        allowed = {release for source, release in PLATFORMS.values() if source == vendor}
        if not allowed:
            continue
        package_pattern = RPM_PACKAGE if vendor in RPM_VENDORS else PACKAGE
        for item in provider.get("affected") or []:
            if not isinstance(item, dict) or item.get("vendor") != vendor:
                continue
            package = item.get("product")
            platforms = item.get("platforms")
            if not isinstance(package, str) or not package_pattern.fullmatch(package) or not isinstance(platforms, list):
                continue
            versions = item.get("versions", [])
            if not isinstance(versions, list) or any(not isinstance(rule, dict) for rule in versions):
                continue
            versions = [
                {key: rule[key] for key in ("status", "version", "versionType", "lessThan", "lessThanOrEqual", "changes")
                 if key in rule}
                for rule in versions
            ]
            default = item.get("defaultStatus")
            default = default if isinstance(default, str) and default in STATUSES else "unknown"
            for release in platforms:
                if isinstance(release, str) and release in allowed:
                    rules.append((vendor, release, package, default, versions))
    return rules


@lru_cache(maxsize=16384)
def _compare(version: str, operator: str, bound: str) -> bool | None:
    if not VERSION.fullmatch(version) or not VERSION.fullmatch(bound):
        return None
    result = subprocess.run(
        ["dpkg", "--compare-versions", version, operator, bound],
        capture_output=True, timeout=3, check=False,
    )
    return result.returncode == 0 if result.returncode in (0, 1) and not result.stderr else None


@lru_cache(maxsize=1)
def _rpm_library() -> CDLL:
    library = CDLL(find_library("rpm") or "librpm.so")
    library.rpmverParse.argtypes = [c_char_p]
    library.rpmverParse.restype = c_void_p
    library.rpmverCmp.argtypes = [c_void_p, c_void_p]
    library.rpmverCmp.restype = c_int
    library.rpmverFree.argtypes = [c_void_p]
    library.rpmverFree.restype = c_void_p
    return library


@lru_cache(maxsize=16384)
def _compare_rpm(version: str, operator: str, bound: str) -> bool | None:
    if not RPM_VERSION.fullmatch(version) or not RPM_VERSION.fullmatch(bound):
        return None
    library = _rpm_library()
    installed = library.rpmverParse(version.encode())
    limit = library.rpmverParse(bound.encode())
    try:
        if not installed or not limit:
            return None
        result = library.rpmverCmp(installed, limit)
        return {"eq": result == 0, "ge": result >= 0, "lt": result < 0, "le": result <= 0}[operator]
    finally:
        if installed:
            library.rpmverFree(installed)
        if limit:
            library.rpmverFree(limit)


def applies_to_version(version: str, default: str, rules: list[dict[str, Any]], *, rpm: bool = False) -> bool | None:
    version_pattern = RPM_VERSION if rpm else VERSION
    compare = _compare_rpm if rpm else _compare
    version_types = ("rpm",) if rpm else (None, "deb", "dpkg", "custom")
    if not version_pattern.fullmatch(version):
        return None
    matches = set()
    for rule in rules:
        lower = rule.get("version")
        upper = rule.get("lessThan", rule.get("lessThanOrEqual"))
        if (not isinstance(lower, str) or rule.get("changes")
                or rule.get("versionType") not in version_types
                or ("lessThan" in rule and "lessThanOrEqual" in rule)
                or (upper is not None and not isinstance(upper, str))):
            return None
        after = compare(version, "ge" if upper is not None else "eq", lower)
        before = True if upper == "*" or upper is None else compare(
            version, "lt" if "lessThan" in rule else "le", upper,
        )
        if after is None or before is None:
            return None
        if after and before:
            status = rule.get("status")
            matches.add(STATUSES.get(status) if isinstance(status, str) else None)
    if matches:
        return matches.pop() if len(matches) == 1 else None
    return STATUSES[default]


def assess_asset(asset_id: str, *, additional_only: bool = False) -> dict[str, Any] | None:
    schema.init_db()
    with connection.connect() as conn:
        result = _assess_asset(conn, asset_id)
        if additional_only and result:
            _exclude_existing(conn, asset_id, result)
        return result


def _assess_asset(
    conn: psycopg.Connection[dict[str, Any]], asset_id: str, stop: Event | None = None,
    *, source: str = "wazuh-cti", inventory: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    if inventory is None:
        inventory = wazuh_match.read_inventory(conn, asset_id)
    if inventory is None:
        return None
    if source == "circl" and circl_windows.is_windows(inventory["os_name"]):
        windows = wazuh_match.read_windows_inventory(conn, asset_id)
        if not windows:
            return None
        return circl_windows.assess(conn, {**inventory, "windows": circl_windows.parse_inventory(windows)}, stop)
    platform = platform_for(inventory["os_name"], inventory["os_version"])
    packages: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    for name, version, architecture in inventory["packages"] or []:
        if name and version:
            packages[name][version].add((architecture or "").strip().lower())
    read_rules = wazuh_match.read_circl_rules if source == "circl" else wazuh_match.read_rules
    ready = source != "circl" or bool(inventory["complete"])
    rules = read_rules(conn, *platform, sorted(packages)) if platform and packages and ready else []
    if source == "circl" and platform and packages and ready:
        names = sorted(name for name in packages if not KERNEL_AUXILIARY.match(name))
        rules.extend(circl_packages.enrich(conn, platform, names, packages, inventory))
    metadata = {(m.get("name"), m.get("version"), circl_packages.architecture(m.get("arch", ""))): m
                for m in inventory.get("metadata") or []} if source == "circl" else {}
    rpm = platform is not None and platform[0] in RPM_VENDORS
    by_package = defaultdict(list)
    for rule in rules:
        by_package[rule["package_name"], rule["passport_id"]].append(rule)
    matches = []
    evaluated = set()
    skipped: dict[tuple[str, str], str] = {}
    if source == "circl":
        for name, versions in packages.items():
            reason = ("unsupported_platform" if not platform else "incomplete_inventory" if not ready
                      else "kernel_auxiliary" if KERNEL_AUXILIARY.match(name) else "no_rule")
            for version in versions:
                skipped[name, version] = reason
    unknown = 0
    for (package, passport_id), applicable in by_package.items():
        if stop is not None and stop.is_set():
            return None
        for version in sorted(packages[package]):
            outcomes = []
            unlisted = False
            scoped: list[dict[str, Any]] = []
            for architecture in packages[package][version]:
                per_arch: set[bool | None] = set()
                evidence = []
                arch = circl_packages.architecture(architecture)
                for row in applicable:
                    value: str | None = version
                    if source == "circl" and platform:
                        meta = metadata.get((package, version, arch), {})
                        value = circl_packages.comparison_version(package, version, architecture, row, meta, platform[0])
                    if value is None:
                        continue
                    if row.get("architectures"):
                        if not arch:
                            per_arch.add(None)
                            continue
                        if arch not in {circl_packages.architecture(a) for a in row["architectures"]}:
                            continue
                    if source == "circl" and row["versions"] and "listed_versions" in row["versions"][0]:
                        if value not in row["versions"][0]["listed_versions"]:
                            unlisted = True
                            continue
                        # Keep only the matched version in the persisted evidence.
                        row = dict(row, versions=[{"version": value, "versionType": "dpkg",
                                                   "status": "affected", "osv_listed": True}])
                    per_arch.add(applies_to_version(value, row["default_status"], row["versions"], rpm=rpm))
                    evidence.append(row)
                if per_arch:
                    outcomes.append(per_arch)
                if per_arch == {True} and not scoped:
                    scoped = evidence
            if {True} in outcomes:
                notices = sorted({row["advisory_id"] for row in scoped if "advisory_id" in row})
                matches.append({
                    "passport_id": passport_id, "cve": passport_id.split(":", 1)[1],
                    "package": package, "version": version,
                    "rules": [row["versions"] for row in scoped],
                    **({"osv_advisories": notices} if notices else {}),
                    **({"version_basis": "pgdg_upstream", "review_required": True}
                       if any(r.get("pgdg") for r in scoped) else {}),
                    **({"source_package": scoped[0]["source_package"]} if scoped[0].get("source_package") else {}),
                })
            if any(outcome in ({True}, {False}) for outcome in outcomes):
                evaluated.add((package, version))
                skipped.pop((package, version), None)
            elif (package, version) in skipped:
                if outcomes:
                    skipped[package, version] = "ambiguous"
                elif unlisted and skipped[package, version] != "ambiguous":
                    skipped[package, version] = "version_not_listed"
                elif skipped[package, version] not in ("ambiguous", "version_not_listed"):
                    skipped[package, version] = "incompatible_build"
            if any(outcome not in ({True}, {False}) for outcome in outcomes):
                unknown += 1
    return {
        "source": source, "platform": platform, "inventory_at": inventory["last_seen"],
        "inventory_complete": bool(inventory["complete"]), "packages": sum(map(len, packages.values())),
        "evaluated_packages": len(evaluated), "unknown_assessments": unknown, "matches": matches,
        **({"skip_reasons": dict(Counter(skipped.values())),
            "invalid_package_rows": sum(not name or not version for name, version, _ in inventory["packages"] or [])}
           if source == "circl" else {}),
    }


def _exclude_existing(conn: psycopg.Connection[dict[str, Any]], asset_id: str, result: dict[str, Any]) -> None:
    if result["matches"]:
        existing_cves = wazuh_match.read_existing_cves(conn, asset_id)
        result["matches"] = [match for match in result["matches"] if match["cve"].upper() not in existing_cves]


def reconcile_asset(asset_id: str, cutoff: datetime, stop: Event) -> None:
    with connection.connect() as conn:
        if not wazuh_match.claim_due_asset(conn, asset_id, cutoff):
            return
        inventory = wazuh_match.read_inventory(conn, asset_id)
        if inventory is None:
            return
        result = _assess_asset(conn, asset_id, stop, inventory=inventory)
        if result is None or stop.is_set():
            return
        circl = _assess_asset(conn, asset_id, stop, source="circl", inventory=inventory)
        if circl is not None and not stop.is_set():
            result["circl"] = {key: value for key, value in circl.items() if key != "matches"}
            result["matches"].extend(circl["matches"])
            wazuh_match.save_assessment(conn, asset_id, result)


def load_asset_assessment(
    asset_id: str, *, additional_only: bool = False, source: str = "wazuh-cti",
) -> dict[str, Any] | None:
    schema.init_db()
    with connection.connect() as conn:
        conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        saved = wazuh_match.read_assessment(conn, asset_id)
        if saved is None:
            return None
        freshness = {}
        if source == "circl":
            # OSV rule parsing uses this module's platform definitions.
            from .circl_osv import SOURCES

            freshness["catalogs"] = wazuh_match.circl_catalogs(conn, ["cvelistv5", *SOURCES])
        result = saved["result"]
        if result is None or (source == "circl" and "circl" not in result):
            platform = platform_for(saved["os_name"], saved["os_version"])
            return {
                "source": source, "platform": platform, "inventory_at": saved["last_seen"],
                "inventory_complete": False, "packages": 0, "evaluated_packages": 0,
                "unknown_assessments": 0, "matches": [], "pending": platform is not None or (
                    source == "circl" and circl_windows.is_windows(saved["os_name"])),
                "checked_at": None,
                **freshness,
            }
        matches = [match for match in result["matches"] if match["passport_id"].startswith(f"{source}:")]
        summary = result.pop("circl", {})
        result = {**(summary if source == "circl" else result), "matches": matches}
        if additional_only:
            _exclude_existing(conn, asset_id, result)
        passport_ids = sorted({match["passport_id"] for match in result["matches"]})
        passports = wazuh_match.read_passports(conn, passport_ids) if passport_ids else {}
        return {**result, **freshness, "passports": passports, "checked_at": saved["checked_at"], "pending": False,
                "rules_available": saved["circl_available" if source == "circl" else "wazuh_available"]}
