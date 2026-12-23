"""Package identity and provenance for local CIRCL assessment."""

import re
from collections import defaultdict
from typing import Any

from ..repositories.asset_cards import wazuh_match

PG_SERVER = re.compile(r"postgresql-([1-9]\d)")
PG_VERSION = re.compile(r"(?:\d+:)?((\d{2})\.\d+)-\d+\.pgdg[\w.+~]+", re.I)
BACKPORT = re.compile(r"(?:[+~]bpo\d+|[+~.-]backports?)", re.I)
ARCHES = {"amd64": "x86_64", "x64": "x86_64", "arm64": "aarch64", "i686": "i386"}


def architecture(value: str) -> str:
    key = value.strip().lower()
    return ARCHES.get(key, key)


def pgdg_rules(conn: Any, packages: dict) -> list[dict[str, Any]]:
    servers = {name for name, versions in packages.items() if PG_SERVER.fullmatch(name)
               and any(PG_VERSION.fullmatch(v) for v in versions)}
    if not servers:
        return []
    result = []
    for row in wazuh_match.read_postgresql_advisories(conn):
        if not any(url.rstrip("/") == f"https://www.postgresql.org/support/security/{row['cve']}"
                   for url in row["refs"] or [] if isinstance(url, str)):
            continue
        by_name: dict[str, list] = defaultdict(list)
        for item in row["affected"]:
            if item.get("product") != "PostgreSQL" or item.get("platforms"):
                continue
            for entry in item.get("versions", []):
                fixed = entry.get("lessThan")
                if not isinstance(fixed, str) or not re.fullmatch(r"\d{2}\.\d+", fixed):
                    continue
                major = fixed.split(".")[0]
                name = "postgresql-" + major
                if (name in servers and entry.get("status") == "affected" and not entry.get("changes")
                        and entry.get("version") in {"0", major, major + ".0"}):
                    by_name[name].append({"version": major, "lessThan": fixed, "versionType": "dpkg",
                                          "status": "affected"})
        for name, versions in by_name.items():
            result.append({"package_name": name, "passport_id": "circl:" + row["cve"], "versions": versions,
                           "default_status": "unaffected", "pgdg": True})
    return result


def enrich(conn: Any, platform: tuple[str, str], names: list[str], packages: dict, inventory: dict) -> list[dict]:
    vendor, release = platform
    eligible = set(names)
    sources: dict[str, set[tuple[str, str, str, str]]] = defaultdict(set)
    for meta in inventory.get("metadata") or []:
        source = meta.get("source", "")
        name, version = meta.get("name"), meta.get("version")
        if name not in eligible or version not in packages[name]:
            continue
        declared = re.fullmatch(r"([a-zA-Z0-9][a-zA-Z0-9+._-]*)(?: \(([^() ]+)\))?", source)
        if not declared:
            continue
        source_version = meta.get("source_version") or declared[2] or version
        sources[declared[1]].add((name, version, architecture(meta.get("arch", "")), source_version))
    rules = []
    for rule in wazuh_match.read_osv_rules(conn, vendor, release, names + ["src:" + s for s in sources]):
        key = rule["package_name"]
        if arch := rule["versions"][0].get("arch"):
            rule["architectures"] = arch.split(",")
        if key.startswith("src:"):
            rules.extend(_binary_rules(rule, sources[key[4:]], key[4:]))
        else:
            rules.append(rule)
    if sources:
        for rule in wazuh_match.read_circl_rules(conn, vendor, release, sorted(sources)):
            key = rule["package_name"]
            rules.extend(_binary_rules(rule, {b for b in sources[key] if b[0] != key}, key))
    if vendor in ("debian", "canonical"):
        rules.extend(pgdg_rules(conn, packages))
    return rules


def _binary_rules(rule: dict, binaries: set, source: str) -> list[dict]:
    return [dict(rule, package_name=name, source_package=source, source_version=source_version,
                 binary_version=version, binary_arch=arch) for name, version, arch, source_version in sorted(binaries)]


def comparison_version(name: str, version: str, arch: str, rule: dict, meta: dict, vendor: str) -> str | None:
    """Return no version when the rule and installed build are on different tracks."""
    origin = meta.get("origin", "").lower()
    if rule.get("pgdg"):
        pg = PG_VERSION.fullmatch(version)
        if not pg or name != "postgresql-" + pg[2] or BACKPORT.search(version):
            return None
        if origin and "pgdg" not in origin and "postgresql" not in origin:
            return None
        return pg[1]
    if "binary_version" in rule and (version != rule["binary_version"] or architecture(arch) != rule["binary_arch"]):
        return None
    value = rule.get("source_version", version)
    if vendor in ("canonical", "debian"):
        if rule["versions"] and rule["versions"][0].get("osv_source") and meta.get("source"):
            # Only the mapped source rule can use the inventory's source version.
            if not rule.get("source_package"):
                return None
        build = " ".join((version, value, origin))
        if re.search(r"pgdg|ppa|[+~]esm|[+~]fips", build, re.I):
            return None
        if vendor == "canonical" and re.search(r"[+~]deb\d", version + " " + value, re.I):
            return None
        bounds = [str(r.get("lessThan") or r.get("lessThanOrEqual") or "") for r in rule["versions"]]
        backport = BACKPORT.search(build)
        if backport or any(BACKPORT.search(bound) for bound in bounds):
            if not backport or not bounds or not all(BACKPORT.search(bound) for bound in bounds):
                return None
            track = re.search(r"bpo(\d+)", version, re.I)
            if track and not all(re.search(rf"bpo{track[1]}(?!\d)", bound, re.I) for bound in bounds):
                return None
    if vendor in ("almalinux", "rocky"):
        if ".module" in version or ".module" in meta.get("release", ""):
            return None
        if not rule.get("source_version"):
            if meta.get("release") and "-" not in value:
                value += "-" + meta["release"]
            if meta.get("epoch", "").isdigit() and ":" not in value:
                value = meta["epoch"] + ":" + value
    return value
