"""Match Microsoft CSAF operating-system ranges against local Windows inventory."""

import re
from collections import defaultdict
from threading import Event
from typing import Any

from ..repositories.asset_cards import wazuh_match

BUILD = re.compile(r"(\d{1,2}\.\d{1,2}\.\d{4,6})(?:\.(\d{1,7}))?")
SERVER = re.compile(r"(Windows Server 20\d\d(?: R2)?)( \(Server Core installation\))?", re.I)
DESKTOP = re.compile(r"(Windows (?:10|11)) Version [\w.]+ for (x64-based|ARM64-based|32-bit) Systems", re.I)
KB = re.compile(r"\bKB[ -]?(\d{6,8})\b", re.I)


def is_windows(name: str | None) -> bool:
    return bool(re.match(r"^(microsoft )?windows( |$)", (name or "").strip(), re.I))


def parse_inventory(row: dict[str, Any]) -> dict[str, Any]:
    system = row.get("system") or {}
    title = " ".join(str(s) for s in (row["os_name"], system.get("osName"), system.get("productName"),
                                      system.get("caption"), system.get("installationType")) if s).lower()
    product = re.search(r"\bwindows (server 20\d\d(?: r2)?|10|11)\b", title)
    family = product[0] if product else ""
    architecture = str(system.get("osArchitecture") or system.get("architecture") or "").lower()
    arch = {"amd64": "x64", "x86_64": "x64", "x64": "x64", "64-bit": "x64", "arm64": "arm64",
            "aarch64": "arm64", "x86": "x86", "32-bit": "x86", "i386": "x86"}.get(architecture)
    core = None
    if "server core" in title:
        core = True
    elif system.get("installationType") == "Server" or "desktop experience" in title:
        core = False
    build = BUILD.fullmatch(str(row.get("os_version") or "").strip())
    revision = build[2] if build else None
    if not revision:
        revision = str(system.get("ubr") or system.get("updateBuildRevision") or "")
    kernel = BUILD.fullmatch(str(system.get("kernelVersion") or ""))
    return {"family": family, "arch": arch, "core": core, "release": build[1] if build else "",
            "revision": int(revision) if re.fullmatch(r"[0-9]{1,7}", revision) else None,
            "kernel_revision": int(kernel[2]) if kernel and kernel[2] else None,
            "kbs": set(row.get("kbs") or [])}


def windows_rules(record: dict[str, Any], cves: list[str]) -> list[dict[str, Any]]:
    if not cves:
        return []
    products = {}
    branches = list((record.get("product_tree") or {}).get("branches") or [])
    while branches:
        branch = branches.pop()
        branches.extend(branch.get("branches") or [])
        if branch.get("category") not in (None, "product_name"):
            continue
        name = branch.get("name", "")
        server = SERVER.fullmatch(name)
        desktop = DESKTOP.fullmatch(name)
        if server:
            family, arch, core = server[1].lower(), "x64", bool(server[2])
        elif desktop:
            family, core = desktop[1].lower(), False
            arch = {"x64-based": "x64", "arm64-based": "arm64", "32-bit": "x86"}[desktop[2].lower()]
        else:
            continue
        for node in branch.get("branches") or []:
            product_id = (node.get("product") or {}).get("product_id")
            value = node.get("name", "").strip()
            if not product_id or node.get("category") != "product_version_range" or not value.startswith("<"):
                continue
            build = BUILD.fullmatch(value[1:])
            if build and build[2]:
                products[product_id] = (family, arch, core, build[1], value[1:])
    rules = []
    for vulnerability in record.get("vulnerabilities") or []:
        cve = (vulnerability.get("cve") or "").upper()
        if cve not in cves:
            continue
        status = vulnerability.get("product_status") or {}
        affected = set(status.get("known_affected", [])) - set(status.get("known_not_affected", []))
        for fix in vulnerability.get("remediations") or []:
            if fix.get("category") != "vendor_fix":
                continue
            details = fix.get("details", "")
            kb = re.search(r"/help/(\d{6,8})\b", fix.get("url", "")) or KB.search(details)
            for product_id in sorted(affected.intersection(fix.get("product_ids") or [], products)):
                family, arch, core, release, upper = products[product_id]
                if details.split(":", 1)[0].strip() != upper:
                    continue
                rules.append({"cve": cve, "release": release, "packages": [family], "versions": [{
                    "versionType": "windows", "version": release + ".0", "lessThan": upper,
                    "status": "affected", "architecture": arch, "core": core, "kb": kb[1] if kb else None,
                }]})
    return rules


def assess(conn: Any, inventory: dict[str, Any], stop: Event | None) -> dict[str, Any] | None:
    windows = inventory["windows"]
    family, release = windows["family"], windows["release"]
    revision, arch, core = windows["revision"], windows["arch"], windows["core"]
    result: dict[str, Any] = {
        "source": "circl", "platform": ("microsoft", release) if family and release else None,
        "inventory_at": inventory["last_seen"], "inventory_complete": False, "packages": 1,
        "evaluated_packages": 0, "unknown_assessments": 0, "matches": [],
    }
    if not family or not release:
        result["skip_reasons"] = {"unsupported_platform": 1}
        return result
    if not arch:
        result["skip_reasons"] = {"missing_architecture": 1}
        return result
    records = wazuh_match.read_osv_rules(conn, "microsoft", release, [family])
    installed_revisions = set()
    groups = defaultdict(list)
    for row in records:
        rule = row["versions"][0]
        if arch and rule["architecture"] != arch:
            continue
        if core is not None and rule["core"] != core:
            continue
        if rule["kb"] in windows["kbs"]:
            installed_revisions.add(int(rule["lessThan"].rsplit(".", 1)[1]))
        groups[row["passport_id"]].append(rule)
    # Kernel and OS builds can diverge. Only carry over a kernel revision when
    # a KB for this exact OS branch and architecture independently confirms it.
    if revision is None and installed_revisions and windows["kernel_revision"] == max(installed_revisions):
        revision = windows["kernel_revision"]
        result["build_basis"] = "installed_kb_and_kernel"
    elif revision is not None:
        result["build_basis"] = "os_revision"
    result["verified_kb_builds"] = len(installed_revisions)
    for passport, rules in groups.items():
        if stop and stop.is_set():
            return None
        if core is None and "server" in family and len({r["core"] for r in rules}) < 2:
            result["unknown_assessments"] += 1
            continue
        outcomes: set[bool | None] = set()
        for rule in rules:
            if rule["kb"] and rule["kb"] in windows["kbs"]:
                outcomes.add(False)
            elif revision is not None:
                outcomes.add(revision < int(rule["lessThan"].rsplit(".", 1)[1]))
            else:
                outcomes.add(None)
        if len(outcomes) != 1 or None in outcomes:
            result["unknown_assessments"] += 1
            continue
        result["evaluated_packages"] = 1
        if True in outcomes:
            result["matches"].append({
                "passport_id": passport, "cve": passport.split(":", 1)[1],
                "package": family.title(), "version": f"{release}.{revision}", "rules": [rules],
            })
    result["inventory_complete"] = bool(arch and revision is not None)
    result["skip_reasons"] = {}
    if not result["evaluated_packages"]:
        reason = ("no_rule" if not records else "incompatible_build" if not groups
                  else "missing_revision" if revision is None else "ambiguous")
        result["skip_reasons"] = {reason: 1}
    return result
