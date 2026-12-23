"""Recalculate CIRCL coverage on an isolated database without saving assessment data."""

import json
import re
from collections import Counter
from typing import Any

from ..persistence import connection
from ..repositories.asset_cards import wazuh_match
from . import circl_osv, circl_windows, wazuh_asset_match

Pair = tuple[str, str]


def compare(mpvm: set[Pair], circl: set[Pair]) -> dict[str, int]:
    baseline = {cve for _, cve in mpvm}
    found = {cve for _, cve in circl}
    extra = circl - mpvm
    return {
        "mpvm_cves": len(baseline),
        "circl_cves": len(found),
        "common_cves": len(found & baseline),
        "new_fleet_cves": len(found - baseline),
        "combined_cves": len(found | baseline),
        "mpvm_pairs": len(mpvm),
        "circl_pairs": len(circl),
        "new_pairs": len(extra),
        "cves_new_on_any_asset": len({cve for _, cve in extra}),
        "assets_with_new_pairs": len({asset for asset, _ in extra}),
    }


def report() -> dict[str, Any]:
    mpvm: set[Pair] = set()
    circl: set[Pair] = set()
    without_review: set[Pair] = set()
    counts: dict[str, Counter[str]] = {"linux": Counter(), "windows": Counter()}
    skips: dict[str, Counter[str]] = {"linux": Counter(), "windows": Counter()}
    with connection.connect() as conn:
        conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        assets = wazuh_match.coverage_asset_ids(conn)
        catalogs = wazuh_match.circl_catalogs(conn, ["cvelistv5", *circl_osv.SOURCES])
        for asset in assets:
            mpvm.update((asset, cve) for cve in wazuh_match.read_existing_cves(conn, asset)
                        if re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", cve))
            inventory = wazuh_match.read_inventory(conn, asset)
            if not inventory:
                raise RuntimeError("Missing card in coverage snapshot")
            windows = circl_windows.is_windows(inventory["os_name"])
            if not windows and not wazuh_asset_match.platform_for(inventory["os_name"], inventory["os_version"]):
                continue
            result = wazuh_asset_match._assess_asset(conn, asset, source="circl", inventory=inventory)
            if result is None or sum(result["skip_reasons"].values()) + result["evaluated_packages"] != result["packages"]:
                raise RuntimeError("Incomplete CIRCL coverage calculation")
            group = "windows" if windows else "linux"
            counts[group].update(assets=1, complete=int(result["inventory_complete"]),
                                 covered=int(bool(result["evaluated_packages"])), units=result["packages"],
                                 evaluated=result["evaluated_packages"], invalid_rows=result.get("invalid_package_rows", 0))
            skips[group].update(result["skip_reasons"])
            for match in result["matches"]:
                pair = asset, match["cve"]
                circl.add(pair)
                if not match.get("review_required"):
                    without_review.add(pair)
    return {
        "assets": len(assets), "unsupported": len(assets) - sum(c["assets"] for c in counts.values()),
        "coverage": counts, "skip_reasons": skips, "catalogs": catalogs,
        "all": compare(mpvm, circl), "without_review": compare(mpvm, without_review),
    }


if __name__ == "__main__":
    print(json.dumps(report(), default=str, indent=2))
