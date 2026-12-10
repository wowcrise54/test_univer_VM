"""Continuously synchronize public CVE metadata through the CIRCL proxy."""

import json
import logging
import os
import re
import signal
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from functools import partial
from threading import Event
from typing import Any
from urllib.parse import urlsplit

import psycopg
import requests
from psycopg.rows import dict_row

from ..persistence.connection import DATABASE_URL
from ..repositories import circl
from .wazuh_asset_match import PLATFORMS, extract_rules

BASE_URL = "https://vulnerability.circl.lu"
CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
LOGGER = logging.getLogger(__name__)
PAGE_SIZE = 100
UPDATE_INTERVAL = 300
OVERLAP = timedelta(days=2)
Record = tuple[str, datetime, dict[str, Any]]
PLATFORM_VENDORS = {"ubuntu": "canonical", "debian": "debian", "almalinux": "almalinux",
                    "red hat": "redhat", "redhat": "redhat", "canonical": "canonical",
                    "canonical ltd.": "canonical"}
PLATFORM_ALIASES = {
    "cpe:/o:redhat:enterprise_linux:7": {"red hat enterprise linux 7", "rhel 7"},
    **{release: {f"ubuntu {version} lts"} for (family, version), (_, release) in PLATFORMS.items()
       if family == "ubuntu"},
}
OS_CPE_PRODUCTS = {
    "ubuntu": ("canonical", "ubuntu_linux"),
    "debian": ("debian", "debian_linux"),
    "almalinux": ("almalinux", "almalinux"),
    "centos": ("redhat", "enterprise_linux"),
}
DEBIAN_RELEASE = re.compile(r"[+~]deb([0-9]+)u[0-9]+(?:[+~][a-z0-9.]+)?$")
PACKAGE_ARCHITECTURES = {"i386", "amd64", "arm64", "armhf", "ppc64el", "s390x", "riscv64", "mips64el", "mipsel"}
FixedReleases = dict[tuple[str, str], set[str]]
ReleaseLookup = Callable[[str], FixedReleases]


def objects(value: Any) -> list[dict[str, Any]]:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def normalize(record: Any) -> Record:
    metadata = record["cveMetadata"]
    cve = metadata["cveId"].upper()
    if not CVE_ID.fullmatch(cve):
        raise ValueError("Invalid CVE identifier")
    timestamp = metadata.get("dateUpdated") or metadata.get("datePublished") or metadata.get("dateReserved")
    updated = datetime.fromisoformat(timestamp) if timestamp else datetime(1970, 1, 1, tzinfo=UTC)
    updated = (updated if updated.tzinfo else updated.replace(tzinfo=UTC)).astimezone(UTC)
    containers = record.get("containers") or {}
    cna = containers.get("cna") or {}
    providers = [cna, *objects(containers.get("adp"))]
    descriptions = objects(cna.get("descriptions")) or objects(cna.get("rejectedReasons"))
    description = next(
        (item.get("value") for item in descriptions if item.get("lang") == "en"),
        descriptions[0].get("value") if descriptions else None,
    )
    detail = {
        "cve": cve,
        "source": "CIRCL cvelistv5",
        "state": metadata["state"],
        "published_at": metadata.get("datePublished"),
        "updated_at": updated.isoformat(),
        "title": cna.get("title"),
        "description": description,
        "affected": [
            {key: item[key] for key in ("vendor", "product", "packageName", "platforms", "cpes", "defaultStatus")
             if key in item}
            | {"versions": objects(item.get("versions"))}
            for provider in providers for item in objects(provider.get("affected"))
        ],
        "cvss": [
            {key: metric[key] for key in ("version", "baseScore", "baseSeverity") if key in metric}
            for provider in providers for metrics in objects(provider.get("metrics"))
            for name, metric in metrics.items()
            if name in {"cvssV2_0", "cvssV3_0", "cvssV3_1", "cvssV4_0"} and isinstance(metric, dict)
        ],
        "cwe": sorted({
            item["cweId"] for provider in providers for problem in objects(provider.get("problemTypes"))
            for item in objects(problem.get("descriptions"))
            if isinstance(item.get("cweId"), str)
        }),
        "solutions": [item.get("value") for item in objects(cna.get("solutions")) if isinstance(item.get("value"), str)],
    }
    return cve, updated, detail


def explicit_platform(family: str, version: str, release: str, declared: set[str]) -> bool:
    vendor, product = OS_CPE_PRODUCTS[family]
    if declared.intersection({release, f"{family} {version}"} | PLATFORM_ALIASES.get(release, set())):
        return True
    cpe22 = f"cpe:/o:{vendor}:{product}:{version}"
    cpe23 = f"cpe:2.3:o:{vendor}:{product}:{version}"
    updates = {"", "*", "-", "lts"} if family == "ubuntu" else {"", "*", "-"}
    for platform in declared:
        if platform == cpe22:
            return True
        prefix, separator, qualifiers = platform.partition(cpe23 + ":")
        if not prefix and separator:
            update, *remaining = qualifiers.split(":")
            if len(remaining) == 6 and update in updates and set(remaining) <= {"*", "-"}:
                return True
    return False


def canonical_fixed_releases(session: requests.Session, cve: str) -> FixedReleases:
    if not CVE_ID.fullmatch(cve):
        raise ValueError("Invalid CVE identifier")
    with session.get(
        f"https://ubuntu.com/security/cves/{cve}.json", timeout=(10, 30), allow_redirects=False,
    ) as response:
        if response.status_code == 404:
            return {}
        require_success(response)
        document = response.json()
    if not isinstance(document, dict) or document.get("id") != cve or not isinstance(document.get("packages"), list):
        raise ValueError("Unexpected Canonical CVE response")
    releases: FixedReleases = {}
    for package in objects(document["packages"]):
        name = package.get("name")
        if not isinstance(name, str):
            continue
        for status in objects(package.get("statuses")):
            release, fixed = status.get("release_codename"), status.get("description")
            if status.get("status") == "released" and isinstance(release, str) and isinstance(fixed, str):
                releases.setdefault((name, fixed), set()).add(release)
    return releases


def inferred_versions(
    vendor: str, package: str, version: str, release: str, affected: dict[str, Any],
    fixed_releases: FixedReleases,
) -> list[dict[str, Any]]:
    versions = []
    for item in objects(affected.get("versions")):
        lower, upper = item.get("version"), item.get("lessThan")
        if item.get("versionType") not in ("deb", "dpkg") or not isinstance(upper, str):
            continue
        if vendor == "canonical" and release in fixed_releases.get((package, upper), set()):
            versions.append(item)
        if vendor == "debian" and (upper_release := DEBIAN_RELEASE.search(upper)):
            lower_release = DEBIAN_RELEASE.search(lower) if isinstance(lower, str) else None
            if upper_release[1] == version and (lower_release is None or lower_release[1] == version):
                versions.append(item)
    return versions


def package_providers(
    detail: dict[str, Any], fixed_releases: FixedReleases | None = None,
    *, lookup: ReleaseLookup | None = None, cve: str = "",
) -> list[dict[str, Any]]:
    providers = []
    for affected in objects(detail.get("affected")):
        vendor_name = affected.get("vendor")
        if not isinstance(vendor_name, str):
            continue
        vendor = PLATFORM_VENDORS.get(vendor_name.strip().lower())
        package = affected.get("packageName") or affected.get("product")
        if vendor is None or not isinstance(package, str):
            continue
        declared = {
            value.strip().lower() for key in ("platforms", "cpes")
            if isinstance(values := affected.get(key), list)
            for value in values if isinstance(value, str)
        }
        architectures = sorted(declared & PACKAGE_ARCHITECTURES)
        explicit = [
            release for (family, version), (source, release) in PLATFORMS.items()
            if source == vendor and explicit_platform(family, version, release, declared)
        ]
        scoped = [{**affected, "platforms": explicit}] if explicit else []
        if not explicit and declared and declared <= (PACKAGE_ARCHITECTURES | {"linux"}):
            if vendor == "canonical" and lookup is not None and fixed_releases is None and any(
                item.get("versionType") in ("deb", "dpkg") and isinstance(item.get("lessThan"), str)
                for item in objects(affected.get("versions"))
            ):
                fixed_releases = lookup(cve)
            for (_, version), (source, release) in PLATFORMS.items():
                if source != vendor:
                    continue
                versions = inferred_versions(vendor, package, version, release, affected, fixed_releases or {})
                if versions:
                    scoped.append({"platforms": [release], "versions": versions, "defaultStatus": "unknown"})
        if scoped:
            providers.append({
                "providerMetadata": {"shortName": vendor},
                "architectures": architectures,
                "affected": [{**item, "vendor": vendor, "product": package} for item in scoped],
            })
    return providers


def save_records(
    conn: Any, batch: list[Record], stop: Event, *,
    snapshot_rows: int | None = None, lookup: ReleaseLookup | None = None,
) -> bool:
    records: dict[str, tuple[str, datetime, dict[str, Any]]] = {}
    rules: dict[str, dict[tuple[str, str, str], list[dict[str, Any]]]] = {}
    for cve, updated, detail in batch:
        if stop.is_set():
            return False
        if cve in records and records[cve][1] > updated:
            continue
        records[cve] = (cve, updated, detail)
        groups = rules[cve] = {}
        if detail["state"] == "PUBLISHED":
            for provider in package_providers(detail, lookup=lookup, cve=cve):
                for vendor, release, package, default, versions in extract_rules([provider]):
                    entry = {"default_status": default, "versions": versions}
                    if provider["architectures"]:
                        entry["architectures"] = provider["architectures"]
                    choices = groups.setdefault((vendor, release, package), [])
                    if entry not in choices:
                        choices.append(entry)
    if stop.is_set():
        return False
    circl.save_batch(conn, list(records.values()), rules=rules, snapshot_rows=snapshot_rows)
    return True


def import_snapshot(conn: Any, session: requests.Session, stop: Event, started: datetime) -> datetime | None:
    count = 0
    batch = []
    lookup = partial(canonical_fixed_releases, session)
    with session.get(
        f"{BASE_URL}/dumps/cvelistv5.ndjson", stream=True, timeout=(10, 60), allow_redirects=False,
    ) as response:
        require_success(response)
        if last_modified := response.headers.get("Last-Modified"):
            started = min(started, parsedate_to_datetime(last_modified))
        for line in response.iter_lines(chunk_size=65536):
            if stop.is_set():
                return None
            if line:
                batch.append(normalize(json.loads(line)))
                count += 1
            if len(batch) == 500:
                if not save_records(conn, batch, stop, snapshot_rows=count, lookup=lookup):
                    return None
                batch.clear()
        if not count:
            raise ValueError("Empty CIRCL snapshot")
        if save_records(conn, batch, stop, snapshot_rows=count, lookup=lookup) and not stop.is_set():
            circl.complete_snapshot(conn, started)
            return started
    return None


def import_updates(
    conn: Any, session: requests.Session, stop: Event, checkpoint: datetime, started: datetime,
) -> None:
    page = 1
    lookup = partial(canonical_fixed_releases, session)
    since = (checkpoint - OVERLAP).astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    while not stop.is_set():
        params: dict[str, str | int] = {
            "source": "cvelistv5", "date_sort": "updated", "sort_order": "asc",
            "since": since, "page": page, "per_page": PAGE_SIZE,
        }
        with session.get(
            f"{BASE_URL}/api/vulnerability/",
            params=params,
            timeout=(10, 60),
            allow_redirects=False,
        ) as response:
            require_success(response)
            records = response.json()
        if not isinstance(records, list) or len(records) > PAGE_SIZE:
            raise ValueError("Unexpected CIRCL page")
        if not save_records(conn, [normalize(record) for record in records], stop, lookup=lookup):
            return
        if len(records) < PAGE_SIZE:
            circl.complete_update(conn, started)
            return
        page += 1
        stop.wait(1)


def require_success(response: requests.Response) -> None:
    response.raise_for_status()
    if response.status_code != 200:
        raise ValueError("Unexpected CIRCL response status")


def retry_delay(exc: Exception, fallback: int) -> float:
    if isinstance(exc, requests.HTTPError) and exc.response is not None:
        value = exc.response.headers.get("Retry-After", "")
        try:
            if value.isascii() and value.isdecimal() and len(value) < 10:
                return max(fallback, int(value))
            retry_at = parsedate_to_datetime(value)
            return max(fallback, (retry_at - datetime.now(UTC)).total_seconds())
        except (ValueError, TypeError, OverflowError):
            pass
    return fallback


def synchronize(session: requests.Session, stop: Event) -> None:
    with psycopg.connect(DATABASE_URL, row_factory=dict_row, autocommit=True, connect_timeout=5) as conn:
        lock = conn.execute(
            "SELECT pg_try_advisory_lock(hashtextextended('circl:cvelistv5', 0)) AS acquired",
        ).fetchone()
        if not lock or not lock["acquired"]:
            return
        state = circl.state(conn)
        after = state["platform_rule_cursor"]
        lookup = partial(canonical_fixed_releases, session)
        while after is not None and not stop.is_set():
            with conn.transaction():
                batch = circl.catalog_page(conn, after)
                if not save_records(conn, batch, stop, lookup=lookup):
                    return
                after = batch[-1][0] if batch else None
                circl.save_rule_cursor(conn, after)
        if stop.is_set():
            return
        now = datetime.now(UTC)
        snapshot_at = state["snapshot_at"]
        if snapshot_at is None:
            snapshot_at = import_snapshot(conn, session, stop, now)
        if snapshot_at is not None and not stop.is_set():
            started = datetime.now(UTC)
            checkpoint = state["synced_at"] or snapshot_at
            import_updates(conn, session, stop, checkpoint, started)


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    proxy_enabled = os.getenv("CIRCL_PROXY_ENABLED", "true").strip().lower()
    if proxy_enabled not in {"true", "false"}:
        raise SystemExit("Set CIRCL_PROXY_ENABLED to true or false")
    proxy = None
    if proxy_enabled == "true":
        proxy = os.getenv("CIRCL_PROXY_URL", "")
        try:
            proxy_url = urlsplit(proxy)
            valid_proxy = proxy_url.scheme in {"http", "https"} and bool(proxy_url.hostname)
        except ValueError:
            valid_proxy = False
        if not valid_proxy:
            raise SystemExit("Set CIRCL_PROXY_URL to an HTTP(S) proxy")
    stop = Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    with requests.Session() as session:
        session.trust_env = False
        if proxy:
            session.proxies["https"] = proxy
        session.verify = os.getenv("CIRCL_CA_BUNDLE") or True
        session.headers["User-Agent"] = os.getenv("CIRCL_USER_AGENT", "MP-VM-Client/CIRCL")
        backoff = 60
        while not stop.is_set():
            try:
                synchronize(session, stop)
            except (requests.RequestException, psycopg.Error, ValueError, TypeError, KeyError, AttributeError) as exc:
                # Exception messages can carry the proxy address and credentials.
                LOGGER.warning("CIRCL sync failed (%s); retrying", type(exc).__name__)
                stop.wait(retry_delay(exc, backoff))
                backoff = min(3600, backoff * 2)
            else:
                backoff = 60
                stop.wait(UPDATE_INTERVAL)


if __name__ == "__main__":
    main()
