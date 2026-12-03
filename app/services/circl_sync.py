"""Continuously synchronize public CVE metadata through the CIRCL proxy."""

import json
import logging
import os
import re
import signal
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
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
                    "red hat": "redhat", "redhat": "redhat", "canonical": "canonical"}
PLATFORM_ALIASES = {
    "cpe:/o:redhat:enterprise_linux:7": {"red hat enterprise linux 7", "rhel 7"},
    **{release: {f"ubuntu {version} lts"} for (family, version), (_, release) in PLATFORMS.items()
       if family == "ubuntu"},
}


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
            {key: item[key] for key in ("vendor", "product", "packageName", "platforms", "defaultStatus")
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


def package_providers(detail: dict[str, Any]) -> list[dict[str, Any]]:
    providers = []
    for affected in objects(detail.get("affected")):
        vendor_name = affected.get("vendor")
        if not isinstance(vendor_name, str):
            continue
        vendor = PLATFORM_VENDORS.get(vendor_name.strip().lower())
        platforms = affected.get("platforms")
        if vendor is None or not isinstance(platforms, list):
            continue
        declared = {value.strip().lower() for value in platforms if isinstance(value, str)}
        releases = [
            release for (family, version), (source, release) in PLATFORMS.items()
            if source == vendor
            and declared.intersection({release, f"{family} {version}"} | PLATFORM_ALIASES.get(release, set()))
        ]
        package = affected.get("packageName") or affected.get("product")
        providers.append({
            "providerMetadata": {"shortName": vendor},
            "affected": [{**affected, "vendor": vendor, "product": package, "platforms": releases}],
        })
    return providers


def save_records(conn: Any, batch: list[Record], *, snapshot_rows: int | None = None) -> None:
    records: dict[str, tuple[str, datetime, dict[str, Any]]] = {}
    rules: dict[str, dict[tuple[str, str, str], list[dict[str, Any]]]] = {}
    for cve, updated, detail in batch:
        if cve in records and records[cve][1] > updated:
            continue
        records[cve] = (cve, updated, detail)
        groups = rules[cve] = {}
        if detail["state"] == "PUBLISHED":
            for vendor, release, package, default, versions in extract_rules(package_providers(detail)):
                entry = {"default_status": default, "versions": versions}
                choices = groups.setdefault((vendor, release, package), [])
                if entry not in choices:
                    choices.append(entry)
    circl.save_batch(conn, list(records.values()), rules=rules, snapshot_rows=snapshot_rows)


def import_snapshot(conn: Any, session: requests.Session, stop: Event, started: datetime) -> datetime | None:
    count = 0
    batch = []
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
                save_records(conn, batch, snapshot_rows=count)
                batch.clear()
        if not count:
            raise ValueError("Empty CIRCL snapshot")
        save_records(conn, batch, snapshot_rows=count)
        if not stop.is_set():
            circl.complete_snapshot(conn, started)
            return started
    return None


def import_updates(
    conn: Any, session: requests.Session, stop: Event, checkpoint: datetime, started: datetime,
) -> None:
    page = 1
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
        if stop.is_set():
            return
        save_records(conn, [normalize(record) for record in records])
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
        after = state["passport_cursor"]
        while after is not None and not stop.is_set():
            with conn.transaction():
                batch = circl.catalog_page(conn, after)
                save_records(conn, batch)
                after = batch[-1][0] if batch else None
                circl.save_passport_cursor(conn, after)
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
