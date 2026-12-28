"""CIRCL advisory metadata for existing passports. Never infer host exposure from a bulletin."""

import json
import logging
import re
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime, parsedate_to_datetime
from threading import Event
from typing import Any

import psycopg
import requests
from psycopg.rows import dict_row

from ..persistence.connection import DATABASE_URL
from ..repositories import circl_osv as repo
from ..repositories.database_budget import admit
from .circl_osv_rules import package_rules

BASE = "https://vulnerability.circl.lu"
OSV_SOURCES = ("osv_ubuntu", "osv_almalinux", "osv_rocky")
CSAF_SOURCES = ("csaf_microsoft", "csaf_redhat", "csaf_suse")
SOURCES = (*OSV_SOURCES, "debian_tracker", *CSAF_SOURCES)
LOGGER = logging.getLogger(__name__)
PAGE_SIZE = 100


class Cancelled(Exception):
    pass


def _update_page(session: requests.Session, params: dict[str, Any], stop: Event) -> list:
    for attempt in range(4):
        if stop.is_set():
            raise Cancelled
        with session.get(f"{BASE}/api/vulnerability/", params=params,
                         timeout=(10, 60), allow_redirects=False) as response:
            if response.status_code == 200:
                try:
                    return response.json()
                except requests.exceptions.JSONDecodeError:
                    if attempt == 3:
                        raise
                    delay = 5 * (2 ** attempt)
            elif response.status_code in (429, 502, 503, 504) and attempt < 3:
                delay = 60 * (2 ** attempt)
                retry = response.headers.get("Retry-After")
                if retry:
                    try:
                        delay = max(1, int(retry) if retry.isdecimal() else
                                    int((parsedate_to_datetime(retry) - datetime.now(UTC)).total_seconds()) + 1)
                    except (ValueError, TypeError, OverflowError):
                        pass
            else:
                raise ValueError(f"Advisory update HTTP {response.status_code}")
        LOGGER.warning("%s: retry page %s in %ss", params["source"], params["page"], delay)
        if stop.wait(delay):
            raise Cancelled
    raise ValueError("Advisory page retry limit")


def _debian(record: dict[str, Any]) -> dict[str, Any]:
    issue = record["issue"]
    packages = record["packages"]
    if not isinstance(packages, dict) or not isinstance(issue, str):
        raise ValueError("Invalid Debian tracker entry")
    return {
        "id": record["id"], "modified": record["modified"], "summary": issue,
        "upstream": [issue] if re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", issue, re.I) else [],
        "affected": [
            {"package": {"name": name, "ecosystem": release}}
            for name, metadata in packages.items()
            for release in (metadata.get("releases") or {})
        ],
    }


def _csaf(record: dict[str, Any]) -> dict[str, Any]:
    document = record["document"]
    tracking = document["tracking"]
    status = tracking["status"]
    return {
        "id": tracking["id"], "summary": document.get("title"),
        "modified": tracking["current_release_date"], "published": tracking.get("initial_release_date"),
        "publisher": (document.get("publisher") or {}).get("name"), "status": status,
        "upstream": [item.get("cve") for item in record.get("vulnerabilities") or []]
        if status in ("final", "interim") else [],
    }


def normalize(source: str, record: dict[str, Any]) -> tuple:
    if source == "debian_tracker":
        record = _debian(record)
    elif source in CSAF_SOURCES:
        record = _csaf(record)
    elif source not in OSV_SOURCES:
        raise ValueError("Unknown CIRCL source")
    identifier = record["id"]
    if not re.fullmatch(r"[a-zA-Z0-9._:+-]{1,160}", identifier):
        raise ValueError("Invalid advisory ID")
    modified = datetime.fromisoformat(record["modified"])
    if not modified.tzinfo:
        raise ValueError("Missing UTC offset")
    cves = set()
    # "related" alone does not assert identity or coverage.
    candidates = [identifier, *(record.get("aliases") or [])] if source in OSV_SOURCES else []
    for candidate in [*candidates, *(record.get("upstream") or [])]:
        if isinstance(candidate, str) and (match := re.fullmatch(r"(?:UBUNTU-)?(CVE-[0-9]{4}-[0-9]{4,})", candidate.upper())):
            cves.add(match[1])
    releases: dict[str, set[str]] = {}
    for item in record.get("affected") or []:
        package = item.get("package") or {}
        ecosystem, name = package.get("ecosystem"), package.get("name")
        if isinstance(ecosystem, str) and isinstance(name, str) and ecosystem and name:
            releases.setdefault(ecosystem, set()).add(name)
    detail = {
        "title": record.get("summary") or identifier,
        "published": record.get("published"),
        "withdrawn": record.get("withdrawn"),
        "releases": [{"name": key, "packages": len(names)} for key, names in sorted(releases.items())],
    }
    if source in CSAF_SOURCES:
        detail.update(publisher=record["publisher"], status=record["status"])
    return source, identifier, modified, sorted(cves) if not detail["withdrawn"] else [], detail


def sync_source(session: requests.Session, source: str, stop: Event) -> None:
    if source not in SOURCES:
        raise ValueError("Unknown CIRCL source")
    with psycopg.connect(DATABASE_URL, row_factory=dict_row, autocommit=True, connect_timeout=5) as conn:
        admit(conn)
        if not repo.claim(conn, source):
            return
        state = next((s for s in repo.statuses(conn) if s["source"] == source), None)
        now = datetime.now(UTC)
        backfill = bool(state and source in (*OSV_SOURCES, "csaf_microsoft") and not state["rules_ready"])
        if state and not backfill and now - state["synced_at"] < timedelta(hours=1):
            return
        # A single Red Hat CSAF document can exceed the API response limit.
        # The streamed dump contains complete documents and supports HTTP 304.
        snapshot_only = source == "csaf_redhat"
        full = backfill or snapshot_only or not state or now - state["snapshot_at"] >= timedelta(days=7)
        snapshot = now if not state else state["snapshot_at"]
        rows = []
        seen: set[str] = set()
        processed = 0

        def accept(record: dict[str, Any]) -> None:
            nonlocal processed
            if stop.is_set():
                raise Cancelled
            row = normalize(source, record)
            seen.add(row[1])
            rows.append((*row, package_rules(source, record, row[3])))
            processed += 1
            if len(rows) >= 500:
                repo.append(conn, rows)
                rows.clear()
                if processed % 5000 == 0:
                    LOGGER.info("%s: %d rows staged, %d distinct advisories", source, processed, len(seen))

        with conn.transaction():
            repo.stage(conn)
            if full:
                headers = {}
                if snapshot_only and state:
                    headers["If-Modified-Since"] = format_datetime(snapshot.astimezone(UTC), usegmt=True)
                with session.get(f"{BASE}/dumps/{source}.ndjson", stream=True,
                                 timeout=(10, 90), headers=headers, allow_redirects=False) as response:
                    if response.status_code == 304 and headers:
                        LOGGER.info("%s: snapshot unchanged", source)
                        return
                    if response.status_code != 200:
                        raise ValueError(f"Advisory snapshot HTTP {response.status_code}")
                    stamp = response.headers.get("Last-Modified")
                    snapshot = min(now, parsedate_to_datetime(stamp)) if stamp else now
                    if state and snapshot < state["snapshot_at"]:
                        raise ValueError("Snapshot older than the last full import")
                    if snapshot_only and state and snapshot == state["snapshot_at"]:
                        return
                    for line in response.iter_lines(chunk_size=131072):
                        if line:
                            accept(json.loads(line))
                if not seen or (state and len(seen) < state["records"] * 0.9):
                    raise ValueError("Empty or unexpectedly small advisory snapshot")
            elif state:
                since = state["synced_at"].astimezone(UTC) - timedelta(hours=2)
                # CSAF product trees can make a single advisory several MB.
                page_size = 10 if source in CSAF_SOURCES else PAGE_SIZE
                page = 1
                while not stop.is_set():
                    params = {"source": source, "date_sort": "updated", "sort_order": "asc",
                              "since": since.strftime("%Y-%m-%dT%H:%M:%SZ"), "page": page, "per_page": page_size}
                    records = _update_page(session, params, stop)
                    if not isinstance(records, list) or len(records) > page_size:
                        raise ValueError("Unexpected advisory page")
                    previous = len(seen)
                    for record in records:
                        accept(record)
                    if len(records) < page_size:
                        break
                    if len(seen) == previous:
                        raise ValueError("Repeated advisory page")
                    page += 1
                    stop.wait(1)
            if stop.is_set():
                raise Cancelled
            if rows:
                repo.append(conn, rows)
            checkpoint = snapshot if full else now
            if full and state and not backfill:
                checkpoint = max(snapshot, state["synced_at"])
            repo.publish(conn, source, snapshot, checkpoint, full=full)
            if stop.is_set():
                raise Cancelled
        LOGGER.info("%s: committed %d advisories", source, len(seen))


def synchronize(session: requests.Session, stop: Event, sources: tuple[str, ...] = SOURCES) -> bool:
    success = True
    for source in sources:
        if stop.is_set():
            return False
        try:
            sync_source(session, source, stop)
        except Cancelled:
            return False
        except (requests.RequestException, psycopg.Error, ValueError, TypeError, KeyError, AttributeError) as exc:
            LOGGER.warning("%s: import failed (%s)", source, type(exc).__name__)
            success = False
    return success
