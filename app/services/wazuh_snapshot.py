"""Apply a bulk Wazuh CTI snapshot to the local Linux passport catalog."""

import json
import logging
import re
import zlib
from collections.abc import Callable
from hashlib import sha256
from io import BufferedReader
from pathlib import Path
from threading import Event
from time import monotonic
from typing import IO, Any, cast
from urllib.parse import urlsplit
from zipfile import BadZipFile, ZipExtFile, ZipFile
from zlib import error as ZipDecodeError

import requests
from requests.adapters import HTTPAdapter
from urllib3.util import Retry

from ..diagnostics import log_event
from ..domain.errors import ServiceError
from ..repositories import passport_refresh
from ..repositories.asset_cards.wazuh_match import inventory_package_names
from ..repositories.passports.wazuh_cti import (
    create_passports,
    newer_snapshot_recorded,
    record_refresh_failures,
    save_snapshot_batch,
    snapshot_applied,
    snapshot_targets,
)
from .wazuh_asset_match import PLATFORMS, platform_for
from .wazuh_cti import summarize_record
from .wazuh_cti_fallback import refresh_local_passports as refresh_per_cve
from .wazuh_snapshot_download import SnapshotCancelled, SnapshotUnavailable, download_snapshot

CATALOG_URL = "https://cti.wazuh.com/api/v1/catalog/contexts/vd_1.0.0/consumers/vd_4.8.0"
CVE_LINE = re.compile(rb'^\s*\{\s*"name"\s*:\s*"(CVE-[0-9]{4}-[0-9]{4,})"')
BATCH_SIZE = 500
SNAPSHOT_CACHE = Path("output/wazuh-cti")
SNAPSHOT_INBOX = Path("output/wazuh-snapshots")
SNAPSHOT_MEMBER = re.compile(r"vd_1\.0\.0_vd_4\.8\.0_([0-9]{1,18})_[0-9]+\.json")


def collect_snapshot(
    stream: IO[bytes],
    targets: dict[str, bool],
    inventory: set[tuple[str, str, str]],
    cancel: Event,
    tick: Callable[[], None],
    *,
    discover_installed: bool = False,
):
    # Keep only compact records until the entire ZIP has passed CRC validation.
    records: dict[str, tuple[bool, float, str, bytes]] = {}
    failures = {}
    observed = set()
    found_schema = False
    for index, line in enumerate(stream):
        if index % 1024 == 0:
            if cancel.is_set():
                raise SnapshotCancelled
            tick()
        match = CVE_LINE.match(line)
        if not match:
            continue
        cve = match[1].decode("ascii")
        known = cve in targets
        if found_schema and not known and not discover_installed:
            continue
        passport_id = f"wazuh-cti:{cve}"
        try:
            payload = json.loads(line)["payload"]
            parsed = summarize_record(cve, payload, require_rules=not targets.get(cve))
        except (ServiceError, KeyError, TypeError, ValueError):
            if known:
                observed.add(cve)
                failures[cve] = (passport_id, 502, 1, "Некорректная запись CVE в снимке Wazuh CTI.")
            continue
        found_schema = True
        if known:
            observed.add(cve)
            failures.pop(cve, None)
        if parsed is None:
            records.pop(cve, None)
            continue
        detail, rules = parsed
        installed = any((vendor, release, package) in inventory for vendor, release, package, _, _ in rules)
        if not known and (not discover_installed or not installed):
            records.pop(cve, None)
            continue
        detail["rules_hash"] = sha256(json.dumps(rules, sort_keys=True).encode()).hexdigest()
        data = zlib.compress(json.dumps((detail, rules), separators=(",", ":")).encode(), level=1)
        records[cve] = (not installed, -(detail["score"] or 0), passport_id, data)

    if not found_schema:
        raise ValueError("Снимок не содержит читаемых записей CVE.")
    ordered = sorted(row for cve, row in records.items() if cve not in failures)
    return [(pid, data) for _, _, pid, data in ordered], len(observed), list(failures.values())


def decode_entry(entry: tuple[str, bytes]):
    passport_id, data = entry
    detail, rules = json.loads(zlib.decompress(data))
    return passport_id, detail, [tuple(rule) for rule in rules]


def snapshot_metadata(session: requests.Session) -> tuple[int, str]:
    with session.get(CATALOG_URL, timeout=(5, 20)) as response:
        response.raise_for_status()
        data = response.json()["data"]
    offset, url = data["last_snapshot_offset"], data["last_snapshot_link"]
    location = urlsplit(url)
    if (type(offset) is not int or offset < 0 or location.scheme != "https"
            or location.netloc != "cti.wazuh.com" or not location.path.startswith("/store/contexts/vd_1.0.0/")):
        raise ValueError("Некорректный адрес или номер снимка Wazuh CTI.")
    return offset, url


def refresh_local_passports(operation_id: str, cancel: Event) -> None:
    counts = {"total": 0, "updated": 0, "failed": 0, "unchanged": 0, "outside_scope": 0, "not_in_snapshot": 0}
    checkpoint: dict[str, int | str] = {}
    progress = 0
    last_report = 0.0
    server_archives: list[Path] = []

    def report(percent: int, stage: str, message: str, *, force: bool = False) -> None:
        nonlocal progress, last_report
        if cancel.is_set():
            raise SnapshotCancelled
        now = monotonic()
        if force or now - last_report >= 2:
            progress = percent
            last_report = now
            passport_refresh.update(
                operation_id, status="running", stage=stage, percent=progress, message=message,
                result={"wazuh_cti": counts, "snapshot": checkpoint},
            )

    def check_offset(offset: int, scope: str) -> bool:
        if newer_snapshot_recorded(offset):
            raise SnapshotUnavailable("Более свежий снимок Wazuh CTI уже применён или начал применяться.")
        if snapshot_applied(offset, scope):
            checkpoint.update(offset=offset, scope=scope)
            return False
        return True

    def fetch_snapshot(scope: str) -> tuple[int, Path | None]:
        report(1, "snapshot", "Проверка версии снимка Wazuh CTI.", force=True)
        with requests.Session() as session:
            session.mount("https://", HTTPAdapter(max_retries=Retry(
                total=2, allowed_methods={"GET"}, status_forcelist=(408, 500, 502, 503, 504),
                backoff_factor=0.5, respect_retry_after_header=False,
            )))
            try:
                offset, url = snapshot_metadata(session)
            except (requests.RequestException, KeyError, TypeError, ValueError) as exc:
                raise SnapshotUnavailable("Не удалось получить метаданные снимка Wazuh CTI.") from exc
            if not check_offset(offset, scope):
                return offset, None
            report(3, "snapshot", "Загрузка снимка Wazuh CTI.", force=True)
            try:
                return offset, download_snapshot(
                    session, url, SNAPSHOT_CACHE, cancel,
                    lambda done, total: report(
                        3 + 36 * done // total, "snapshot",
                        f"ZIP Wazuh CTI: {done // (1024 * 1024)} из {total // (1024 * 1024)} МиБ.",
                    ),
                )
            except OSError as exc:
                raise SnapshotUnavailable("Не удалось сохранить ZIP Wazuh CTI.") from exc

    def apply_snapshot() -> str:
        if len(server_archives) > 1:
            raise SnapshotUnavailable("В папке снимков Wazuh CTI должен быть только один ZIP.")
        targets = snapshot_targets(include_observed=bool(server_archives))
        counts["total"] = len(targets)
        if not targets and not server_archives:
            return "Локальных паспортов Wazuh CTI нет."
        inventory = {
            (*platform, row["package"])
            for row in inventory_package_names() if row["package"]
            if (platform := platform_for(row["os_name"], row["os_version"]))
        }

        def snapshot_scope(cves: list[str]) -> str:
            # Old snapshots did not record rule counts. Replay once to verify their index.
            scope_inputs: list[Any] = ["rules-count-v1", sorted(cves), sorted(PLATFORMS.items())]
            if server_archives:
                scope_inputs.append(sorted(inventory))
            return sha256(json.dumps(scope_inputs).encode()).hexdigest()

        scope = snapshot_scope(list(targets))
        archive_source: Path | None
        if server_archives:
            archive_source = server_archives[0]
            if archive_source.is_symlink() or not archive_source.is_file():
                raise SnapshotUnavailable("ZIP-снимок Wazuh CTI должен быть обычным файлом.")
            report(3, "snapshot", "Найден ZIP-снимок Wazuh CTI на сервере.", force=True)
        else:
            offset, archive_source = fetch_snapshot(scope)
            if archive_source is None:
                return f"Снимок Wazuh CTI {offset} уже применён к этому набору паспортов."
        try:
            with ZipFile(archive_source) as archive:
                members = [name for name in archive.namelist() if name.endswith(".json")]
                if len(members) != 1:
                    raise ValueError("Снимок должен содержать один JSON-файл.")
                if server_archives:
                    member = SNAPSHOT_MEMBER.fullmatch(members[0])
                    if member is None:
                        raise SnapshotUnavailable("В имени JSON отсутствует номер снимка Wazuh CTI.")
                    offset = int(member[1])
                    if not check_offset(offset, scope):
                        return f"Снимок Wazuh CTI {offset} уже применён к этому набору паспортов."
                report(40, "filter", "Отбор CVE по инвентарю Linux.", force=True)
                member_stream = cast(ZipExtFile, archive.open(members[0], mode="r"))
                with BufferedReader(member_stream, buffer_size=1024 * 1024) as stream:
                    entries, seen, failures = collect_snapshot(
                        stream, targets, inventory, cancel,
                        lambda: report(40 + 19 * stream.tell() // max(1, archive.getinfo(members[0]).file_size),
                                       "filter", "Чтение и отбор CVE из снимка Wazuh CTI."),
                        discover_installed=bool(server_archives and inventory),
                    )
        except OSError as exc:
            raise SnapshotUnavailable("Не удалось прочитать ZIP-снимок Wazuh CTI.") from exc
        except (BadZipFile, ZipDecodeError, EOFError, ValueError, RuntimeError) as exc:
            if not server_archives:
                archive_source.unlink(missing_ok=True)
            raise SnapshotUnavailable("ZIP Wazuh CTI повреждён или имеет неожиданный формат.") from exc
        discovered = [cve for passport_id, _ in entries
                      if (cve := passport_id.removeprefix("wazuh-cti:")) not in targets]
        counts["total"] += len(discovered)
        counts["not_in_snapshot"] = len(targets) - seen
        counts["outside_scope"] = seen - (len(entries) - len(discovered)) - len(failures)
        for start in range(0, len(failures), BATCH_SIZE):
            if cancel.is_set():
                raise SnapshotCancelled
            batch = failures[start : start + BATCH_SIZE]
            record_refresh_failures(operation_id, batch)
            counts["failed"] += len(batch)
        checkpoint.update(offset=offset, scope=scope)
        report(60, "save", f"Отобрано {len(entries)} паспортов для записи правил.", force=True)
        if server_archives:
            counts["created"] = create_passports(discovered)
        for start in range(0, len(entries), BATCH_SIZE):
            if cancel.is_set():
                raise SnapshotCancelled
            batch_entries = [decode_entry(entry) for entry in entries[start : start + BATCH_SIZE]]
            changed = save_snapshot_batch(batch_entries)
            counts["updated"] += changed
            counts["unchanged"] += len(batch_entries) - changed
            processed = start + len(batch_entries)
            report(60 + 39 * processed // len(entries), "save", f"Проверено для записи {processed} из {len(entries)} паспортов.")
        if discovered:
            checkpoint["scope"] = snapshot_scope([*targets, *discovered])
        created_summary = f"создано {counts['created']}, " if server_archives else ""
        return (f"Wazuh CTI: {created_summary}обновлено {counts['updated']}, без изменений {counts['unchanged']}, "
                f"вне охвата {counts['outside_scope']}, нет в снимке {counts['not_in_snapshot']}, ошибок {counts['failed']}.")

    try:
        if cancel.is_set():
            raise SnapshotCancelled
        server_archives = list(SNAPSHOT_INBOX.glob("*.zip"))
        message = apply_snapshot()
        if cancel.is_set():
            raise SnapshotCancelled
        status = "completed_with_errors" if counts["failed"] else "completed"
        progress = 100
    except SnapshotCancelled:
        status = "cancelled"
        message = "Обновление Wazuh CTI остановлено."
    except SnapshotUnavailable as exc:
        if cancel.is_set():
            passport_refresh.update(
                operation_id, status="cancelled", stage="cancelled", percent=progress,
                message="Обновление Wazuh CTI остановлено.", result={"wazuh_cti": counts},
            )
            return
        if not server_archives:
            passport_refresh.update(
                operation_id, status="running", stage="wazuh-cti-fallback", percent=progress,
                message=f"{exc} Переключение на per-CVE.", result={"wazuh_cti": counts, "mode": "per-cve"},
            )
            refresh_per_cve(operation_id, cancel)
            return
        status = "failed"
        message = str(exc)
    except Exception as exc:
        log_event("passport-sync", "wazuh-cti.snapshot.failed", level=logging.ERROR,
                  operation_id=operation_id, error_type=type(exc).__name__)
        status = "failed"
        message = "Не удалось применить bulk-снимок Wazuh CTI."
    passport_refresh.update(
        operation_id, status=status, stage=status, percent=progress, message=message,
        result={"wazuh_cti": counts, "snapshot": checkpoint},
    )
