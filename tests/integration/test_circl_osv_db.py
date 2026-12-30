import json
from datetime import UTC, datetime
from threading import Event
from unittest.mock import MagicMock

import pytest

from app import db
from app.repositories import circl_osv
from app.services import circl_osv as sync
from app.services import circl_sync, wazuh_asset_match
from app.services.wazuh_asset_scheduler import reconcile_due_assets

pytestmark = pytest.mark.integration


@pytest.mark.parametrize("source", ["debian_tracker", *sync.CSAF_SOURCES])
def test_vendor_bulletins_are_separate_from_osv(test_db, source):
    session = MagicMock()
    reply = response(session)
    reply.headers = {}
    cve = "CVE-2099-1111"
    stamp = "2026-01-03T00:00:00Z"
    if source == "debian_tracker":
        entry = {"id": "DEBIAN-" + cve, "modified": stamp, "issue": cve, "packages": {
            "example": {"releases": {"bookworm": {}, "sid": {}}},
            "another": {"releases": {"sid": {}}},
        }}
    else:
        entry = {"document": {"title": "Notice", "publisher": {"name": "Vendor"}, "tracking": {
            "id": "NOTICE-2099:1", "current_release_date": stamp, "status": "final",
        }}, "vulnerabilities": [{"cve": cve}, {"cve": cve}, {"cve": "CVE-2099-2222"}]}
    reply.iter_lines.return_value = [json.dumps(entry)]
    db.upsert_vulnerability_passports([{"internal_id": "original", "name": "Original", "cves": [cve]}])
    sync.sync_source(session, source, Event())
    passport = db.get_vulnerability_passport("original")
    assert passport["osv_advisories"] == []
    notice, = passport["vendor_advisories"]
    assert notice["source"] == source and notice["cves"] == [cve]
    if source == "debian_tracker":
        assert notice["detail"]["releases"] == [{"name": "bookworm", "packages": 1}, {"name": "sid", "packages": 2}]
        assert sync.normalize(source, dict(entry, issue="TEMP-0000"))[3] == []
    else:
        assert notice["detail"]["publisher"] == "Vendor"
        entry["document"]["tracking"]["status"] = "draft"
        assert sync.normalize(source, entry)[3] == []


def bulletin():
    return {
        "id": "USN-99999-1", "summary": "Example notice", "modified": "2026-01-03T00:00:00Z",
        "upstream": ["UBUNTU-CVE-2099-1111", "CVE-2099-1111"], "related": ["CVE-2099-2222"],
        "affected": [{"package": {"name": "example", "ecosystem": release}}
                     for release in ("Ubuntu:24.04:LTS", "Ubuntu:Pro:24.04:LTS", "Ubuntu:24.04:LTS")],
    }


def response(session):
    reply = session.get.return_value.__enter__.return_value
    reply.status_code = 200
    reply.headers = {"Last-Modified": "Tue, 06 Jan 2026 00:00:00 GMT"}
    reply.iter_lines.return_value = [json.dumps(bulletin())]
    return reply


def test_osv_binary_rules_replay_and_withdrawal(test_db, monkeypatch):
    events = []
    monkeypatch.setattr("app.repositories.asset_cards.wazuh_match.log_event",
                        lambda channel, event, **fields: events.append((event, fields)))
    session = MagicMock()
    reply = response(session)
    reply.headers = {}
    notice = bulletin()
    notice["affected"] = [{
        "package": {"name": "source-example", "ecosystem": "Ubuntu:24.04:LTS"},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1:1"}, {"fixed": "1:2"}]}],
        "ecosystem_specific": {"binaries": [
            {"binary_name": name, "binary_version": "1:2"} for name in
            ("example", "linux-tools-common", "linux-libc-dev", "linux-perf", "linux-image-6.8.0-1-generic")
        ]},
    }]
    reply.iter_lines.return_value = [json.dumps(notice)]
    with db.connect() as conn:
        circl_sync.save_records(conn, [("CVE-2099-1111", datetime.now(UTC), {"state": "PUBLISHED"})], Event())
    inventory = dict(os_name="Ubuntu", os_version="24.04", complete=True, last_seen="test",
                     packages=[("example", v, "amd64") for v in ("1:1", "1:2", "1:1+ppa1", "1:1.pgdg24")])

    def assess(**kwargs):
        with db.connect() as conn:
            return wazuh_asset_match._assess_asset(conn, "test", source="circl", inventory={**inventory, **kwargs})

    sync.sync_source(session, "osv_ubuntu", Event())
    result = assess()
    event, fields = events[0]
    assert event == "circl.osv_rules" and fields["source"] == "osv_ubuntu"
    assert fields["packages"] > 0 and fields["rows"] > 0 and fields["duration_ms"] >= 0
    assert result["evaluated_packages"] == 2
    match, = result["matches"]
    assert match["version"] == "1:1" and match["osv_advisories"] == [notice["id"]]
    assert assess(complete=False)["evaluated_packages"] == 0
    assert assess(os_version="22.04")["evaluated_packages"] == 0
    kernel = assess(packages=[(n, "1:1", "amd64") for n in
                              ("linux-tools-common", "linux-libc-dev", "linux-perf", "linux-image-6.8.0-1-generic")])
    assert [m["package"] for m in kernel["matches"]] == ["linux-image-6.8.0-1-generic"]
    for modified, withdrawn, expected in [
        ("2026-01-03", False, 2), ("2026-01-04", True, 0), ("2026-01-03", False, 0),
    ]:
        with db.connect() as conn:
            conn.execute("UPDATE circl_osv_state SET synced_at=now()-interval '3 hours'")
        reply.json.return_value = [dict(notice, modified=modified + "T00:00:00Z", withdrawn=withdrawn or None)]
        sync.sync_source(session, "osv_ubuntu", Event())
        assert assess()["evaluated_packages"] == expected


def test_osv_background_assessment_refreshes_on_rejection_and_withdrawal(test_db):
    session = MagicMock()
    reply = response(session)
    reply.headers = {}
    item = {"package": {"name": "example", "ecosystem": "Ubuntu:24.04:LTS"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2"}]}]}
    notice = dict(bulletin(), affected=[item])
    reply.iter_lines.return_value = [json.dumps(notice)]
    asset = "osv-assessment"
    db.upsert_asset_card({
        "asset_id": asset,
        "root": {"objectId": asset, "data": {"osName": "Ubuntu", "osVersion": "24.04"}},
        "collections": [{
            "name": "packages", "path": "packages", "parent_object_id": asset,
            "count": 1, "fetched_count": 1, "truncated": False,
            "items": [{"type": "OperatingSystem.UNIX.Linux.Debian.UbuntuPackage",
                       "data": {"name": "example", "version": "1.5"}}],
        }],
    })

    def save(state):
        with db.connect() as conn:
            circl_sync.save_records(conn, [("CVE-2099-1111", datetime.now(UTC), {"state": state})], Event())

    def saved():
        return wazuh_asset_match.load_asset_assessment(asset, source="circl")

    save("PUBLISHED")
    reconcile_due_assets(Event())
    assert saved()["evaluated_packages"] == 0
    sync.sync_source(session, "osv_ubuntu", Event())
    assert saved()["pending"]
    reconcile_due_assets(Event())
    assert len(saved()["matches"]) == 1
    save("REJECTED")
    assert saved()["pending"]
    reconcile_due_assets(Event())
    assert not saved()["matches"]
    save("PUBLISHED")
    reconcile_due_assets(Event())
    assert len(saved()["matches"]) == 1
    with db.connect() as conn:
        conn.execute("UPDATE circl_osv_state SET synced_at=now()-interval '3 hours'")
    reply.json.return_value = [dict(notice, withdrawn="2026-01-04T00:00:00Z", modified="2026-01-04T00:00:00Z")]
    sync.sync_source(session, "osv_ubuntu", Event())
    assert saved()["pending"]
    reconcile_due_assets(Event())
    assert not saved()["matches"]


def test_osv_enriches_existing_passports_without_duplicating_or_replacing(test_db):
    session = MagicMock()
    reply = response(session)
    db.upsert_vulnerability_passports([
        {"internal_id": pid, "name": "Original", "cves": ["CVE-2099-1111"]}
        for pid in ("mpvm-test", "circl:CVE-2099-1111", "wazuh-cti:CVE-2099-1111")
    ] + [{"internal_id": "unrelated", "cves": ["CVE-2099-2222"]}])
    sync.sync_source(session, "osv_ubuntu", Event())
    sync.sync_source(session, "osv_ubuntu", Event())
    for pid in ("mpvm-test", "circl:CVE-2099-1111", "wazuh-cti:CVE-2099-1111"):
        row = db.get_vulnerability_passport(pid)
        assert row["name"] == "Original"
        notice, = row["osv_advisories"]
        assert notice["cves"] == ["CVE-2099-1111"]
        assert notice["detail"]["releases"] == [
            {"name": "Ubuntu:24.04:LTS", "packages": 1}, {"name": "Ubuntu:Pro:24.04:LTS", "packages": 1},
        ]
    assert not db.get_vulnerability_passport("unrelated")["osv_advisories"]
    with db.connect() as conn:
        before = circl_osv.statuses(conn)
        assert before[0]["records"] == 1
        assert conn.execute("SELECT count(*) n FROM vulnerability_passports").fetchone()["n"] == 4
    reply.iter_lines.return_value = [b"invalid"]
    with pytest.raises(ValueError):
        sync.sync_source(session, "osv_ubuntu", Event())
    with db.connect() as conn:
        assert circl_osv.statuses(conn) == before


def test_osv_update_withdrawal_and_cancel(test_db):
    session = MagicMock()
    reply = response(session)
    reply.headers = {}
    sync.sync_source(session, "osv_ubuntu", Event())
    with db.connect() as conn:
        conn.execute("UPDATE circl_osv_state SET synced_at=now()-interval '3 hours'")
    reply.json.return_value = [dict(bulletin(), withdrawn="2026-01-04T00:00:00Z", modified="2026-01-04T00:00:00Z")]
    stop = Event()
    stop.set()
    with pytest.raises(sync.Cancelled):
        sync.sync_source(session, "osv_ubuntu", stop)
    with db.connect() as conn:
        assert circl_osv.statuses(conn)[0]["linked_records"] == 1
    sync.sync_source(session, "osv_ubuntu", Event())
    assert session.get.call_args.kwargs["params"]["source"] == "osv_ubuntu"
    with db.connect() as conn:
        assert circl_osv.statuses(conn)[0]["linked_records"] == 0


def test_csaf_delta_reads_next_page_after_ten_documents(test_db):
    session = MagicMock()
    reply = response(session)
    reply.headers = {}

    def document(index):
        return {"document": {"tracking": {
            "id": f"NOTICE-{index}", "current_release_date": "2026-01-03T00:00:00Z", "status": "final",
        }}}

    reply.iter_lines.return_value = [json.dumps(document(0))]
    sync.sync_source(session, "csaf_microsoft", Event())
    with db.connect() as conn:
        conn.execute("UPDATE circl_osv_state SET synced_at=now()-interval '3 hours'")
    reply.json.side_effect = [[document(i) for i in range(10)], [document(10)]]
    sync.sync_source(session, "csaf_microsoft", Event())
    assert session.get.call_args.kwargs["params"]["page"] == 2
    with db.connect() as conn:
        assert circl_osv.statuses(conn)[0]["records"] == 11


def test_redhat_uses_conditional_dump_without_advancing_on_304(test_db):
    session = MagicMock()
    reply = response(session)
    reply.iter_lines.return_value = [json.dumps({"document": {"tracking": {
        "id": "RHSA-2099:01", "current_release_date": "2026-01-03T00:00:00Z", "status": "final",
    }}})]
    sync.sync_source(session, "csaf_redhat", Event())
    with db.connect() as conn:
        before = circl_osv.statuses(conn)
    reply.status_code = 304
    sync.sync_source(session, "csaf_redhat", Event())
    assert session.get.call_args.kwargs["headers"]["If-Modified-Since"] == reply.headers["Last-Modified"]
    with db.connect() as conn:
        assert circl_osv.statuses(conn) == before


def test_rate_limit_retry_and_cancellation_preserve_source_state(test_db):
    session = MagicMock()
    reply = response(session)
    reply.headers = {}
    sync.sync_source(session, "osv_ubuntu", Event())
    with db.connect() as conn:
        conn.execute("UPDATE circl_osv_state SET synced_at=now()-interval '3 hours'")
        before = circl_osv.statuses(conn)
    reply.status_code = 429
    reply.headers = {"Retry-After": "42"}
    stop = MagicMock()
    stop.is_set.return_value = False
    stop.wait.return_value = True
    with pytest.raises(sync.Cancelled):
        sync.sync_source(session, "osv_ubuntu", stop)
    stop.wait.assert_called_once_with(42)
    with db.connect() as conn:
        assert circl_osv.statuses(conn) == before
    ok = MagicMock(status_code=200)
    ok.json.return_value = []
    session.get.return_value.__enter__.side_effect = [reply, ok]
    stop.wait.return_value = False
    sync.sync_source(session, "osv_ubuntu", stop)
    assert session.get.call_args_list[-1] == session.get.call_args_list[-2]
    with db.connect() as conn:
        assert circl_osv.statuses(conn)[0]["synced_at"] > before[0]["synced_at"]
