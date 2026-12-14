import json
from threading import Event
from unittest.mock import MagicMock

import pytest

from app import db
from app.repositories import circl_osv
from app.services import circl_osv as sync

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
        "affected": [{"package": {"name": "example", "ecosystem": release},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2-1"}]}],
                      "versions": ["1-1"], "ecosystem_specific": {"source": "example-src"}}
                     for release in ("Ubuntu:24.04:LTS", "Ubuntu:Pro:24.04:LTS", "Ubuntu:24.04:LTS")],
    }


def response(session):
    reply = session.get.return_value.__enter__.return_value
    reply.status_code = 200
    reply.headers = {"Last-Modified": "Tue, 06 Jan 2026 00:00:00 GMT"}
    reply.iter_lines.return_value = [json.dumps(bulletin())]
    return reply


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
        assert notice["detail"]["affected"] == bulletin()["affected"]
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
