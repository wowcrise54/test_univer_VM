"""Refresh must preserve local evidence and never send a local passport ID to MP VM."""
import asyncio
import csv
from unittest.mock import Mock

import pytest
from fastapi import HTTPException

from app.api import passports


@pytest.fixture
def sources(monkeypatch):
    dependencies = Mock()
    monkeypatch.setattr(passports, "ports", lambda: dependencies)
    monkeypatch.setattr(passports.catalog_repo, "get_vulnerability_passport", Mock(return_value=None))
    monkeypatch.setattr(passports.wazuh_cti, "refresh_passport", Mock(return_value={"raw_detail": {"new": True}}))
    return dependencies


@pytest.mark.parametrize("key", ["circl:CVE-2026-1234", "wazuh-cti:CVE-2026-1234"])
def test_missing_local_id_does_not_fall_back_to_mpvm(sources, key):
    sources.CONTAINER.services.passports.get.return_value = None
    with pytest.raises(HTTPException) as error:
        passports.vulnerability_passport(key)
    assert error.value.status_code == 404
    sources.require_mpvm.assert_not_called()


def test_circl_evidence_remains_local(sources):
    local = {"circl": True, "raw_record": {"source": "circl"}}
    sources.CONTAINER.services.passports.get.return_value = local
    assert passports.vulnerability_passport("native")["raw"] == local["raw_record"]
    passports.catalog_repo.get_vulnerability_passport.return_value = {"raw_detail": local["raw_record"]}
    assert not passports.update_vulnerability_passport("circl:CVE-2026-1234")["updated"]
    sources.require_mpvm.assert_not_called()


def test_wazuh_reads_use_the_catalog_after_refresh(sources):
    key = "wazuh-cti:CVE-2026-1234"
    sources.CONTAINER.services.passports.get.return_value = {"id": key}
    assert passports.vulnerability_passport(key)["raw"] == {"new": True}
    saved = {"raw_detail": {"enriched": True}}
    passports.catalog_repo.get_vulnerability_passport.side_effect = [{"id": key}, saved]
    assert passports.update_vulnerability_passport(key)["passport"] == saved
    assert passports.wazuh_cti.refresh_passport.call_count == 2
    sources.require_mpvm.assert_not_called()


@pytest.mark.parametrize("advisory", ["vendor_advisories", "osv_advisories"])
def test_native_refresh_reloads_attached_advisories(sources, monkeypatch, advisory):
    client = Mock()
    client.get_vulnerability_passport.return_value = {"name": "fresh"}
    sources.require_mpvm.return_value = client, "synthetic"
    local = {advisory: ["source"]}
    sources.CONTAINER.services.passports.get.return_value = local
    passports.catalog_repo.get_vulnerability_passport.return_value = local
    save = Mock(return_value={"name": "fresh"})
    monkeypatch.setattr(passports.details_repo, "upsert_vulnerability_passport_detail", save)
    for endpoint in (passports.vulnerability_passport, passports.update_vulnerability_passport):
        assert endpoint("native")["passport"][advisory] == ["source"]
    assert save.call_count == 2


def test_error_export_checks_source_and_escapes_spreadsheet_formulas(monkeypatch):
    job = Mock(return_value={"request": {"source": "other"}})
    monkeypatch.setattr(passports.passport_refresh, "get", job)
    with pytest.raises(HTTPException) as error:
        passports.export_wazuh_refresh_errors("other")
    assert error.value.status_code == 404
    job.return_value = {"request": {"source": "wazuh-cti"}}
    monkeypatch.setattr(passports, "iter_refresh_failures", lambda _: [
        {"passport_id": "wazuh-cti:CVE-2026-1234", "status_code": 503, "attempts": 2, "reason": " =1+1"},
    ])

    async def read():
        return [line async for line in passports.export_wazuh_refresh_errors("job").body_iterator]

    assert list(csv.reader(asyncio.run(read())))[1] == ["CVE-2026-1234", "503", "2", "' =1+1"]
