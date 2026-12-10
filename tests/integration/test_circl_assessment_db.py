from threading import Event

import pytest
import requests
from psycopg.types.json import Jsonb

from app import db
from app.api.asset_cards import local_asset_circl_matches
from app.services import circl_sync
from app.services.wazuh_asset_scheduler import reconcile_due_assets

pytestmark = pytest.mark.integration


def test_reindex_saved_accountsservice_rule_and_assess_dpkg_versions(test_db, monkeypatch):
    cve = "CVE-2026-61897"
    detail = {
        "state": "PUBLISHED",
        "affected": [{
            "vendor": "Canonical",
            "packageName": "accountsservice",
            "platforms": ["Ubuntu 24.04 LTS"],
            "defaultStatus": "unaffected",
            "versions": [{
                "version": "23.13.9-2ubuntu6",
                "lessThan": "23.13.9-8ubuntu7",
                "status": "affected",
                "versionType": "dpkg",
            }],
        }],
    }
    with db.connect() as conn:
        conn.execute(
            """
            INSERT INTO circl_sync_state (source, snapshot_at, passport_cursor)
            VALUES ('cvelistv5', now(), NULL)
            """,
        )
        conn.execute(
            "INSERT INTO circl_vulnerabilities (cve, source_updated_at, detail) VALUES (%s, now(), %s)",
            (cve, Jsonb(detail)),
        )

    def reject_network(*args, **kwargs):
        pytest.fail("Reindexing the saved catalog must not need CIRCL HTTP")

    monkeypatch.setattr(circl_sync, "import_updates", lambda *args: None)
    with requests.Session() as session:
        monkeypatch.setattr(session, "get", reject_network)
        circl_sync.synchronize(session, Event())

    with db.connect() as conn:
        state = conn.execute("SELECT rule_cursor FROM circl_sync_state WHERE source = 'cvelistv5'").fetchone()
        assert state["rule_cursor"] is None

    asset_id = "circl-accountsservice-test"
    db.upsert_asset_card({
        "asset_id": asset_id,
        "root": {"objectId": asset_id, "data": {"osName": "Ubuntu", "osVersion": "24.04.5"}},
        "collections": [{
            "name": "packages", "path": "packages", "parent_object_id": asset_id,
            "count": 2, "fetched_count": 2, "truncated": False,
            "items": [
                {"type": "OperatingSystem.UNIX.Linux.Debian.UbuntuPackage",
                 "data": {"name": "accountsservice", "version": version}}
                for version in ("23.13.9-2ubuntu6", "23.13.9-8ubuntu7")
            ],
        }],
    })
    reconcile_due_assets(Event())

    result = local_asset_circl_matches(asset_id)
    assert result["inventory_complete"]
    assert not result["pending"]
    assert result["evaluated_packages"] == 2
    assert result["unknown_assessments"] == 0
    assert [(match["passport_id"], match["package"], match["version"]) for match in result["matches"]] == [
        (f"circl:{cve}", "accountsservice", "23.13.9-2ubuntu6"),
    ]
