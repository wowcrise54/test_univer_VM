"""Verify the CSV import transaction across COPY batches."""

import psycopg
import pytest

from app import db
from app.repositories.assets import list_asset_findings
from app.repositories.imports.csv_import import import_csv_text

pytestmark = pytest.mark.integration

HEADER = "AssetId,IP,Fqdn,SoftName,SoftVersion,CVE,Severity\n"


def test_bulk_import_merges_identities_and_replaces_findings(test_db):
    rows = ["a,192.0.2.1,,package,1,CVE-2026-1000,high"] * 5000
    rows.extend(["a,,example.invalid,,,CVE-2026-1001,low", ",,,invalid,1,,high"])
    result = import_csv_text(HEADER + "\n".join(rows), source="test")
    assert (result["row_count"], result["asset_count"], result["finding_count"]) == (5002, 1, 5001)
    with db.connect() as conn:
        asset = conn.execute("SELECT ip_address,fqdn FROM assets WHERE asset_key='a'").fetchone()
        assert asset == {"ip_address": "192.0.2.1", "fqdn": "example.invalid"}
        counts = conn.execute(
            "SELECT count(*) AS n,count(software_id) AS software,count(DISTINCT software_id) AS packages "
            "FROM vulnerability_findings"
        ).fetchone()
        assert counts == {"n": 5001, "software": 5000, "packages": 1}
    page = list_asset_findings(q="package", limit=1)
    assert page["total"] == 5000 and len(page["rows"]) == 1
    assert "match_count" not in page["rows"][0]
    assert list_asset_findings(q="example.invalid", offset=5001)["total"] == 5001
    assert list_asset_findings(severity="low")["total"] == 1
    import_csv_text(HEADER + rows[-2], source="test")
    with db.connect() as conn:
        assert conn.execute("SELECT cve FROM vulnerability_findings").fetchall() == [{"cve": "CVE-2026-1001"}]


def test_invalid_copy_rolls_back_replacement(test_db):
    item = "b,192.0.2.2,,package,2,CVE-2026-1002,high"
    import_csv_text(HEADER + item, source="test")
    with pytest.raises(psycopg.Error):
        import_csv_text(HEADER + item.replace("high", "bad\x00value"), source="test")
    with db.connect() as conn:
        assert conn.execute("SELECT severity FROM vulnerability_findings").fetchall() == [{"severity": "high"}]
