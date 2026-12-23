"""Evidence, ambiguity and preview parity on a real PostgreSQL database."""
import json

import pytest

from app import db
from app.repositories.asset_cards.passport_preview import preview_batches

pytestmark = pytest.mark.integration
CVE = "CVE-2026-12345"


def passport(conn, pid, package, external=None, *, cve=CVE, title=None, detail=None, date="2026-01-01"):
    conn.execute("""
        INSERT INTO vulnerability_passports
            (internal_id, external_id, name, package_id, package_version, issue_time,
             cves_json, raw_detail_json, first_seen, last_seen)
        VALUES (%s,%s,%s,%s,'2026.11.26.9',%s,%s,%s,'1','1')
    """, (pid, external, title or pid, package, date, json.dumps([cve] if cve else []), json.dumps(detail or {})))


def finding(conn, product, *, asset="a", os="Windows 10", source="software", vid=None, cve=CVE,
            name=None, group=None, doc=None):
    conn.execute("""
        INSERT INTO asset_cards(asset_id,os_name,first_seen,last_seen)
        VALUES (%s,%s,'1','1') ON CONFLICT DO NOTHING
    """, (asset, os))
    group_id = conn.execute("""
        INSERT INTO asset_card_vulnerability_groups
            (asset_id,source_type,collection_type,collection_id,group_order,updated_at,name,group_json)
        VALUES (%s,%s,'test',gen_random_uuid()::text,0,'1',%s,%s) RETURNING id
    """, (asset, source, product, json.dumps(group or {}))).fetchone()["id"]
    return conn.execute("""
        INSERT INTO asset_card_vulnerabilities
            (asset_id,group_id,vulnerability_id,cve_name,name,vulnerability_json,updated_at)
        VALUES (%s,%s,%s,%s,%s,%s,'1') RETURNING id
    """, (asset, group_id, vid, cve, name, json.dumps(doc or {}))).fetchone()["id"]


def preview(limit=3):
    return {row["finding_id"]: row for batch in preview_batches(limit) for row in batch}


def test_read_only_plan_rejects_cross_product_and_matches_committed_ranking(test_db):
    with db.connect() as conn:
        passport(conn, "edge", "vm.microsoft.edgechromium", date="2027")
        passport(conn, "chrome", "vm.google.google_chrome", detail={
            "links": [{"uri": "https://ubuntu.com/security/advisory"}],
            "howToFix": "Уязвимость устранена, если версия Google Chrome больше или равна 152.0.10.1.",
        })
        passport(conn, "linux", "vm.redsoft", date="2028")
        passport(conn, "cti", "vm.other", date="2029")
        passport(conn, "circl:chrome", "vm.google.google_chrome")
        passport(conn, "wazuh-cti:chrome", "vm.google.google_chrome")
        chrome = finding(conn, "Google Chrome 152.0.9.9")
        patched = finding(conn, "Google Chrome 152.0.10.1")
        unknown = finding(conn, "Unknown vendor 1.0")
        edge = finding(conn, "Microsoft Edge (Chromium) 109.0")
        conn.execute("""
            INSERT INTO asset_card_vulnerability_passports
                (asset_vulnerability_id, passport_internal_id, match_method, linked_at)
            VALUES (%s,'edge','cve_generic','original')
        """, (chrome,))
    plan = preview()
    assert plan[chrome]["action"] == "replace"
    assert plan[chrome]["proposed"] == "chrome"
    assert plan[chrome]["version_status"] == "confirmed"
    assert plan[chrome]["match_confidence"] == "high"
    assert plan[patched]["reason"] == "version_conflict"
    assert plan[unknown]["action"] == "unmatched"
    assert plan[edge]["proposed"] == "edge"
    with db.connect() as conn:
        assert conn.execute("SELECT passport_internal_id,linked_at FROM asset_card_vulnerability_passports").fetchall() == [
            {"passport_internal_id": "edge", "linked_at": "original"}
        ]
        assert db.reconcile_asset_card_vulnerability_passport_links(conn, None, "2") == 2
        links = conn.execute("SELECT * FROM asset_card_vulnerability_passports").fetchall()
        for link in links:
            planned = plan[link["asset_vulnerability_id"]]
            assert planned["proposed"] == link["passport_internal_id"]
            for field in ("match_method", "match_confidence", "version_status"):
                assert planned[field] == link[field]
    assert {r["action"] for r in preview().values()} == {"keep", "unmatched"}


def test_docker_kb_beats_ambiguous_platform_and_never_uses_host_os(test_db):
    with db.connect() as conn:
        passport(conn, "deb", "vm.debian_project", "Debian_Project." + CVE,
                 detail={"links": ["https://ubuntu.com/", "https://github.com/facelessuser/"]})
        passport(conn, "alt", "vm.alt_linux", "ALT_Linux." + CVE)
        passport(conn, "variant", "vm.debian_project.debian", "Debian_Project.Debian." + CVE)
        passport(conn, "win", "vm.microsoft", "Microsoft.Windows." + CVE)
        os = {"image_os_name": "Debian", "image_os_version": "12"}
        by_key = finding(conn, "image", source="docker", group=os, doc={"vulnerability_kb": "Debian_Project." + CVE})
        wrong = finding(conn, "image", source="docker", group=os, doc={"vulnerability_kb": "ALT_Linux." + CVE})
        ambiguous = finding(conn, "image", source="docker", group=os)
        no_os = finding(conn, "image", source="docker")
        assert conn.execute("""
            SELECT os_family FROM vulnerability_passport_os_family WHERE passport_internal_id='deb'
        """).fetchone()["os_family"] == "debian"
    plan = preview()
    assert (plan[by_key]["proposed"], plan[by_key]["reason"]) == ("deb", "docker_kb")
    assert plan[wrong]["proposed"] is None
    assert plan[ambiguous]["reason"] == "ambiguous"
    assert plan[no_os]["proposed"] is None


def test_non_cve_keys_and_inference_preserve_raw_evidence(test_db):
    with db.connect() as conn:
        passport(conn, "zip", "vm.igor_pavlov.7-zip", "Igor_Pavlov.7-Zip.BDU_2025-01793", cve=None)
        passport(conn, "other", "vm.other", "Other.BDU_2025-01793", cve=None)
        passport(conn, "eol", "vm.eoleos", "EolEos.OpenSSL-EoS", cve=None)
        passport(conn, "vpn", "vm.infotecs.vipnet_client", "InfoTeCS.ViPNet_Client.PT-2026-19",
                 title="Уязвимость в ViPNet Client", cve=None)
        passport(conn, "chrome", "vm.google.google_chrome")
        bdu = finding(conn, "7-Zip 9.20", name="Уязвимость BDU:2025-01793", cve=None)
        eol = finding(conn, "OpenSSL 1.0.2g", name="Неподдерживаемая версия", cve=None)
        vpn = finding(conn, "ViPNet Client 4.5", name="Уязвимость в ViPNet Client", cve=None)
        gap = finding(conn, "Google Chrome 100.1", cve=None, vid="old")
        finding(conn, "Google Chrome 100.2", asset="b", vid="old")
        different = finding(conn, "OpenSSL 1.2", cve=None, vid="old")
    plan = preview(1)
    assert plan[bdu]["reason"] == "bdu_product" and plan[bdu]["proposed"] == "zip"
    assert plan[eol]["reason"] == "eol_product" and plan[eol]["proposed"] == "eol"
    assert plan[vpn]["reason"] == "title_product" and plan[vpn]["proposed"] == "vpn"
    assert plan[gap]["reason"] == "inferred_cve_product" and plan[gap]["proposed"] == "chrome"
    assert plan[different]["proposed"] is None
    with db.connect() as conn:
        db.reconcile_asset_card_vulnerability_passport_links(conn, None, "now")
        assert conn.execute("SELECT cve_name FROM asset_card_vulnerabilities WHERE id=%s", (gap,)).fetchone()["cve_name"] is None
        assert conn.execute(
            "SELECT inferred_cve FROM asset_card_vulnerability_passports WHERE asset_vulnerability_id=%s", (gap,)
        ).fetchone()["inferred_cve"] == CVE
        finding(conn, "Google Chrome 100.1", asset="c", vid="old", cve="CVE-2026-9999")
    assert preview()[gap]["proposed"] is None


def test_version_intervals_do_not_use_the_catalog_package_version(test_db):
    with db.connect() as conn:
        passport(conn, "ssl", "vm.openssl_project.openssl", detail={
            "howToFix": "Уязвимы версии OpenSSL: с 1.0.2 по 1.0.2zg (исключая 1.0.2zg)\nс 3.0.0 по 3.0.8 (исключая 3.0.8).",
        })
        passport(conn, "zip", "vm.igor_pavlov.7-zip", detail={
            "affectedVersions": [{"versionStartIncluding": "9.20", "versionEndIncluding": "15.05"}],
        })
        yes = [finding(conn, v) for v in ("OpenSSL 1.0.2z", "OpenSSL 3.0.7", "7-Zip 9.20", "7-Zip 15.05")]
        no = [finding(conn, v) for v in ("OpenSSL 1.0.2zg", "OpenSSL 2.0.1", "OpenSSL 3.0.8", "7-Zip 15.6")]
    plan = preview()
    assert all(plan[key]["version_status"] == "confirmed" for key in yes)
    assert all(plan[key]["reason"] == "version_conflict" for key in no)


def test_review_does_not_replace_without_opt_in_or_delete_unresolved_links(test_db):
    from app.persistence import locks
    from app.repositories.asset_cards.passport_links import review_existing_links

    with db.connect() as conn:
        passport(conn, "red", "vm.redsoft")
        passport(conn, "ssl", "vm.openssl_project.openssl")
        first = finding(conn, "OpenSSL 1.0.2u")
        second = finding(conn, "Google Chrome 109")
        conn.execute("""
            INSERT INTO asset_card_vulnerability_passports
                (asset_vulnerability_id, passport_internal_id, match_method, linked_at)
            VALUES (%s,'red','cve_generic','old'), (%s,'red','cve_generic','old')
        """, (first, second))
    stats = review_existing_links(0)
    assert stats == {"after_id": second, "checked": 2, "replace": 1, "review": 1, "updated": 0, "skipped": 0}
    with db.connect() as conn:
        locks._lock_vulnerability_passport_writes(conn)
        assert review_existing_links(0) is None
        assert review_existing_links(0, replace=True) is None
    with db.connect() as conn:
        assert conn.execute("SELECT count(*) n FROM asset_card_vulnerability_passports WHERE linked_at='old'").fetchone()["n"] == 2
        conn.execute("SELECT FROM asset_cards WHERE asset_id='a' FOR UPDATE")
        assert review_existing_links(0, replace=True)["skipped"] == 2
    assert review_existing_links(0, replace=True, limit=1)["updated"] == 1
    assert review_existing_links(0, replace=True)["updated"] == 0
    assert review_existing_links(second)["checked"] == 0
    with db.connect() as conn:
        links = conn.execute("SELECT * FROM asset_card_vulnerability_passports ORDER BY asset_vulnerability_id").fetchall()
    assert links[0]["passport_internal_id"] == "ssl"
    assert links[0]["match_confidence"] == "medium"
    assert links[1]["passport_internal_id"] == "red" and links[1]["linked_at"] == "old"


def test_release_specific_bulletin_beats_generic_but_wrong_release_is_excluded(test_db):
    with db.connect() as conn:
        passport(conn, "deb", "vm.debian_project", "Debian_Project." + CVE)
        passport(conn, "deb12", "vm.debian_project.debian", "Debian_Project.Debian." + CVE,
                 detail={"howToFix": "Ядро Linux для Debian 12 Bookworm"})
        passport(conn, "excel", "vm.microsoft", "Microsoft.Microsoft_Excel." + CVE,
                 detail={"howToFix": "Microsoft Excel: 2016 - KB5002903"})
        passport(conn, "suite", "vm.microsoft.office", "Microsoft.Office." + CVE,
                 detail={"howToFix": "Microsoft Office 2021: Retail - 16.0.123"})
        d12 = finding(conn, "linux-image-6.1", asset="12", os="Debian 12.14")
        d11 = finding(conn, "linux-image-5.0", asset="11", os="Debian 11.2")
        x16 = finding(conn, "Microsoft Excel 2016")
        x21 = finding(conn, "Microsoft Excel 2021")
        c21 = finding(conn, "Microsoft Office Click-to-Run 2021")
    plan = preview()
    assert [plan[i]["proposed"] for i in (d12, d11, x16, x21, c21)] == ["deb12", "deb", "excel", "suite", "suite"]
    assert plan[d12]["version_status"] == "release"


def test_multiple_version_branches_and_vendor_conflict(test_db):
    with db.connect() as conn:
        passport(conn, "mdb", "vm.mongodb.mongodb", detail={
            "howToFix": "Уязвимы версии MongoDB: меньше 7.0.35 (исключая 7.0.35) с 8.0.0 по 8.0.24 (исключая 8.0.24)",
        })
        passport(conn, "ssl", "vm.openssl_project.openssl", detail={
            "howToFix": "Уязвимы версии OpenSSL: меньше или равно 1.0.2z",
        })
        old = finding(conn, "MongoDB 3.6.14")
        later = finding(conn, "MongoDB 8.0.9")
        fixed = finding(conn, "MongoDB 7.0.35")
        last = finding(conn, "OpenSSL 1.0.2z")
        wrong = finding(conn, "OpenSSL 1.0.2z", doc={"vendor": "Unrelated"})
    plan = preview()
    assert all(plan[key]["version_status"] == "confirmed" for key in (old, later, last))
    assert plan[fixed]["reason"] == "version_conflict"
    assert plan[wrong]["reason"] == "incompatible"


def test_non_cve_catalog_changes_refresh_their_findings(test_db):
    with db.connect() as conn:
        passport(conn, "zip", "vm.igor_pavlov.7-zip", "Igor_Pavlov.7-Zip.BDU_2025-01793", cve=None)
        passport(conn, "eol", "vm.eoleos", "EolEos.OpenSSL-EoS", cve=None)
        passport(conn, "kb", "vm.debian_project", "Debian_Project.1", cve=None)
        finding(conn, "7-Zip 9.20", name="Уязвимость BDU:2025-01793", cve=None)
        finding(conn, "OpenSSL 1.1.1-beta5", name="Неподдерживаемая версия", cve=None)
        finding(conn, "image", source="docker", group={"image_os_name": "Debian"},
                doc={"vulnerability_kb": "Debian_Project.1"}, cve=None)
        for key in ("zip", "eol", "kb"):
            assert db.reconcile_asset_card_vulnerability_passport_links(conn, [key], "1") == 1
    assert all(row["action"] == "keep" for row in preview().values())


def test_generic_bulletin_does_not_override_product_version_and_feed_noise(test_db):
    with db.connect() as conn:
        passport(conn, "ssl", "vm.openssl_project.openssl", detail={"fixedVersion": "1.1.1s"})
        passport(conn, "general", "vm.webengine.part2", detail={"description": "Уязвимость в OpenSSL"})
        passport(conn, "edge", "vm.microsoft.edgechromium")
        passport(conn, "arbitrary", "vm.acme.widget", detail={"affectedVersions": ["1.0", "2.0"]})
        passport(conn, "retired", "vm.eoleos", "EolEos.Acme-Widget-EoS", cve=None)
        passport(conn, "unrelated", None, title="Advisory", detail={"url": "https://github.com/facelessuser/"})
        wrong = finding(conn, "Google Chrome 120.0", vid="edge")
        beta = finding(conn, "OpenSSL 1.1.1-beta5")
        patched = finding(conn, "OpenSSL 1.1.1s")
        affected = finding(conn, "Acme Widget 2.0", doc={"vendor": "Acme Inc."})
        not_affected = finding(conn, "Acme Widget 2.1")
        retired = finding(conn, "Acme Widget 1.0", name="End of support", cve=None)
        assert conn.execute("""
            SELECT os_family FROM vulnerability_passport_os_family WHERE passport_internal_id='unrelated'
        """).fetchone()["os_family"] is None
    plan = preview()
    assert plan[wrong]["reason"] == "incompatible"
    assert plan[beta]["reason"] == "version_unverified"
    assert plan[patched]["reason"] == "version_conflict"
    assert plan[affected]["proposed"] == "arbitrary"
    assert plan[not_affected]["reason"] == "version_conflict"
    assert plan[retired]["proposed"] == "retired"


def test_preview_is_read_only_for_every_page_and_rejects_bad_limits(test_db, monkeypatch):
    from app.repositories.asset_cards import passport_preview

    original = passport_preview.preview_batch
    modes = []

    def observe(conn, after_id, limit):
        modes.append(conn.execute("SHOW transaction_read_only").fetchone()["transaction_read_only"])
        return original(conn, after_id, limit)

    monkeypatch.setattr(passport_preview, "preview_batch", observe)
    with db.connect() as conn:
        finding(conn, "One")
        finding(conn, "Two")
    assert len(preview(1)) == 2
    assert modes == ["on", "on", "on"]
    with pytest.raises(ValueError):
        preview(0)


def test_exclusion_beats_positive_interval_and_ambiguous_vendors_are_not_guessed(test_db):
    with db.connect() as conn:
        passport(conn, "one", "vm.acme.widget", detail={"affectedVersions": [
            {"versionStartIncluding": "1.0", "versionEndExcluding": "3.0"},
            {"version": "2.0", "status": "unaffected"},
        ]})
        passport(conn, "two", "vm.example.widget", detail={"affectedVersions": ["1.0"]}, date="2030")
        ambiguous = finding(conn, "Widget 1.0")
        excluded = finding(conn, "Widget 2.0", doc={"manufacturer": "Acme"})
        specific = finding(conn, "Widget 1.0", doc={"vendor": "Acme LLC"})
        finding(conn, "Widget 1.0", vid="V")
        gap = finding(conn, "Widget 1.0", vid="V", cve=None)
    plan = preview()
    assert plan[ambiguous]["reason"] == "ambiguous"
    assert plan[excluded]["reason"] == "version_conflict"
    assert plan[specific]["proposed"] == "one"
    assert plan[gap]["proposed"] is None


def test_large_catalog_change_rechecks_every_asset_in_bounded_batches(test_db, monkeypatch):
    from app.repositories.asset_cards import passport_links

    monkeypatch.setattr(passport_links, "_RECONCILE_TARGETED_MAX_PASSPORTS", 1)
    monkeypatch.setattr(passport_links, "_RECONCILE_FULL_CHUNK_FINDINGS", 1)
    progress = []
    with db.connect() as conn:
        passport(conn, "chrome", "vm.google.google_chrome")
        for asset in ("a", "b", "c"):
            finding(conn, "Chrome 109", asset=asset)
        assert db.reconcile_asset_card_vulnerability_passport_links(
            conn, ["other", "unrelated"], "now", progress=lambda n, total: progress.append((n, total)),
        ) == 3
    assert progress == [(1, 3), (2, 3), (3, 3)]
    assert all(row["action"] == "keep" for row in preview().values())
