from dataclasses import replace
from datetime import UTC, date, datetime
from io import BytesIO

from openpyxl import load_workbook
from pypdf import PdfReader

from app.reports.compliance import render_compliance_pdf, render_compliance_xlsx
from app.repositories.compliance import ComplianceDataset


def _dataset():
    asset = {
        "asset_id": "asset-1",
        "display_name": "Рабочая станция",
        "ip_address": "10.255.1.2",
        "asset_type": "workstation",
        "asset_category": "user_device",
        "scan_at": "2026-08-20T10:00:00+00:00",
        "age_days": 5,
        "freshness_reason": "fresh",
    }
    finding = {
        **asset,
        "cve": "=HYPERLINK(\"bad\")",
        "vulnerability_id": "v-1",
        "vulnerability_name": "Критическая уязвимость",
        "severity": "critical",
        "cvss_score": 9.8,
        "source_type": "scanner",
    }
    stale = {**asset, "asset_id": "asset-2", "is_fresh": False, "age_days": 31, "freshness_reason": "too_old"}
    return ComplianceDataset(
        scope="internet",
        assessment_date=date(2026, 8, 25),
        generated_at=datetime(2026, 8, 25, tzinfo=UTC),
        summary={
            "scope": "internet", "assessment_date": "2026-08-25", "freshness_days": 30,
            "assets_total": 2, "fresh_assets": 1, "stale_assets": 1,
            "affected_assets": 1, "critical_findings": 1, "unique_vulnerabilities": 1,
            "oldest_fresh_scan_at": asset["scan_at"], "freshest_scan_at": asset["scan_at"],
            "by_asset_category": {"user_device": 1, "server": 0, "unclassified": 1},
        },
        findings=(finding,), assets=(asset, stale), stale_assets=(stale,), diagnostics={},
    )


def test_xlsx_report_has_required_sheets_and_escapes_formulas():
    workbook = load_workbook(BytesIO(render_compliance_xlsx(_dataset())))
    assert workbook.sheetnames == ["Сводка", "Критические", "Не соответствует свежести"]
    assert workbook["Критические"]["G2"].value.startswith("'")


def test_pdf_report_is_readable_and_contains_sections():
    data = render_compliance_pdf(_dataset())
    assert data.startswith(b"%PDF")
    reader = PdfReader(BytesIO(data))
    assert len(reader.pages) >= 1
    text = "\n".join(page.extract_text() or "" for page in reader.pages)
    assert "Отчет по критическим уязвимостям" in text
    assert "Не соответствует требованиям по свежести" in text
    assert "Критическая уязвимость" in text
    assert "внешний (10.255.0.0/16)" in text
    assert "2026-08-25" in text
    assert "Активов с критическими уязвимостями" in text
    assert "asset-2" in text
    assert all(page.mediabox.width > page.mediabox.height for page in reader.pages)


def test_pdf_repeats_headers_and_preserves_literal_values_across_pages():
    dataset = _dataset()
    name = "Проверка #pagebreak() [текст] <данные> & ответ"
    findings = tuple(
        {**dataset.findings[0], "cve": None, "vulnerability_id": f"VULN-{i:03}", "vulnerability_name": name}
        for i in range(100)
    )
    stale = tuple(
        {**dataset.stale_assets[0], "asset_id": f"STALE-{i:03}", "scan_at": None, "age_days": None}
        for i in range(100)
    )
    report = replace(dataset, findings=findings, stale_assets=stale)
    reader = PdfReader(BytesIO(render_compliance_pdf(report)))
    pages = [page.extract_text() or "" for page in reader.pages]
    split = next(i for i, page in enumerate(pages) if "Не соответствует требованиям по свежести" in page)
    assert split > 1
    assert len(pages) - split > 1
    assert all("CVE/ID" in page and "CVSS" in page for page in pages[:split])
    assert all("Категория" in page and "Причина" in page for page in pages[split:])
    text = "\n".join(pages)
    assert text.count(name) == len(findings)
    assert "None" not in text
    for i in range(100):
        assert text.count(f"VULN-{i:03}") == 1
        assert text.count(f"STALE-{i:03}") == 1


def test_pdf_wraps_long_unbroken_names_without_losing_characters():
    dataset = _dataset()
    name = "W" * 128
    finding = {**dataset.findings[0], "vulnerability_name": name}
    report = replace(dataset, findings=(finding,))
    text = PdfReader(BytesIO(render_compliance_pdf(report))).pages[0].extract_text()
    lines = [line.count("W") for line in text.splitlines() if "W" in line]
    assert sum(lines) == len(name)
    assert len(lines) >= 4
    assert name in "".join(text.split())
    assert "9.8" in text


def test_empty_pdf_keeps_both_tables_and_organization_scope():
    report = replace(_dataset(), scope="organization", findings=(), stale_assets=())
    reader = PdfReader(BytesIO(render_compliance_pdf(report)))
    assert len(reader.pages) == 2
    first, second = (page.extract_text() or "" for page in reader.pages)
    assert "пользовательские устройства и серверы организации" in first
    assert "Критические уязвимости" in first and "CVE/ID" in first
    assert "Не соответствует требованиям по свежести" in second and "Причина" in second
