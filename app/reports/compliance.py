from __future__ import annotations

import json
from io import BytesIO
from pathlib import Path
from typing import Any

import typst
from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

from ..repositories.compliance import ComplianceDataset


def _safe_cell(value: Any) -> Any:
    if isinstance(value, str) and value[:1] in {"=", "+", "-", "@"}:
        return "'" + value
    return value


def _write_sheet(sheet, headers: list[str], rows: list[list[Any]]) -> None:
    sheet.append(headers)
    for row in rows:
        sheet.append([_safe_cell(value) for value in row])
    for cell in sheet[1]:
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="1F4E78")
        cell.alignment = Alignment(wrap_text=True)
    sheet.freeze_panes = "A2"
    sheet.auto_filter.ref = sheet.dimensions
    for column in range(1, len(headers) + 1):
        values = [str(sheet.cell(row, column).value or "") for row in range(1, sheet.max_row + 1)]
        sheet.column_dimensions[get_column_letter(column)].width = min(max(map(len, values)) + 2, 48)


def render_compliance_xlsx(dataset: ComplianceDataset) -> bytes:
    workbook = Workbook()
    summary_sheet = workbook.active
    assert summary_sheet is not None
    summary_sheet.title = "Сводка"
    summary_rows = [
        ["Контур", "Внешний" if dataset.scope == "internet" else "Организация"],
        ["Дата оценки", dataset.assessment_date.isoformat()],
        ["Допустимый возраст сканирования, дней", dataset.summary["freshness_days"]],
        ["Активов всего", dataset.summary["assets_total"]],
        ["Со свежим сканированием", dataset.summary["fresh_assets"]],
        ["Не соответствует свежести", dataset.summary["stale_assets"]],
        ["Активов с критическими уязвимостями", dataset.summary["affected_assets"]],
        ["Критических находок", dataset.summary["critical_findings"]],
    ]
    _write_sheet(summary_sheet, ["Показатель", "Значение"], summary_rows)

    findings = workbook.create_sheet("Критические")
    _write_sheet(findings, ["Актив", "Имя", "IP", "Тип актива", "Категория", "Дата сканирования", "CVE/ID", "Уязвимость", "CVSS", "Источник"], [
        [row.get("asset_id"), row.get("display_name"), row.get("ip_address"), row.get("asset_type"), row.get("asset_category"), row.get("scan_at"), row.get("cve") or row.get("vulnerability_id"), row.get("vulnerability_name"), row.get("cvss_score"), row.get("source_type")]
        for row in dataset.findings
    ])

    stale = workbook.create_sheet("Не соответствует свежести")
    _write_sheet(stale, ["Актив", "Имя", "IP", "Тип актива", "Категория", "Дата сканирования", "Возраст, дней", "Причина"], [
        [row.get("asset_id"), row.get("display_name"), row.get("ip_address"), row.get("asset_type"), row.get("asset_category"), row.get("scan_at"), row.get("age_days"), str(row.get("freshness_reason") or "")]
        for row in dataset.stale_assets
    ])
    output = BytesIO()
    workbook.save(output)
    return output.getvalue()


def render_compliance_pdf(dataset: ComplianceDataset) -> bytes:
    reports = Path(__file__).resolve().parent
    report = {
        "scope": dataset.scope,
        "date": dataset.assessment_date.isoformat(),
        "summary": dataset.summary,
        "findings": [
            [
                row.get("asset_id"), row.get("ip_address"), row.get("asset_type"), row.get("scan_at"),
                row.get("cve") or row.get("vulnerability_id"), row.get("vulnerability_name"), row.get("cvss_score"),
            ]
            for row in dataset.findings
        ],
        "stale": [
            [
                row.get("asset_id"), row.get("ip_address"), row.get("asset_type"), row.get("asset_category"),
                row.get("scan_at"), row.get("age_days"), row.get("freshness_reason"),
            ]
            for row in dataset.stale_assets
        ],
    }
    # Keep report values separate from the template, including any markup in imported names.
    return typst.compile(
        reports / "compliance.typ",
        root=reports,
        font_paths=[reports / "fonts"],
        ignore_system_fonts=True,
        sys_inputs={"report": json.dumps(report, ensure_ascii=False, default=str)},
        format="pdf",
    )
