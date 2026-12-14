"""Repository for importing MP VM CSV exports: rows are upserted into PostgreSQL in a single transaction; asset removal from MP VM happens only in a separate later operation."""

from __future__ import annotations

import json
from typing import Any

from ...persistence import codecs, connection, schema
from ...persistence.codecs import clean_value, first_value, make_csv_reader, normalize_row
from ...persistence.sql import copy_rows
from .assets import (
    asset_identity,
    cleanup_orphans,
    collect_asset_identity,
    delete_findings_for_assets,
    empty_asset_identity_set,
    resolve_assets_for_replacement,
    software_identity,
    upsert_import_identities,
)
from .runs import create_import_run, finish_import_run


def import_csv_text(
    csv_text: str,
    *,
    source: str,
    pdql: str | None = None,
    csv_filename: str | None = None,
    delete_after_export: bool = False,
) -> dict[str, Any]:
    schema.init_db()
    run_id = create_import_run(
        source=source,
        pdql=pdql,
        csv_filename=csv_filename,
        delete_after_export=delete_after_export,
    )
    row_count = 0
    finding_count = 0
    asset_ids: set[int] = set()
    try:
        reader = make_csv_reader(csv_text)
        rows: list[tuple[dict[str, Any], dict[str, str]]] = []
        for raw_row in reader:
            row = normalize_row(raw_row)
            if not any(row.values()):
                continue
            rows.append((raw_row, row))
        row_count = len(rows)

        with connection.connect() as conn:
            by_key, software = upsert_import_identities(conn, rows)
            asset_ids.update(by_key.values())
            affected = empty_asset_identity_set()
            for _, row in rows:
                if asset_identity(row):
                    collect_asset_identity(affected, row)

            replacement_asset_ids = resolve_assets_for_replacement(conn, affected, asset_ids)
            delete_findings_for_assets(conn, replacement_asset_ids)

            columns = (
                "import_run_id", "asset_id", "software_id", "kind", "vulnerability_name",
                "cve", "severity", "raw_row_json", "created_at",
            )
            batch: list[tuple[Any, ...]] = []
            for raw_row, row in rows:
                identity = asset_identity(row)
                if not identity:
                    continue
                item = software_identity(row)
                batch.append(
                    (
                        run_id,
                        by_key[identity[0]],
                        software[item] if item else None,
                        "os" if row.get("OsVulner") or row.get("Host.OsName") else "software",
                        first_value(row, "SoftVulner", "OsVulner", "Vulnerability", "Vulner"),
                        clean_value(row.get("CVE")),
                        clean_value(row.get("SeverityRating") or row.get("Severity")),
                        json.dumps(raw_row, ensure_ascii=False),
                        codecs.now_utc(),
                    ),
                )
                if len(batch) == 5000:
                    with conn.cursor() as cursor:
                        copy_rows(cursor, "vulnerability_findings", columns, batch)
                    finding_count += len(batch)
                    batch.clear()
            if batch:
                with conn.cursor() as cursor:
                    copy_rows(cursor, "vulnerability_findings", columns, batch)
                finding_count += len(batch)
            cleanup_orphans(conn)
        finish_import_run(
            run_id,
            row_count=row_count,
            asset_count=len(asset_ids),
            finding_count=finding_count,
        )
    except Exception as exc:
        finish_import_run(
            run_id,
            row_count=row_count,
            asset_count=len(asset_ids),
            finding_count=finding_count,
            status="failed",
            error=str(exc),
        )
        raise

    return {
        "run_id": run_id,
        "row_count": row_count,
        "asset_count": len(asset_ids),
        "finding_count": finding_count,
    }
