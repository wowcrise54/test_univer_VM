from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

import requests

from ...contracts import PdqlExportRequest
from ...core.ports import ApiImportsExportsPorts
from ...mpvm.client_base import MpVmApiError
from ...mpvm.common import request_error
from ...repositories.imports import csv_import as csv_import_repo
from ...services.scanner_task_launch import remove_assets_after_export


def decode_csv_bytes(content: bytes) -> str:
    for encoding in ("utf-8-sig", "utf-8", "cp1251"):
        try:
            return content.decode(encoding)
        except UnicodeDecodeError:
            continue
    return content.decode("utf-8", errors="replace")


@dataclass(frozen=True, slots=True)
class ExportAssets:
    deps: ApiImportsExportsPorts

    def export_pdql(self, payload: PdqlExportRequest) -> dict[str, Any]:
        deps = self.deps
        client, token = deps.require_mpvm()
        try:
            pdql_token = client.create_pdql_token(
                token,
                payload.pdql,
                utc_offset=payload.utc_offset,
                selected_group_ids=payload.group_ids,
                include_nested_groups=payload.include_nested_groups,
                asset_ids=payload.asset_ids,
            )
            csv_text = client.fetch_csv(token, pdql_token)
        except (MpVmApiError, requests.RequestException) as exc:
            raise request_error(exc) from exc

        filename = f"mpvm_export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
        output_path = deps.EXPORTS_DIR / filename
        output_path.write_text(csv_text, encoding="utf-8-sig")

        import_result: dict[str, Any] | None = None
        run_id: int | None = None
        if payload.import_results:
            import_result = csv_import_repo.import_csv_text(
                csv_text,
                source="mpvm_pdql_export",
                pdql=payload.pdql,
                csv_filename=filename,
                delete_after_export=payload.delete_assets_after_export,
            )
            run_id = int(import_result["run_id"])

        removal_result: dict[str, Any] | None = None
        if payload.delete_assets_after_export:
            removal_result = remove_assets_after_export(
                client=client,
                token=token,
                csv_text=csv_text,
                import_run_id=run_id,
                utc_offset=payload.utc_offset,
                group_ids=payload.group_ids,
                include_nested_groups=payload.include_nested_groups,
                asset_ids=payload.asset_ids,
                timeout_minutes=payload.delete_timeout_minutes,
                poll_seconds=payload.delete_poll_seconds,
            )

        return {
            "pdql_token": pdql_token,
            "csv_filename": filename,
            "csv_path": str(output_path),
            "csv_bytes": output_path.stat().st_size,
            "import": import_result,
            "removal": removal_result,
        }
