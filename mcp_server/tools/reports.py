from __future__ import annotations

import csv
import io
from typing import Any, Literal

from ..shaping import fit_response, render
from .inventory import Limit, Offset, TextFilter

Source = Literal["os", "software", "docker", "wazuh", "circl"]
Severity = Literal["critical", "high", "medium", "low", "unknown"]


def _csv_value(value: Any) -> Any:
    # Neutralize spreadsheet formulas in untrusted asset names and descriptions.
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def _format_page(data: dict[str, Any], format: str, cap: int) -> str:
    if format == "json":
        return render(data, cap)
    # CSV is deliberately a page, not a persisted export.
    result = fit_response(data, max(1000, cap // 2))
    rows = result.pop("rows", [])
    columns = list(dict.fromkeys(key for row in rows for key in row))
    output = io.StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=columns, lineterminator="\n")
    if columns:
        writer.writeheader()
        writer.writerows({k: _csv_value(v) for k, v in row.items()} for row in rows)
    return render({**result, "format": "csv", "csv": output.getvalue(),
                   "returned": len(rows)}, cap)


def register(tool: Any, client: Any, cap: int) -> None:
    @tool
    async def generate_vulnerability_report(
        source: Source | None = None, severity: Severity | None = None,
        asset_id: TextFilter = None, q: TextFilter = None,
        format: Literal["json", "csv"] = "json", limit: Limit = 50, offset: Offset = 0,
    ) -> str:
        """Return a paginated report of local vulnerability findings as JSON or CSV text; no file is stored."""
        data = await client.get("/api/mcp-read/report/vulnerabilities", source=source, severity=severity,
                                asset_id=asset_id, q=q, limit=limit, offset=offset)
        return _format_page(data, format, cap)

    @tool
    async def generate_asset_inventory_report(
        kind: Literal["all", "software", "package"] = "all", asset_id: TextFilter = None,
        name: TextFilter = None, format: Literal["json", "csv"] = "json",
        limit: Limit = 50, offset: Offset = 0,
    ) -> str:
        """Return paginated software/package inventory report with coverage, as JSON or CSV text."""
        data = await client.get("/api/mcp-read/inventory", kind=kind, asset_id=asset_id,
                                name=name, limit=limit, offset=offset)
        return _format_page(data, format, cap)

    @tool
    async def generate_remediation_report(
        status: Literal["open", "in_progress", "risk_accepted", "false_positive", "resolved"] | None = None,
        overdue: bool = False, format: Literal["json", "csv"] = "json",
        limit: Limit = 50, offset: Offset = 0,
    ) -> str:
        """Return a page of saved remediation cases as JSON or CSV text. Requires remediation:read."""
        data = await client.get("/api/remediation/cases", status=status, overdue=overdue, limit=limit, offset=offset)
        return _format_page(data, format, cap)


    @tool
    async def get_container_vulnerabilities(
        asset_id: TextFilter = None, container_id: TextFilter = None,
        container_name: TextFilter = None, image_name: TextFilter = None,
        package_name: TextFilter = None, q: TextFilter = None,
        severity: Severity | None = None, limit: Limit = 50, offset: Offset = 0,
    ) -> str:
        """Search saved Docker findings, not host OS findings. Includes container/image identity and affected package."""
        return render(await client.get("/api/mcp-read/report/docker", asset_id=asset_id,
                      container_id=container_id, container_name=container_name, image_name=image_name,
                      package_name=package_name, q=q, severity=severity, limit=limit, offset=offset), cap)

    @tool
    async def get_asset_containers(asset_id: TextFilter = None, limit: Limit = 50, offset: Offset = 0) -> str:
        """List identified containers with saved vulnerability findings; not a complete Docker inventory."""
        return render(await client.get("/api/mcp-read/report/docker", asset_id=asset_id,
                      group_by="container", limit=limit, offset=offset), cap)

    @tool
    async def find_affected_containers(q: TextFilter, severity: Severity | None = None,
                                       asset_id: TextFilter = None, limit: Limit = 50, offset: Offset = 0) -> str:
        """Find identified containers affected by a saved CVE, vulnerability ID or name."""
        return render(await client.get("/api/mcp-read/report/docker", q=q, severity=severity,
                      asset_id=asset_id, group_by="container", limit=limit, offset=offset), cap)

    @tool
    async def get_container_vulnerability_summary(
        group_by: Literal["container", "image", "severity", "package"] = "severity",
        asset_id: TextFilter = None, severity: Severity | None = None,
        limit: Limit = 50, offset: Offset = 0,
    ) -> str:
        """Aggregate saved Docker findings by container, image, severity or affected package."""
        return render(await client.get("/api/mcp-read/report/docker", group_by=group_by,
                      asset_id=asset_id, severity=severity, limit=limit, offset=offset), cap)

    @tool
    async def generate_docker_vulnerability_report(
        asset_id: TextFilter = None, container_id: TextFilter = None,
        container_name: TextFilter = None, image_name: TextFilter = None,
        package_name: TextFilter = None, q: TextFilter = None, severity: Severity | None = None,
        format: Literal["json", "csv"] = "json", limit: Limit = 50, offset: Offset = 0,
    ) -> str:
        """Return a paginated Docker-only vulnerability report as JSON or CSV, without writing files."""
        data = await client.get("/api/mcp-read/report/docker", asset_id=asset_id,
                                container_id=container_id, container_name=container_name,
                                image_name=image_name, package_name=package_name, q=q,
                                severity=severity, limit=limit, offset=offset)
        return _format_page(data, format, cap)
