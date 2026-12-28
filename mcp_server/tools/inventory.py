from __future__ import annotations

import json
from typing import Annotated, Any, Literal

from pydantic import Field

from ..shaping import render

Kind = Literal["all", "software", "package"]
Group = Literal["name", "name_version", "vendor", "os", "architecture"]
TextFilter = Annotated[str | None, Field(max_length=500)]
AssetId = Annotated[str, Field(min_length=1, max_length=500)]
Limit = Annotated[int, Field(ge=1, le=200)]
Offset = Annotated[int, Field(ge=0)]


def register(tool: Any, client: Any, cap: int) -> None:
    async def inventory(**params: Any) -> str:
        return render(await client.get("/api/mcp-read/inventory", **params), cap)

    @tool
    async def search_software(
        name: TextFilter = None, version: TextFilter = None, version_like: TextFilter = None,
        vendor: TextFilter = None, os_name: TextFilter = None, kind: Kind = "all",
        limit: Limit = 50, offset: Offset = 0,
    ) -> str:
        """Search saved software and Linux package records across assets; version_like is a LIKE mask, not a version comparison."""
        return await inventory(name=name, version=version, version_like=version_like, vendor=vendor,
                               os_name=os_name, kind=kind, limit=limit, offset=offset)

    @tool
    async def find_hosts_by_software(
        name: Annotated[str, Field(min_length=1, max_length=500)],
        version: TextFilter = None, version_like: TextFilter = None,
        os_name: TextFilter = None, kind: Kind = "all", limit: Limit = 50, offset: Offset = 0,
    ) -> str:
        """Return distinct hosts with matching saved software or package records."""
        return await inventory(name=name, version=version, version_like=version_like, os_name=os_name,
                               kind=kind, distinct_hosts=True, limit=limit, offset=offset)

    @tool
    async def list_host_packages(asset_id: AssetId, name: TextFilter = None, limit: Limit = 50, offset: Offset = 0) -> str:
        """Page through saved OS packages, not inferred installed software."""
        return await inventory(asset_id=asset_id, name=name, kind="package", limit=limit, offset=offset)

    @tool
    async def list_host_software(asset_id: AssetId, name: TextFilter = None, limit: Limit = 50, offset: Offset = 0) -> str:
        """Page through saved installed software records."""
        return await inventory(asset_id=asset_id, name=name, kind="software", limit=limit, offset=offset)

    @tool
    async def aggregate_inventory(
        group_by: Group = "name_version", kind: Kind = "all", name: TextFilter = None,
        version: TextFilter = None, vendor: TextFilter = None, os_name: TextFilter = None,
        limit: Limit = 50, offset: Offset = 0,
    ) -> str:
        """Server-side inventory counts by supported fields; asset_count is distinct hosts, installations counts records."""
        return await inventory(group_by=group_by, kind=kind, name=name, version=version, vendor=vendor,
                               os_name=os_name, limit=limit, offset=offset)

    @tool
    async def software_inventory_summary(
        kind: Kind = "all", group_by: Group = "name_version", limit: Limit = 25, offset: Offset = 0,
    ) -> str:
        """Inventory summary grouped and ranked by distinct asset count, with coverage."""
        return await inventory(kind=kind, group_by=group_by, limit=limit, offset=offset)

    @tool
    async def list_asset_query_fields(q: TextFilter = None, limit: Limit = 100) -> str:
        """Discover indexed fields and value types without starting search-index backfill."""
        return render(await client.get("/api/mcp-read/fields", q=q, limit=limit), cap)

    @tool
    async def query_assets(
        query: Annotated[dict[str, Any], Field(description="Rule: field_path, operator, value. Group: combinator, match_scope, rules. Use list_asset_query_fields first.")],
        sort_by: Literal["display_name", "ip_address", "fqdn", "os_name", "asset_type", "last_seen", "vulnerability_level"] = "display_name",
        sort_dir: Literal["asc", "desc"] = "asc", limit: Limit = 50, offset: Offset = 0,
    ) -> str:
        """Search indexed asset fields using validated rule trees; no SQL, no backfill. in_cidr is available for asset.ipAddress."""
        return render(await client.get("/api/mcp-read/assets/query", query=json.dumps(query, ensure_ascii=False),
                                       sort_by=sort_by, sort_dir=sort_dir, limit=limit, offset=offset), cap)

    @tool
    async def list_assets(q: TextFilter = None, severity: TextFilter = None, limit: Limit = 50, offset: Offset = 0) -> str:
        """List locally known imported asset findings, including assets not represented by saved cards."""
        return render(await client.get("/api/assets", q=q, severity=severity, limit=limit, offset=offset), cap)

    @tool
    async def asset_summary() -> str:
        """Read the local imported asset summary."""
        return render(await client.get("/api/assets/summary"), cap)
