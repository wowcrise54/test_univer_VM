from __future__ import annotations

from typing import Annotated, Any, Literal
from urllib.parse import quote

from mcp.server.mcpserver.exceptions import ToolError
from pydantic import Field

from .. import vulnerabilities as vuln
from ..config import McpSettings
from ..shaping import render
from .common import Detail, Limit, Offset


def register(read_only_tool: Any, client: Any, settings: McpSettings, cap: int) -> None:
    @read_only_tool
    async def find_hosts(
        q: Annotated[str | None, Field(max_length=500, description="Name, FQDN, IP or asset id fragment.")] = None,
        limit: Limit = 25,
        offset: Offset = 0,
        sort_by: Literal["display_name", "ip_address", "fqdn", "os_name", "asset_type", "vulnerability_level", "last_seen"] | None = None,
        sort_dir: Literal["asc", "desc"] | None = None,
        detail: Detail = "full",
    ) -> str:
        """Find saved hosts by name, address, ID, asset type or OS. Sort by last_seen asc for oldest first."""
        result = await client.get(
            "/api/asset-cards/local", q=q, limit=limit, offset=offset,
            sort_by=sort_by or ("last_seen" if sort_dir else None), sort_dir=sort_dir,
        )
        if detail == "brief":
            result = {**result, "rows": [vuln.slim_host(row, stale_days=settings.stale_days) for row in result["rows"]]}
        return render(result, cap)

    @read_only_tool
    async def get_host(
        asset_id: Annotated[str, Field(min_length=1, max_length=500, description="MP VM asset id of the host.")],
        section: Annotated[
            Literal["summary", "configuration", "vulnerabilities", "history"], Field(description="Which part of the card.")
        ] = "summary",
        history_limit: Annotated[int, Field(ge=1, le=100)] = 20,
    ) -> str:
        """Get a saved card or its recent change history. For large configurations use get_host_configuration."""
        base = f"/api/asset-cards/{quote(asset_id, safe='')}"
        if section == "history":
            return render(await client.get(f"{base}/history", limit=history_limit), cap)
        return render(await client.get(base, section=section), cap)

    @read_only_tool
    async def get_host_configuration(
        asset_id: Annotated[str, Field(min_length=1, max_length=500)],
        kind: Literal["tree", "root", "node", "collection"] = "tree",
        path: Annotated[str | None, Field(min_length=1, max_length=2000, pattern=r"\S")] = None,
        limit: Annotated[int, Field(ge=1, le=500)] = 50,
        offset: Offset = 0,
    ) -> str:
        """Browse a saved configuration. Tree lists children of path (increase limit for more). Pass a returned kind and path for paged details."""
        base = f"/api/asset-cards/{quote(asset_id, safe='')}/configuration"
        if kind == "tree":
            if offset:
                raise ToolError("Tree does not support offset. Increase limit or specify a child path.")
            tree = await client.get(f"{base}/tree", parent_path=path, limit=limit)
            # The tree API always starts at zero and cannot resume by offset.
            return render({key: value for key, value in tree.items() if key != "offset"}, cap)
        if kind != "root" and path is None:
            raise ToolError("Choose a path from the tree for a node or collection.")
        return render(await client.get(
            f"{base}/detail", path=path or "asset", kind=kind, limit=limit, offset=offset,
        ), cap)

    @read_only_tool
    async def list_host_configuration_tree(
        asset_id: Annotated[str, Field(min_length=1, max_length=500, description="Saved asset ID.")],
        parent_path: Annotated[str | None, Field(max_length=2000, description="Parent path from the tree.")] = None,
        limit: Annotated[int, Field(ge=1, le=500)] = 100,
    ) -> str:
        """Discover configuration nodes and collections (including software and packages when collected)."""
        return render(
            await client.get(
                f"/api/asset-cards/{quote(asset_id, safe='')}/configuration/tree", parent_path=parent_path, limit=limit
            ),
            cap,
            paged=False,
        )

    @read_only_tool
    async def get_host_configuration_detail(
        asset_id: Annotated[str, Field(min_length=1, max_length=500)],
        path: Annotated[str, Field(min_length=1, max_length=2000, description="Path returned by list_host_configuration_tree.")],
        kind: Annotated[Literal["root", "node", "collection"], Field(description="Kind returned by the tree.")] = "node",
        limit: Limit = 50,
        offset: Offset = 0,
    ) -> str:
        """Read a saved configuration node or a page of collection items, without refreshing the card."""
        return render(
            await client.get(
                f"/api/asset-cards/{quote(asset_id, safe='')}/configuration/detail",
                path=path, kind=kind, limit=limit, offset=offset,
            ),
            cap,
        )

    @read_only_tool
    async def get_host_history(
        asset_id: Annotated[str, Field(min_length=1, max_length=500)],
        limit: Limit = 20,
    ) -> str:
        """Read the saved history of an asset card; no scan or refresh is started."""
        return render(await client.get(f"/api/asset-cards/{quote(asset_id, safe='')}/history", limit=limit), cap)

    @read_only_tool
    async def list_host_vulnerability_groups(
        asset_id: Annotated[str, Field(min_length=1, max_length=500)],
    ) -> str:
        """Discover saved vulnerability groups and their collection IDs on an asset."""
        return render(await client.get(f"/api/asset-cards/{quote(asset_id, safe='')}/vulnerabilities/groups"), cap)

    @read_only_tool
    async def list_host_vulnerability_findings(
        asset_id: Annotated[str, Field(min_length=1, max_length=500)],
        source: Annotated[str, Field(min_length=1, max_length=100, description="Source returned by list_host_vulnerability_groups.")],
        collection_id: Annotated[str, Field(min_length=1, max_length=2000, description="Collection ID returned by the groups tool.")],
        limit: Limit = 50,
        offset: Offset = 0,
    ) -> str:
        """Page through detailed saved findings in one vulnerability group."""
        return render(
            await client.get(
                f"/api/asset-cards/{quote(asset_id, safe='')}/vulnerabilities/findings",
                source=source, collection_id=collection_id, limit=limit, offset=offset,
            ),
            cap,
        )
