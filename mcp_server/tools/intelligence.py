from __future__ import annotations

from typing import Annotated, Any, Literal
from urllib.parse import quote

from pydantic import Field

from ..shaping import render
from .inventory import AssetId, Limit, Offset, TextFilter

PassportId = Annotated[str, Field(min_length=1, max_length=500)]


def register(tool: Any, client: Any, cap: int) -> None:
    async def passport(passport_id: str) -> dict[str, Any]:
        return await client.get(f"/api/mcp-read/passports/{quote(passport_id, safe='')}")

    @tool
    async def search_vulnerability_passports(q: TextFilter = None, severity: TextFilter = None,
                                            limit: Limit = 50, offset: Offset = 0) -> str:
        """Search locally saved vulnerability passports, including passports without linked hosts."""
        return render(await client.get("/api/vulnerability-passports/local", q=q, severity=severity,
                                       limit=limit, offset=offset), cap)

    @tool
    async def get_vulnerability_passport(passport_id: PassportId,
                                         section: Literal["summary", "detail", "record", "advisories"] = "summary") -> str:
        """Read only saved passport data; never fetch or refresh a missing passport."""
        result = await passport(passport_id)
        saved = result["passport"]
        sections = {"detail": ("raw_detail",), "record": ("raw_record",),
                    "advisories": ("osv_advisories", "vendor_advisories", "circl")}
        fields: tuple[str, ...]
        if section == "summary":
            fields = ("internal_id", "external_id", "name", "severity", "score", "cves", "metrics",
                      "has_detail", "first_seen", "last_seen", "detail_updated_at", "package_id", "package_version")
        else:
            fields = ("internal_id", "external_id", "has_detail", "detail_updated_at", *sections[section])
        return render({"source": result["source"], "section": section,
                       **{key: saved.get(key) for key in fields}}, cap)

    @tool
    async def get_vulnerability_advisories(passport_id: PassportId) -> str:
        """Read locally saved OSV and vendor advisories linked to the passport."""
        saved = (await passport(passport_id))["passport"]
        return render({"passport_id": passport_id, "osv_advisories": saved.get("osv_advisories", []),
                       "vendor_advisories": saved.get("vendor_advisories", []), "source": "local_saved_data"}, cap)

    @tool
    async def get_passport_asset_links(passport_id: PassportId) -> str:
        """Read saved links from a passport to asset findings."""
        return render(await client.get(f"/api/vulnerability-passports/{quote(passport_id, safe='')}/asset-links"), cap)

    async def findings(asset_id: str, source: str, additional_only: bool, limit: int, offset: int) -> str:
        data = await client.get(f"/api/asset-cards/{quote(asset_id, safe='')}/vulnerabilities/{source}",
                                additional_only=additional_only)
        matches = data.get("matches") or []
        page = matches[offset:offset + limit]
        metadata = {k: v for k, v in data.items() if k not in ("matches", "passports")}
        return render({**metadata, "rows": page, "total": len(matches), "limit": limit, "offset": offset,
                       "source": source}, cap)

    @tool
    async def get_host_wazuh_findings(asset_id: AssetId, additional_only: bool = False,
                                      limit: Limit = 50, offset: Offset = 0) -> str:
        """Read saved Wazuh CTI assessment matches, including assessment freshness and completeness."""
        return await findings(asset_id, "wazuh-cti", additional_only, limit, offset)

    @tool
    async def get_host_circl_findings(asset_id: AssetId, additional_only: bool = False,
                                      limit: Limit = 50, offset: Offset = 0) -> str:
        """Read saved CIRCL assessment matches, including assessment freshness and completeness."""
        return await findings(asset_id, "circl", additional_only, limit, offset)
