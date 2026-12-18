"""Explicit local-only MCP read routes; no background refresh or backfill."""
from __future__ import annotations

import json
from typing import Annotated, Any, Literal

from fastapi import APIRouter, HTTPException, Query

from ..repositories.asset_cards.queries import query_asset_cards_by_fields
from ..repositories.asset_cards.search_index import list_asset_card_search_fields
from ..repositories.mcp_inventory import inventory
from ..repositories.mcp_reports import docker_report, vulnerability_report
from ..repositories.passports.catalog import get_vulnerability_passport

router = APIRouter(prefix="/api/mcp-read", tags=["mcp-read"])
Limit = Annotated[int, Query(ge=1, le=500)]
Offset = Annotated[int, Query(ge=0)]
Filter = Annotated[str | None, Query(max_length=500)]


@router.get("/inventory")
def read_inventory(
    kind: Literal["all", "software", "package"] = "all",
    asset_id: Filter = None, name: Filter = None, version: Filter = None,
    version_like: Filter = None, vendor: Filter = None, os_name: Filter = None,
    group_by: Literal["name", "name_version", "vendor", "os", "architecture"] | None = None,
    distinct_hosts: bool = False, limit: Limit = 50, offset: Offset = 0,
) -> dict[str, Any]:
    return inventory(kind=kind, asset_id=asset_id, name=name, version=version,
                     version_like=version_like, vendor=vendor, os_name=os_name,
                     group_by=group_by, distinct_hosts=distinct_hosts, limit=limit, offset=offset)


@router.get("/fields")
def read_fields(q: Filter = None, limit: Limit = 100) -> dict[str, Any]:
    return list_asset_card_search_fields(q=q, limit=limit)


@router.get("/assets/query")
def read_query(
    query: Annotated[str, Query(max_length=12000)],
    sort_by: str = "display_name", sort_dir: Literal["asc", "desc"] = "asc",
    limit: Limit = 50, offset: Offset = 0,
) -> dict[str, Any]:
    try:
        return query_asset_cards_by_fields(json.loads(query), sort_by=sort_by,
                                           sort_dir=sort_dir, limit=limit, offset=offset)
    except (ValueError, TypeError) as exc:
        raise HTTPException(422, detail={"code": "INVALID_ASSET_QUERY", "message": str(exc)}) from exc


@router.get("/passports/{passport_id}")
def read_passport(passport_id: str) -> dict[str, Any]:
    passport = get_vulnerability_passport(passport_id)
    if passport is None:
        raise HTTPException(404, detail={"code": "PASSPORT_NOT_FOUND", "message": "No saved passport"})
    return {"source": "local_saved_data", "passport": passport}


@router.get("/report/vulnerabilities")
def read_vulnerability_report(
    source: Literal["os", "software", "docker", "wazuh", "circl"] | None = None,
    severity: Literal["critical", "high", "medium", "low", "unknown"] | None = None,
    asset_id: Filter = None, q: Filter = None, limit: Limit = 50, offset: Offset = 0,
) -> dict[str, Any]:
    return vulnerability_report(source=source, severity=severity, asset_id=asset_id, q=q,
                                limit=limit, offset=offset)


@router.get("/report/docker")
def read_docker_report(
    asset_id: Filter = None, q: Filter = None,
    severity: Literal["critical", "high", "medium", "low", "unknown"] | None = None,
    container_id: Filter = None, container_name: Filter = None,
    image_name: Filter = None, package_name: Filter = None,
    group_by: Literal["container", "image", "severity", "package"] | None = None,
    limit: Limit = 50, offset: Offset = 0,
) -> dict[str, Any]:
    return docker_report(asset_id=asset_id, q=q, severity=severity,
                         container_id=container_id, container_name=container_name,
                         image_name=image_name, package_name=package_name,
                         group_by=group_by, limit=limit, offset=offset)
