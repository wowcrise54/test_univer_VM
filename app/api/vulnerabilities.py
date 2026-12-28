from __future__ import annotations

from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import Field

from .. import auth as app_auth
from ..services.vulnerabilities import VulnerabilityAnalyticsService

router = APIRouter(prefix="/api/vulnerabilities", tags=["vulnerabilities"])

SeverityFilter = Literal[
    "critical",
    "high",
    "medium",
    "low",
    "unknown",
    "none",
    "empty",
    "unrated",
]
SourceFilter = Literal["os", "software", "docker", "wazuh", "circl"]
HasFixFilter = Literal["yes", "no", "any"]
SortDirection = Literal["asc", "desc"]
TrendBucket = Literal["day", "week"]
TrendingContext = Literal["all", "docker", "host"]
CveId = Annotated[str, Field(max_length=64, pattern=r"^[Cc][Vv][Ee]-[0-9]{4}-[0-9]{4,}$")]


def _service(request: Request) -> VulnerabilityAnalyticsService:
    return request.app.state.container.services.vulnerabilities


@router.get("/finding")
def vulnerability_finding(
    request: Request,
    asset_id: Annotated[str, Query(min_length=1, max_length=500)],
    finding: Annotated[int, Query(gt=0, le=9223372036854775807)],
) -> dict:
    row = _service(request).finding(asset_id, finding)
    if row is None:
        raise HTTPException(404, detail="Находка на этом активе больше не доступна.")
    return row


@router.get("/cvss")
def vulnerability_cvss(
    request: Request,
    cve: Annotated[str, Query(max_length=64, pattern=r"(?i)^CVE-[0-9]{4}-[0-9]{4,}$")],
) -> dict:
    return _service(request).cvss(cve)


@router.get("/cvss/batch")
def cvss_batch(
    request: Request,
    cves: Annotated[list[CveId], Query(min_length=1, max_length=100)],
) -> dict:
    return _service(request).cvss_batch(cves)


@router.get("/cvss/metrics")
def cvss_metrics(
    request: Request,
    version: Literal["2.0", "3.0", "3.1", "4.0"] | None = None,
    vector: Annotated[str | None, Query(min_length=1, max_length=500)] = None,
    cve: CveId | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 25,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> dict:
    try:
        return _service(request).cvss_metrics(version=version, vector=vector, cve=cve, limit=limit, offset=offset)
    except ValueError as exc:
        raise HTTPException(422, detail={"code": "INVALID_CVSS_FILTER", "message": str(exc)}) from exc


@router.get("/cvss/hosts")
def cvss_hosts(
    request: Request,
    cvss_min: Annotated[float, Query(ge=0, le=10)] = 0,
    cvss_max: Annotated[float, Query(ge=0, le=10)] = 10,
    host_q: Annotated[str | None, Query(max_length=500)] = None,
    os: Annotated[str | None, Query(max_length=500)] = None,
    asset_type: Annotated[str | None, Query(max_length=200)] = None,
    source: SourceFilter | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> dict:
    if cvss_min > cvss_max:
        raise HTTPException(422, detail={"code": "INVALID_CVSS_RANGE", "message": "cvss_min exceeds cvss_max"})
    return _service(request).cvss_hosts(
        cvss_min=cvss_min, cvss_max=cvss_max, host_q=host_q, os=os, asset_type=asset_type,
        source=source, limit=limit, offset=offset,
    )


@router.get("/summary")
def vulnerability_summary(
    request: Request,
    initial: bool = False,
    q: Annotated[str | None, Query(max_length=500)] = None,
    host_q: Annotated[str | None, Query(max_length=500)] = None,
    os: Annotated[str | None, Query(max_length=500)] = None,
    asset_type: Annotated[str | None, Query(max_length=200)] = None,
    asset_id: Annotated[str | None, Query(max_length=500)] = None,
    severity: SeverityFilter | None = None,
    source: SourceFilter | None = None,
    has_fix: HasFixFilter | None = None,
    fix_q: Annotated[str | None, Query(max_length=500)] = None,
) -> dict:
    try:
        return _service(request).summary(
            q=q,
            host_q=host_q,
            os=os,
            asset_type=asset_type,
            asset_id=asset_id,
            severity=severity,
            source=source,
            has_fix=has_fix,
            fix_q=fix_q,
            **({"initial": True} if initial else {}),
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail={"code": "INVALID_FILTER", "message": str(exc)}) from exc


@router.get("/trending")
def trending_vulnerabilities(
    request: Request,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    context: TrendingContext = "all",
) -> dict:
    return _service(request).trending(limit=limit, context=context)


@router.get("/trends")
def vulnerability_trends(
    request: Request,
    from_at: Annotated[datetime | None, Query(alias="from")] = None,
    to_at: Annotated[datetime | None, Query(alias="to")] = None,
    bucket: TrendBucket = "day",
) -> dict:
    try:
        return _service(request).trends(from_at=from_at, to_at=to_at, bucket=bucket)
    except ValueError as exc:
        raise HTTPException(
            status_code=422,
            detail={"code": "INVALID_RANGE", "message": str(exc)},
        ) from exc


@router.get("/hosts")
def vulnerability_hosts(
    request: Request,
    selector: Annotated[str, Query(min_length=1, max_length=2000)],
    host_q: Annotated[str | None, Query(max_length=500)] = None,
    os: Annotated[str | None, Query(max_length=500)] = None,
    asset_type: Annotated[str | None, Query(max_length=200)] = None,
    asset_id: Annotated[str | None, Query(max_length=500)] = None,
    severity: SeverityFilter | None = None,
    source: SourceFilter | None = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    sort_by: str | None = None,
    sort_dir: SortDirection | None = None,
) -> dict:
    try:
        result = _service(request).hosts(
            selector=selector,
            host_q=host_q,
            os=os,
            asset_type=asset_type,
            asset_id=asset_id,
            severity=severity,
            source=source,
            limit=limit,
            offset=offset,
            sort_by=sort_by,
            sort_dir=sort_dir,
        )
        user = getattr(request.state, "user", None) or {}
        permissions = app_auth.effective_permissions(user)
        if "remediation.read" not in permissions:
            for row in result.get("rows", []):
                row.pop("remediation", None)
        return result
    except ValueError as exc:
        raise HTTPException(status_code=422, detail={"code": "INVALID_SORT", "message": str(exc)}) from exc


@router.get("")
def vulnerabilities(
    request: Request,
    cvss_min: Annotated[float | None, Query(ge=0, le=10)] = None,
    cvss_max: Annotated[float | None, Query(ge=0, le=10)] = None,
    q: Annotated[str | None, Query(max_length=500)] = None,
    host_q: Annotated[str | None, Query(max_length=500)] = None,
    os: Annotated[str | None, Query(max_length=500)] = None,
    asset_type: Annotated[str | None, Query(max_length=200)] = None,
    asset_id: Annotated[str | None, Query(max_length=500)] = None,
    severity: SeverityFilter | None = None,
    source: SourceFilter | None = None,
    has_fix: HasFixFilter | None = None,
    fix_q: Annotated[str | None, Query(max_length=500)] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    sort_by: str | None = None,
    sort_dir: SortDirection | None = None,
) -> dict:
    if cvss_min is not None and cvss_max is not None and cvss_min > cvss_max:
        raise HTTPException(status_code=422, detail={"code": "INVALID_CVSS_RANGE", "message": "cvss_min exceeds cvss_max"})
    try:
        return _service(request).list(
            cvss_min=cvss_min,
            cvss_max=cvss_max,
            q=q,
            host_q=host_q,
            os=os,
            asset_type=asset_type,
            asset_id=asset_id,
            severity=severity,
            source=source,
            has_fix=has_fix,
            fix_q=fix_q,
            limit=limit,
            offset=offset,
            sort_by=sort_by,
            sort_dir=sort_dir,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail={"code": "INVALID_SORT", "message": str(exc)}) from exc
