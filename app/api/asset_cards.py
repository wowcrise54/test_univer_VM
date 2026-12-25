from __future__ import annotations

from typing import Any, Literal

import requests
from fastapi import BackgroundTasks, Header, HTTPException

from ..core.ports import ApiAssetCardsPorts, Provider, provider
from ..http_compat import legacy_http
from ..modules.assets.application import AssetCommands
from ..modules.assets.refresh import AssetRefresh
from ..mpvm.client_base import MpVmApiError
from ..mpvm.common import http_error
from ..mpvm.scanner_task_rows import remote_scanner_task_templates
from ..repositories.asset_cards import build_jobs as build_jobs_repo
from ..repositories.asset_cards import cards as cards_repo
from ..repositories.asset_cards import tree as tree_repo
from ..repositories.asset_cards import vulnerabilities as vulnerabilities_repo
from ..repositories.scan_tasks import tasks as tasks_repo
from ..services.wazuh_asset_match import load_asset_assessment
from .routers import asset_cards_router
from .schemas import (
    AssetCardAssetQueryRequest,
    AssetCardBuildBatchJobRequest,
    AssetCardBuildJobRequest,
    AssetCardBuildRequest,
    AssetCardBulkRefreshRequest,
    AssetCardRefreshScanRequest,
    AssetCardUpdateRequest,
)

ports: Provider[ApiAssetCardsPorts] = provider(ApiAssetCardsPorts)


@asset_cards_router.post("/api/asset-cards/query-assets")
def query_asset_card_assets(payload: AssetCardAssetQueryRequest) -> dict[str, Any]:
    return legacy_http(AssetCommands(ports()).query_asset_card_assets)(payload)


@asset_cards_router.post("/api/asset-cards/build")
def build_asset_card_endpoint(payload: AssetCardBuildRequest) -> dict[str, Any]:
    return legacy_http(AssetCommands(ports()).build_asset_card_endpoint)(payload)


@asset_cards_router.post("/api/asset-cards/build-jobs", status_code=202)
def create_asset_card_build_job(
    payload: AssetCardBuildJobRequest,
    background_tasks: BackgroundTasks,
    idempotency_key: str | None = Header(default=None, alias="X-Idempotency-Key"),
) -> dict[str, Any]:
    return legacy_http(AssetCommands(ports()).create_asset_card_build_job)(payload, background_tasks, idempotency_key)


@asset_cards_router.post("/api/asset-cards/build-jobs/batch", status_code=202)
def create_asset_card_build_jobs_batch(
    payload: AssetCardBuildBatchJobRequest,
    background_tasks: BackgroundTasks,
    idempotency_key: str | None = Header(default=None, alias="X-Idempotency-Key"),
) -> dict[str, Any]:
    return legacy_http(AssetCommands(ports()).create_asset_card_build_jobs_batch)(payload, background_tasks, idempotency_key)


@asset_cards_router.get("/api/asset-cards/build-jobs/active")
def active_asset_card_build_job() -> dict[str, Any]:
    return {"job": build_jobs_repo.get_active_asset_card_build_job()}


@asset_cards_router.get("/api/asset-cards/refresh-scan/templates")
def asset_card_refresh_templates() -> dict[str, Any]:
    templates: list[dict[str, Any]] = []
    seen: set[str] = set()
    for task in tasks_repo.list_scan_tasks():
        task_id = str(task.get("mp_task_id") or "")
        payload = task.get("payload")
        if task_id and not task.get("deleted_at") and isinstance(payload, dict) and payload.get("scope") and payload.get("profile"):
            templates.append({"mp_task_id": task_id, "name": payload.get("name") or task.get("name") or task_id, "source": "local"})
            seen.add(task_id)
    client, token = ports().require_mpvm()
    try:
        remote = remote_scanner_task_templates(client, token)
    except (MpVmApiError, requests.RequestException) as exc:
        if not templates:
            raise http_error(exc) from exc
        remote = []
    for task in remote:
        if task["mp_task_id"] not in seen:
            templates.append({key: task[key] for key in ("mp_task_id", "name", "source")})
            seen.add(task["mp_task_id"])
    return {"rows": templates, "recommended_task_id": templates[0]["mp_task_id"] if templates else None}


@asset_cards_router.post("/api/asset-cards/refresh-scan/bulk", status_code=202)
def refresh_asset_cards_bulk(
    payload: AssetCardBulkRefreshRequest,
    idempotency_key: str | None = Header(default=None, alias="X-Idempotency-Key"),
) -> dict[str, Any]:
    return legacy_http(AssetRefresh(ports()).refresh_asset_cards_bulk)(payload, idempotency_key)


@asset_cards_router.post("/api/asset-cards/{asset_id}/refresh-scan", status_code=202)
def refresh_asset_card_by_scan(
    asset_id: str,
    payload: AssetCardRefreshScanRequest,
    background_tasks: BackgroundTasks,
    idempotency_key: str | None = Header(default=None, alias="X-Idempotency-Key"),
) -> dict[str, Any]:
    return legacy_http(AssetRefresh(ports()).refresh_asset_card_by_scan)(asset_id, payload, background_tasks, idempotency_key)


@asset_cards_router.get("/api/asset-cards/build-jobs/{job_id}")
def asset_card_build_job(job_id: str) -> dict[str, Any]:
    job = build_jobs_repo.get_asset_card_build_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Asset card build job not found.")
    return job


@asset_cards_router.post("/api/asset-cards/build-jobs/{job_id}/cancel")
def cancel_asset_card_build_job(job_id: str) -> dict[str, Any]:
    return legacy_http(AssetCommands(ports()).cancel_asset_card_build_job)(job_id)


@asset_cards_router.get("/api/asset-cards/local")
def local_asset_cards(
    q: str | None = None,
    limit: int = 100,
    offset: int = 0,
    sort_by: str | None = None,
    sort_dir: Literal["asc", "desc"] | None = None,
) -> dict[str, Any]:
    try:
        return ports().CONTAINER.services.asset_cards.list(q=q, limit=limit, offset=offset, sort_by=sort_by, sort_dir=sort_dir)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail={"code": "INVALID_SORT", "message": str(exc)}) from exc


@asset_cards_router.get("/api/asset-cards/{asset_id}/summary")
def local_asset_card_summary(asset_id: str) -> dict[str, Any]:
    card = cards_repo.get_asset_card_summary(asset_id)
    if not card:
        raise HTTPException(status_code=404, detail="Asset card not found in local DB.")
    return card


@asset_cards_router.get("/api/asset-cards/{asset_id}/history")
def local_asset_card_history(asset_id: str, limit: int = 20) -> dict[str, Any]:
    return {"asset_id": asset_id, "items": cards_repo.get_asset_card_history(asset_id, limit=limit)}


@asset_cards_router.get("/api/asset-cards/{asset_id}/configuration/tree")
def local_asset_card_configuration_tree(
    asset_id: str,
    parent_path: str | None = None,
    limit: int = 200,
) -> dict[str, Any]:
    tree = tree_repo.list_asset_card_configuration_tree(asset_id, parent_path=parent_path, limit=limit)
    if tree is None:
        raise HTTPException(status_code=404, detail="Asset card not found in local DB.")
    return tree


@asset_cards_router.get("/api/asset-cards/{asset_id}/configuration/detail")
def local_asset_card_configuration_detail(
    asset_id: str,
    path: str = "asset",
    kind: str | None = None,
    limit: int = 200,
    offset: int = 0,
) -> dict[str, Any]:
    detail = tree_repo.get_asset_card_configuration_detail(asset_id, path=path, kind=kind, limit=limit, offset=offset)
    if detail is None:
        raise HTTPException(status_code=404, detail="Asset card not found in local DB.")
    return detail


@asset_cards_router.get("/api/asset-cards/{asset_id}/vulnerabilities/wazuh-cti")
def local_asset_wazuh_cti_matches(asset_id: str, additional_only: bool = False) -> dict[str, Any]:
    result = load_asset_assessment(asset_id, additional_only=additional_only)
    if result is None:
        raise HTTPException(status_code=404, detail="Карточка актива не найдена.")
    return result


@asset_cards_router.get("/api/asset-cards/{asset_id}/vulnerabilities/circl")
def local_asset_circl_matches(asset_id: str, additional_only: bool = False) -> dict[str, Any]:
    result = load_asset_assessment(asset_id, additional_only=additional_only, source="circl")
    if result is None:
        raise HTTPException(status_code=404, detail="Карточка актива не найдена.")
    return result


@asset_cards_router.get("/api/asset-cards/{asset_id}/vulnerabilities/groups")
def local_asset_card_vulnerability_groups(asset_id: str) -> dict[str, Any]:
    groups = vulnerabilities_repo.list_asset_card_vulnerability_groups(asset_id)
    if groups is None:
        raise HTTPException(status_code=404, detail="Asset card not found in local DB.")
    return groups


@asset_cards_router.get("/api/asset-cards/{asset_id}/vulnerabilities/findings")
def local_asset_card_vulnerability_findings(
    asset_id: str,
    source: str,
    collection_id: str,
    limit: int = 100,
    offset: int = 0,
) -> dict[str, Any]:
    try:
        findings = vulnerabilities_repo.list_asset_card_vulnerability_findings(
            asset_id,
            source=source,
            collection_id=collection_id,
            limit=limit,
            offset=offset,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail={"code": "INVALID_ASSET_CARD_FINDINGS_QUERY", "message": str(exc)}) from exc
    if findings is None:
        raise HTTPException(status_code=404, detail="Asset card not found in local DB.")
    return findings


@asset_cards_router.get("/api/asset-cards/{asset_id}")
def local_asset_card(
    asset_id: str,
    section: Literal["full", "summary", "configuration", "vulnerabilities"] = "full",
) -> dict[str, Any]:
    card = ports().CONTAINER.services.asset_cards.get(asset_id, section=section)
    if not card:
        raise HTTPException(status_code=404, detail="Asset card not found in local DB.")
    return card


@asset_cards_router.put("/api/asset-cards/{asset_id}")
def update_local_asset_card(asset_id: str, payload: AssetCardUpdateRequest) -> dict[str, Any]:
    return legacy_http(AssetCommands(ports()).update_local_asset_card)(asset_id, payload)


@asset_cards_router.delete("/api/asset-cards/{asset_id}")
def delete_local_asset_card(asset_id: str) -> dict[str, Any]:
    return legacy_http(AssetCommands(ports()).delete_local_asset_card)(asset_id)
