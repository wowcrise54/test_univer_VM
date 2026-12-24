from __future__ import annotations

import csv
import io
import os
import uuid
from collections.abc import Iterator
from typing import Any, Literal

import psycopg
import requests
from fastapi import BackgroundTasks, HTTPException
from fastapi.responses import StreamingResponse

from ..core.ports import ApiPassportsPorts, Provider, unbound
from ..mpvm.client_base import MpVmApiError
from ..mpvm.common import http_error
from ..mpvm.endpoints import VULNER_PASSPORT_PDQL
from ..mpvm_identity import binding
from ..persistence import connection, schema
from ..repositories import circl, circl_osv, passport_refresh
from ..repositories.asset_cards import passport_links as passport_links_repo
from ..repositories.passports import catalog as catalog_repo
from ..repositories.passports import detail_jobs as detail_jobs_repo
from ..repositories.passports import details as details_repo
from ..repositories.passports.wazuh_cti import iter_refresh_failures
from ..services import wazuh_cti
from ..services.execution_mode import forward
from ..services.vulnerability_passport_jobs import (
    _execute_vulnerability_passport_query,
    run_vulnerability_passport_refresh_job,
    run_wazuh_cti_passport_refresh_job,
)
from .routers import passports_router
from .schemas import VulnerabilityPassportQueryRequest

ports: Provider[ApiPassportsPorts] = unbound


@passports_router.post("/api/vulnerability-passports/query")
def query_vulnerability_passports(
    payload: VulnerabilityPassportQueryRequest,
    background_tasks: BackgroundTasks,
) -> dict[str, Any]:
    return _execute_vulnerability_passport_query(payload, background_tasks)


@passports_router.post("/api/vulnerability-passports/refresh-jobs", status_code=202)
def create_vulnerability_passport_refresh_job(
    background_tasks: BackgroundTasks, source: Literal["mpvm", "wazuh-cti"] = "mpvm",
) -> dict[str, Any]:
    deps = ports()
    if source == "mpvm":
        deps.require_mpvm()
    active_detail = detail_jobs_repo.get_active_vulnerability_passport_detail_job()
    if active_detail:
        raise HTTPException(status_code=409, detail={"message": "Загрузка деталей паспортов уже выполняется.", "job": active_detail})
    payload = VulnerabilityPassportQueryRequest(
        pdql=VULNER_PASSPORT_PDQL,
        utc_offset=os.getenv("MPVM_UTC_OFFSET") or os.getenv("MP10_UTC_OFFSET") or "+05:00",
        limit=None, batch_size=5000, save_to_db=True, load_details=True,
    ) if source == "mpvm" else None
    operation_id = str(uuid.uuid4())
    request = payload.model_dump() if payload else {"source": source}
    try:
        if payload and forward():
            return {"job": passport_refresh.create(operation_id, request, identity=binding())}
        operation = passport_refresh.create(operation_id, request)
    except psycopg.errors.UniqueViolation as exc:
        raise HTTPException(status_code=409, detail={"message": "Обновление паспортов уже выполняется.", "job": passport_refresh.latest()}) from exc
    cancel_event = deps.CONTAINER.operation_runner.cancellations.register("passport-refresh", operation_id)
    if payload:
        background_tasks.add_task(run_vulnerability_passport_refresh_job, operation_id, payload, cancel_event)
    else:
        background_tasks.add_task(run_wazuh_cti_passport_refresh_job, operation_id, cancel_event)
    return {"job": operation}


@passports_router.get("/api/vulnerability-passports/refresh-jobs/latest")
def latest_vulnerability_passport_refresh_job() -> dict[str, Any]:
    return {"job": passport_refresh.latest()}


@passports_router.get("/api/vulnerability-passports/refresh-jobs/{operation_id}")
def vulnerability_passport_refresh_job(operation_id: str) -> dict[str, Any]:
    job = passport_refresh.get(operation_id)
    if not job:
        raise HTTPException(status_code=404, detail="Passport refresh job not found.")
    return job


@passports_router.post("/api/vulnerability-passports/refresh-jobs/{operation_id}/cancel")
def cancel_vulnerability_passport_refresh_job(operation_id: str) -> dict[str, Any]:
    job = passport_refresh.get(operation_id)
    if not job:
        raise HTTPException(status_code=404, detail="Passport refresh job not found.")
    ports().CONTAINER.operation_runner.cancellations.cancel("passport-refresh", operation_id)
    return passport_refresh.request_cancel(operation_id) or job


@passports_router.get("/api/vulnerability-passports/refresh-jobs/{operation_id}/wazuh-errors.csv")
def export_wazuh_refresh_errors(operation_id: str) -> StreamingResponse:
    job = passport_refresh.get(operation_id)
    if not job or job["request"].get("source") != "wazuh-cti":
        raise HTTPException(status_code=404, detail="Задача обновления Wazuh CTI не найдена.")

    def rows() -> Iterator[str]:
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(("cve", "status_code", "attempts", "reason"))
        yield "\ufeff" + buffer.getvalue()
        for failure in iter_refresh_failures(operation_id):
            buffer.seek(0)
            buffer.truncate(0)
            reason = failure["reason"]
            if reason.lstrip().startswith(("=", "+", "-", "@")):
                reason = "'" + reason
            writer.writerow((
                failure["passport_id"].removeprefix("wazuh-cti:"),
                failure["status_code"], failure["attempts"], reason,
            ))
            yield buffer.getvalue()

    return StreamingResponse(
        rows(), media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="wazuh-cti-errors.csv"'},
    )


@passports_router.post("/api/vulnerability-passports/trending/refresh")
def refresh_trending_vulnerability_passports() -> dict[str, Any]:
    deps = ports()
    client, token = deps.require_mpvm()
    try:
        return deps.sync_trending_vulnerability_passports(
            client=client,
            token=token,
            utc_offset=os.getenv("MPVM_UTC_OFFSET") or "+05:00",
            batch_size=5000,
            reconcile_links=True,
        )
    except (MpVmApiError, requests.RequestException, ValueError) as exc:
        raise http_error(exc) from exc


@passports_router.get("/api/vulnerability-passports/local")
def local_vulnerability_passports(
    q: str | None = None,
    severity: str | None = None,
    pdql_token: str | None = None,
    limit: int = 50,
    offset: int = 0,
    sort_by: str | None = None,
    sort_dir: Literal["asc", "desc"] | None = None,
) -> dict[str, Any]:
    try:
        return ports().CONTAINER.services.passports.list(
            q=q, severity=severity, pdql_token=pdql_token, limit=limit, offset=offset,
            sort_by=sort_by, sort_dir=sort_dir,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail={"code": "INVALID_SORT", "message": str(exc)}) from exc


@passports_router.get("/api/vulnerability-passports/detail-jobs/active")
def active_vulnerability_passport_detail_job() -> dict[str, Any]:
    return {"job": detail_jobs_repo.get_active_vulnerability_passport_detail_job()}


@passports_router.get("/api/vulnerability-passports/detail-jobs/{job_id}")
def vulnerability_passport_detail_job(job_id: str) -> dict[str, Any]:
    job = detail_jobs_repo.get_vulnerability_passport_detail_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Vulnerability passport detail job not found.")
    return job


@passports_router.post("/api/vulnerability-passports/detail-jobs/{job_id}/cancel")
def cancel_vulnerability_passport_detail_job(job_id: str) -> dict[str, Any]:
    current = detail_jobs_repo.get_vulnerability_passport_detail_job(job_id)
    if not current:
        raise HTTPException(status_code=404, detail="Vulnerability passport detail job not found.")
    if current["status"] not in {"queued", "running", "cancelling"}:
        return current
    job = detail_jobs_repo.request_vulnerability_passport_detail_job_cancel(job_id) or current
    ports().CONTAINER.operation_runner.cancellations.cancel("passport-detail", job_id)
    return job


@passports_router.get("/api/vulnerability-passports/{passport_id}/asset-links")
def vulnerability_passport_asset_links(passport_id: str) -> dict[str, Any]:
    return {
        "passport_id": passport_id,
        "rows": passport_links_repo.list_asset_card_links_for_vulnerability_passport(passport_id),
    }


@passports_router.get("/api/vulnerability-passports/circl/status")
def circl_sync_status() -> dict[str, Any]:
    schema.init_db()
    with connection.connect() as conn:
        sources = circl_osv.statuses(conn)
        return {**circl.state(conn), "osv": [s for s in sources if s["source"].startswith("osv_")],
                "advisories": sources}


@passports_router.get("/api/vulnerability-passports/{passport_id}")
def vulnerability_passport(passport_id: str) -> dict[str, Any]:
    deps = ports()
    local = deps.CONTAINER.services.passports.get(passport_id)
    if local and local.get("raw_detail"):
        return {"id": passport_id, "raw": local["raw_detail"], "source": "db", "passport": local}
    if passport_id.startswith("circl:"):
        raise HTTPException(status_code=404, detail="Паспорт CIRCL не найден.")
    if wazuh_cti.PASSPORT_ID.fullmatch(passport_id):
        if not local:
            raise HTTPException(status_code=404, detail="Паспорт Wazuh CTI не найден.")
        wazuh_passport = wazuh_cti.refresh_passport(passport_id)
        wazuh_passport = catalog_repo.get_vulnerability_passport(passport_id) or wazuh_passport
        return {"id": passport_id, "raw": wazuh_passport["raw_detail"], "source": "wazuh-cti", "passport": wazuh_passport}
    if local and local.get("circl"):
        return {"id": passport_id, "raw": local["raw_record"], "source": "db", "passport": local}

    client, token = deps.require_mpvm()
    try:
        raw_response = client.get_vulnerability_passport(token, passport_id)
    except (MpVmApiError, requests.RequestException) as exc:
        raise http_error(exc) from exc
    saved = details_repo.upsert_vulnerability_passport_detail(passport_id, raw_response)
    if local and (local.get("osv_advisories") or local.get("vendor_advisories")):
        saved = catalog_repo.get_vulnerability_passport(passport_id) or saved
    return {"id": passport_id, "raw": raw_response, "source": "mpvm", "passport": saved}


@passports_router.put("/api/vulnerability-passports/{passport_id}")
def update_vulnerability_passport(passport_id: str) -> dict[str, Any]:
    local = catalog_repo.get_vulnerability_passport(passport_id)
    if not local:
        raise HTTPException(status_code=404, detail="Vulnerability passport not found in local DB.")
    if passport_id.startswith("circl:"):
        return {"id": passport_id, "raw": local["raw_detail"], "source": "db", "passport": local, "updated": False}
    if wazuh_cti.PASSPORT_ID.fullmatch(passport_id):
        wazuh_passport = wazuh_cti.refresh_passport(passport_id)
        wazuh_passport = catalog_repo.get_vulnerability_passport(passport_id) or wazuh_passport
        return {
            "id": passport_id, "raw": wazuh_passport["raw_detail"], "source": "wazuh-cti",
            "passport": wazuh_passport, "updated": True,
        }

    client, token = ports().require_mpvm()
    try:
        raw_response = client.get_vulnerability_passport(token, passport_id)
    except (MpVmApiError, requests.RequestException) as exc:
        raise http_error(exc) from exc

    saved = details_repo.upsert_vulnerability_passport_detail(passport_id, raw_response)
    if local.get("osv_advisories") or local.get("vendor_advisories") or local.get("circl"):
        saved = catalog_repo.get_vulnerability_passport(passport_id) or saved
    return {
        "id": passport_id,
        "raw": raw_response,
        "source": "mpvm",
        "passport": saved,
        "updated": True,
    }


@passports_router.delete("/api/vulnerability-passports/{passport_id}")
def delete_vulnerability_passport(passport_id: str) -> dict[str, Any]:
    if not catalog_repo.delete_vulnerability_passport(passport_id):
        raise HTTPException(status_code=404, detail="Vulnerability passport not found in local DB.")
    return {"id": passport_id, "deleted": True}
