from __future__ import annotations

import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

import psycopg
import requests

from ...core.ports import ApiAssetCardsPorts
from ...core.tasks import TaskSink
from ...diagnostics import log_event, new_trace_id
from ...domain.errors import ServiceError
from ...mpvm.asset_metadata import (
    dedupe_asset_candidates,
    normalize_asset_candidate_record,
    sanitize_asset_card_for_response,
)
from ...mpvm.client_base import MpVmApiError
from ...mpvm.common import request_error
from ...mpvm.docker_vulnerabilities import validate_docker_vulnerability_pdql
from ...mpvm_identity import binding
from ...repositories import operations as operations_repo
from ...repositories.asset_cards import build_jobs as build_jobs_repo
from ...repositories.asset_cards import cards as cards_repo
from ...repositories.asset_cards import guard
from ...repositories.external_operations import ReviewRequired
from ...services.asset_card_build_jobs import register_asset_card_build_job
from ...services.execution_mode import external, forward, invoke
from .contracts import (
    AssetCardAssetQueryRequest,
    AssetCardBuildBatchJobRequest,
    AssetCardBuildJobRequest,
    AssetCardBuildRequest,
    AssetCardUpdateRequest,
)


@contextmanager
def _exclusive_card(asset_id: str) -> Iterator[None]:
    try:
        with guard.hold([asset_id]), guard.build_slot():
            yield
    except (guard.AssetBusy, ReviewRequired) as exc:
        raise ServiceError(status_code=409, detail=str(exc)) from exc


@dataclass(frozen=True, slots=True)
class AssetCommands:
    deps: ApiAssetCardsPorts

    def query_asset_card_assets(self, payload: AssetCardAssetQueryRequest) -> dict[str, Any]:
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
            records, raw_response = deps.fetch_asset_grid_records(
                client=client,
                token=token,
                pdql_token=pdql_token,
                limit=payload.limit,
                batch_size=payload.batch_size,
            )
        except (MpVmApiError, requests.RequestException) as exc:
            raise request_error(exc) from exc

        normalized = dedupe_asset_candidates([normalize_asset_candidate_record(record) for record in records])
        return {
            "pdql": payload.pdql,
            "pdql_token": pdql_token,
            "limit": payload.limit,
            "batch_size": payload.batch_size,
            "total": len(normalized),
            "records": normalized,
            "raw": raw_response,
        }

    def build_asset_card_endpoint(self, payload: AssetCardBuildRequest) -> dict[str, Any]:
        if forward():
            return invoke("build", payload)
        deps = self.deps
        client, token = deps.require_mpvm()
        asset_id = payload.asset_id.strip()
        if not asset_id:
            raise ServiceError(status_code=422, detail="asset_id is required")
        docker_pdql = validate_docker_vulnerability_pdql(payload.docker_vulnerability_pdql)

        with _exclusive_card(asset_id):
            try:
                card = deps.build_asset_card(
                    client=client,
                    token=token,
                    asset_id=asset_id,
                    timeline_timestamp=payload.timeline_timestamp,
                    limit_per_collection=payload.limit_per_collection,
                    max_items_per_collection=payload.max_items_per_collection,
                    max_depth=payload.max_depth,
                    docker_vulnerability_pdql=docker_pdql,
                )
            except (MpVmApiError, requests.RequestException) as exc:
                raise request_error(exc) from exc

            saved_card = cards_repo.upsert_asset_card(card) if payload.save_to_db else None
            if saved_card is not None and (card.get("stats") or {}).get("complete") is not False:
                deps.CONTAINER.services.remediation.reconcile_asset(str(saved_card["asset_id"]))
                deps.capture_vulnerability_snapshot(
                    "asset_card_build",
                    deps.current_trace_id() or str(uuid.uuid4()),
                )
            return {
                "asset_id": asset_id,
                "card": sanitize_asset_card_for_response(card),
                "saved_card": saved_card,
                "saved": saved_card is not None,
            }

    def create_asset_card_build_job(
        self,
        payload: AssetCardBuildJobRequest,
        background_tasks: TaskSink,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        deps = self.deps
        clean_idempotency_key = idempotency_key if isinstance(idempotency_key, str) else None
        replay = operations_repo.get_operation_by_idempotency_key(clean_idempotency_key)
        if replay and replay.get("kind") == "asset_card_build":
            replay_job = build_jobs_repo.get_asset_card_build_job(replay["source_id"])
            return {"job": replay_job, "operation": replay, "idempotent_replay": True}
        asset_id = payload.asset_id.strip()
        if not asset_id:
            raise ServiceError(status_code=422, detail="asset_id is required")
        docker_pdql = validate_docker_vulnerability_pdql(payload.docker_vulnerability_pdql)
        active_job = build_jobs_repo.get_active_asset_card_build_job()
        if active_job:
            raise ServiceError(
                status_code=409,
                detail={"message": "An asset card build is already running.", "job": active_job},
            )
        client, token = deps.require_mpvm()
        request = payload.model_dump()
        request["asset_id"] = asset_id
        request["docker_vulnerability_pdql"] = docker_pdql
        job_id = str(uuid.uuid4())
        trace_id = deps.current_trace_id() or new_trace_id()
        try:
            job = build_jobs_repo.create_asset_card_build_job(
                job_id,
                trace_id=trace_id,
                asset_id=asset_id,
                operation="refresh" if cards_repo.asset_card_exists(asset_id) else "create",
                request=request,
                idempotency_key=clean_idempotency_key,
                execution_identity=binding() if external() else None,
            )
        except psycopg.errors.UniqueViolation as exc:
            raise ServiceError(
                status_code=409,
                detail={
                    "message": "An asset card build is already running.",
                    "job": build_jobs_repo.get_active_asset_card_build_job(),
                },
            ) from exc
        if job is None:
            raise ServiceError(
                status_code=409,
                detail={
                    "message": "An asset card build is already running.",
                    "job": build_jobs_repo.get_active_asset_card_build_job(),
                },
            )
        if not external():
            cancel_event = register_asset_card_build_job(job_id)
            background_tasks.add_task(
                deps.run_asset_card_build_job,
                job_id=job_id,
                auth=client.auth,
                token=token,
                request=request,
                cancel_event=cancel_event,
                trace_id=trace_id,
            )
        log_event(
            "asset-card-build",
            "build.scheduled",
            trace_id=trace_id,
            job_id=job_id,
            asset_id=asset_id,
            operation=job.get("operation"),
        )
        return {"job": job, "operation_id": job_id}

    def create_asset_card_build_jobs_batch(
        self,
        payload: AssetCardBuildBatchJobRequest,
        background_tasks: TaskSink,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        deps = self.deps
        clean_idempotency_key = idempotency_key if isinstance(idempotency_key, str) else None
        replay = operations_repo.get_operation_by_idempotency_key(clean_idempotency_key)
        if replay and replay.get("kind") == "asset_card_build_batch":
            job_ids = (replay.get("result") or {}).get("job_ids") or []
            jobs: Any = [build_jobs_repo.get_asset_card_build_job(str(job_id)) for job_id in job_ids]
            if all(jobs):
                return {"jobs": jobs, "idempotent_replay": True}

        client, token = deps.require_mpvm()
        docker_pdql = validate_docker_vulnerability_pdql(payload.docker_vulnerability_pdql)
        batch_id = str(uuid.uuid4())
        trace_id = deps.current_trace_id() or new_trace_id()
        base_request = payload.model_dump(exclude={"asset_ids"})
        base_request["docker_vulnerability_pdql"] = docker_pdql
        specs: list[dict[str, Any]] = []
        requests_by_job_id: dict[str, dict[str, Any]] = {}
        for asset_id in payload.asset_ids:
            job_id = str(uuid.uuid4())
            request = {**base_request, "asset_id": asset_id, "batch_id": batch_id}
            requests_by_job_id[job_id] = request
            specs.append(
                {
                    "job_id": job_id,
                    "trace_id": trace_id,
                    "asset_id": asset_id,
                    "operation": "refresh" if cards_repo.asset_card_exists(asset_id) else "create",
                    "request": request,
                }
            )

        try:
            jobs = build_jobs_repo.create_asset_card_build_jobs(
                specs,
                execution_identity=binding() if external() else None,
                batch_operation={
                    "operation_id": batch_id,
                    "source_id": batch_id,
                    "trace_id": trace_id,
                    "idempotency_key": clean_idempotency_key,
                    "request": {**base_request, "asset_ids": payload.asset_ids},
                },
            )
        except psycopg.errors.UniqueViolation as exc:
            replay = operations_repo.get_operation_by_idempotency_key(clean_idempotency_key)
            if replay and replay.get("kind") == "asset_card_build_batch":
                job_ids = (replay.get("result") or {}).get("job_ids") or []
                replay_jobs = [build_jobs_repo.get_asset_card_build_job(str(job_id)) for job_id in job_ids]
                if all(replay_jobs):
                    return {"jobs": replay_jobs, "idempotent_replay": True}
            raise ServiceError(
                status_code=409,
                detail={
                    "code": "ASSET_CARD_BUILD_CAPACITY_EXCEEDED",
                    "message": "Asset card build capacity is unavailable.",
                },
            ) from exc
        if not jobs or len(jobs) != len(specs):
            raise ServiceError(
                status_code=409,
                detail={
                    "code": "ASSET_CARD_BUILD_CAPACITY_EXCEEDED",
                    "message": "Asset card build capacity is unavailable.",
                },
            )

        if not external():
            cancel_events = {
                spec["job_id"]: register_asset_card_build_job(spec["job_id"])
                for spec in specs
            }
            background_tasks.add_task(
                deps.run_asset_card_build_jobs,
                jobs=specs,
                auth=client.auth,
                token=token,
                requests=[requests_by_job_id[spec["job_id"]] for spec in specs],
                cancel_events=cancel_events,
                trace_id=trace_id,
            )
        log_event(
            "asset-card-build",
            "batch.scheduled",
            trace_id=trace_id,
            batch_id=batch_id,
            job_ids=[spec["job_id"] for spec in specs],
            asset_ids=payload.asset_ids,
        )
        return {"jobs": jobs}

    def cancel_asset_card_build_job(self, job_id: str) -> dict[str, Any]:
        current = build_jobs_repo.get_asset_card_build_job(job_id)
        if not current:
            raise ServiceError(status_code=404, detail="Asset card build job not found.")
        if current["status"] not in {"queued", "running", "cancelling"}:
            return current
        job = build_jobs_repo.request_asset_card_build_job_cancel(job_id) or current
        self.deps.CONTAINER.operation_runner.cancellations.cancel("asset-card", job_id)
        log_event(
            "asset-card-build",
            "build.cancel.requested",
            trace_id=job.get("trace_id"),
            job_id=job_id,
            asset_id=job.get("asset_id"),
            status=job.get("status"),
        )
        return job

    def update_local_asset_card(self, asset_id: str, payload: AssetCardUpdateRequest) -> dict[str, Any]:
        deps = self.deps
        if not cards_repo.asset_card_exists(asset_id):
            raise ServiceError(status_code=404, detail="Asset card not found in local DB.")

        client, token = deps.require_mpvm()
        docker_pdql = validate_docker_vulnerability_pdql(payload.docker_vulnerability_pdql)
        with _exclusive_card(asset_id):
            try:
                card = deps.build_asset_card(
                    client=client,
                    token=token,
                    asset_id=asset_id,
                    timeline_timestamp=payload.timeline_timestamp,
                    limit_per_collection=payload.limit_per_collection,
                    max_items_per_collection=payload.max_items_per_collection,
                    max_depth=payload.max_depth,
                    docker_vulnerability_pdql=docker_pdql,
                )
            except (MpVmApiError, requests.RequestException) as exc:
                raise request_error(exc) from exc

            saved_card = cards_repo.upsert_asset_card(card)
            if (card.get("stats") or {}).get("complete") is False:
                raise ServiceError(status_code=409, detail="Неполная сборка. Предыдущая карточка не заменена.")
            if not saved_card:
                raise ServiceError(status_code=500, detail="Updated asset card could not be saved.")
            deps.CONTAINER.services.remediation.reconcile_asset(str(saved_card["asset_id"]))
            deps.capture_vulnerability_snapshot(
                "asset_card_update",
                deps.current_trace_id() or str(uuid.uuid4()),
            )
            return {
                "asset_id": asset_id,
                "card": sanitize_asset_card_for_response(card),
                "saved_card": saved_card,
                "updated": True,
            }

    def delete_local_asset_card(self, asset_id: str) -> dict[str, Any]:
        deps = self.deps
        try:
            deleted = cards_repo.delete_asset_card(asset_id)
        except (guard.AssetBusy, ReviewRequired) as exc:
            raise ServiceError(status_code=409, detail=str(exc)) from exc
        if not deleted:
            raise ServiceError(status_code=404, detail="Asset card not found in local DB.")
        deps.capture_vulnerability_snapshot(
            "asset_card_delete",
            deps.current_trace_id() or str(uuid.uuid4()),
        )
        return {"asset_id": asset_id, "deleted": True}
