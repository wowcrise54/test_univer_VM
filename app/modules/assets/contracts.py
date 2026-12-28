"""Validated asset commands shared by HTTP and worker adapters."""
from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator
from pydantic_core import PydanticCustomError

from ...contracts import ASSET_CARD_MAX_DEPTH, StartScannerTaskRequest
from ...mpvm.endpoints import ASSET_CARD_PDQL, DOCKER_VULNERABILITY_PDQL


class AssetCardBulkRefreshRequest(BaseModel):
    selection: Literal["all", "stale"] = "all"
    template_task_id: str | None = None
    max_assets: int | None = Field(default=None, gt=0)
    parallelism: int | None = Field(default=None, gt=0, le=10)
    start_options: StartScannerTaskRequest = Field(default_factory=StartScannerTaskRequest)


class AssetCardAssetQueryRequest(BaseModel):
    pdql: str = ASSET_CARD_PDQL
    utc_offset: str | None = "+05:00"
    group_ids: list[str] = Field(default_factory=list)
    asset_ids: list[str] = Field(default_factory=list)
    include_nested_groups: bool = True
    limit: int = Field(default=1001, ge=1, le=50000)
    batch_size: int = Field(default=5000, ge=1, le=10000)


class AssetCardBuildRequest(BaseModel):
    asset_id: str
    timeline_timestamp: int | None = None
    limit_per_collection: int = Field(default=5000, ge=1, le=5000)
    max_items_per_collection: int = Field(default=5000, ge=1, le=50000)
    max_depth: int = Field(default=ASSET_CARD_MAX_DEPTH, ge=0, le=ASSET_CARD_MAX_DEPTH)
    docker_vulnerability_pdql: str = DOCKER_VULNERABILITY_PDQL
    save_to_db: bool = True


class AssetCardBuildJobRequest(BaseModel):
    asset_id: str
    timeline_timestamp: int | None = None
    limit_per_collection: int = Field(default=5000, ge=1, le=5000)
    max_items_per_collection: int = Field(default=5000, ge=1, le=50000)
    max_depth: int = Field(default=ASSET_CARD_MAX_DEPTH, ge=0, le=ASSET_CARD_MAX_DEPTH)
    docker_vulnerability_pdql: str = DOCKER_VULNERABILITY_PDQL


class AssetCardBuildBatchJobRequest(BaseModel):
    asset_ids: list[str]
    timeline_timestamp: int | None = None
    limit_per_collection: int = Field(default=5000, ge=1, le=5000)
    max_items_per_collection: int = Field(default=5000, ge=1, le=50000)
    max_depth: int = Field(default=ASSET_CARD_MAX_DEPTH, ge=0, le=ASSET_CARD_MAX_DEPTH)
    docker_vulnerability_pdql: str = DOCKER_VULNERABILITY_PDQL

    @field_validator("asset_ids", mode="before")
    @classmethod
    def normalize_asset_ids(cls, value: Any) -> list[str]:
        if not isinstance(value, list):
            raise PydanticCustomError("asset_ids_type", "asset_ids must be a list")
        normalized: list[str] = []
        seen: set[str] = set()
        for raw in value:
            if not isinstance(raw, str):
                raise PydanticCustomError("asset_ids_item_type", "asset_ids must contain strings")
            asset_id = raw.strip()
            if not asset_id or asset_id in seen:
                continue
            seen.add(asset_id)
            normalized.append(asset_id)
        if not normalized:
            raise PydanticCustomError(
                "asset_ids_empty",
                "asset_ids must contain at least one non-empty value",
            )
        if len(normalized) > 2:
            raise PydanticCustomError(
                "asset_ids_limit",
                "asset_ids must contain no more than 2 unique values",
            )
        return normalized


class AssetCardUpdateRequest(BaseModel):
    timeline_timestamp: int | None = None
    limit_per_collection: int = Field(default=5000, ge=1, le=5000)
    max_items_per_collection: int = Field(default=5000, ge=1, le=50000)
    max_depth: int = Field(default=ASSET_CARD_MAX_DEPTH, ge=0, le=ASSET_CARD_MAX_DEPTH)
    docker_vulnerability_pdql: str = DOCKER_VULNERABILITY_PDQL
