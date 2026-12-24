from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator
from pydantic_core import PydanticCustomError

from ..contracts import (
    ASSET_CARD_MAX_DEPTH as ASSET_CARD_MAX_DEPTH,
)
from ..contracts import (
    AssetCardFieldQueryRequest as AssetCardFieldQueryRequest,
)
from ..contracts import (
    AssetCardRefreshScanRequest as AssetCardRefreshScanRequest,
)
from ..contracts import (
    DeleteScannerTaskRequest as DeleteScannerTaskRequest,
)
from ..contracts import (
    DeniedScanPeriod as DeniedScanPeriod,
)
from ..contracts import (
    DeniedScanSettings as DeniedScanSettings,
)
from ..contracts import (
    PdqlExportRequest as PdqlExportRequest,
)
from ..contracts import (
    ScannerTaskRequest as ScannerTaskRequest,
)
from ..contracts import (
    ScheduleType as ScheduleType,
)
from ..contracts import (
    StartScannerTaskRequest as StartScannerTaskRequest,
)
from ..contracts import (
    TaskTriggerParameters as TaskTriggerParameters,
)
from ..contracts import (
    VulnerabilityPassportQueryRequest as VulnerabilityPassportQueryRequest,
)
from ..contracts import (
    Weekday as Weekday,
)
from ..mpvm.endpoints import ASSET_CARD_PDQL, DOCKER_VULNERABILITY_PDQL


class ConnectionRequest(BaseModel):
    api_url: str
    token_url: str | None = None
    username: str | None = None
    password: str | None = None
    client_id: str = "mpx"
    client_secret: str | None = None
    scope: str = "authorization offline_access mpx.api ptkb.api"
    access_token: str | None = None
    verify_tls: bool = True
    timeout: float = 120


class AssetGroupCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    description: str = Field(default="", max_length=2000)
    parent_id: str | None = None
    query: dict[str, Any]

    @field_validator("name")
    @classmethod
    def strip_required_value(cls, value: str) -> str:
        clean = value.strip()
        if not clean:
            raise ValueError("value must not be blank")
        return clean


class AssetGroupUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=255)
    description: str | None = Field(default=None, max_length=2000)
    parent_id: str | None = None
    query: dict[str, Any] | None = None


class AssetGroupPreviewRequest(BaseModel):
    query: dict[str, Any]
    limit: int = Field(default=50, ge=1, le=500)


class AssetCardPresetQueryRequest(BaseModel):
    os_name: str | None = Field(default=None, max_length=500)
    os_version: str | None = Field(default=None, max_length=500)
    os_version_like: str | None = Field(default=None, max_length=500)
    software_version: str | None = Field(default=None, max_length=500)
    software_name: str | None = Field(default=None, max_length=500)
    software_version_like: str | None = Field(default=None, max_length=500)
    vendor: str | None = Field(default=None, max_length=500)
    limit: int = Field(default=100, ge=1, le=500)
    offset: int = Field(default=0, ge=0)


class AssetGroupOverrideRequest(BaseModel):
    action: Literal["include", "exclude"]


class AssetGroupBulkActionRequest(BaseModel):
    group_ids: list[str] = Field(min_length=1, max_length=200)
    action: Literal["evaluate", "archive"]


class AssetGroupFromVulnerabilityRequest(BaseModel):
    selector: str = Field(min_length=1, max_length=2000)
    name: str = Field(min_length=1, max_length=255)
    description: str = Field(default="", max_length=2000)
    parent_id: str | None = None


class AssetGroupWorkflowRequest(BaseModel):
    template_task_id: str | None = None
    start_options: StartScannerTaskRequest = Field(default_factory=StartScannerTaskRequest)


class AssetCardBulkRefreshRequest(BaseModel):
    selection: Literal["all", "stale"] = "all"
    template_task_id: str | None = None
    max_assets: int | None = Field(default=None, gt=0)
    parallelism: int | None = Field(default=None, gt=0, le=10)
    start_options: StartScannerTaskRequest = Field(default_factory=StartScannerTaskRequest)


class CsvTextImportRequest(BaseModel):
    csv_text: str
    source: str = "manual_text"
    pdql: str | None = None
    csv_filename: str | None = None


class VulnerabilityReportRequest(BaseModel):
    asset_ids: list[str] = Field(default_factory=list)

    @field_validator("asset_ids", mode="before")
    @classmethod
    def normalize_asset_ids(cls, value: Any) -> list[str]:
        if value is None:
            return []
        if not isinstance(value, list):
            raise ValueError("asset_ids must be a list")
        normalized: list[str] = []
        seen: set[str] = set()
        for raw in value:
            if not isinstance(raw, str):
                raise ValueError("asset_ids must contain strings")
            asset_id = raw.strip()
            if not asset_id or asset_id in seen:
                continue
            seen.add(asset_id)
            normalized.append(asset_id)
            if len(normalized) > 5000:
                raise ValueError("asset_ids must contain no more than 5000 unique values")
        return normalized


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


class VulnerabilityXlsxReportRequest(BaseModel):
    asset_id: str = Field(min_length=1, max_length=500)

    @field_validator("asset_id")
    @classmethod
    def normalize_asset_id(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("asset_id must not be empty")
        return normalized


class AssetCardUpdateRequest(BaseModel):
    timeline_timestamp: int | None = None
    limit_per_collection: int = Field(default=5000, ge=1, le=5000)
    max_items_per_collection: int = Field(default=5000, ge=1, le=50000)
    max_depth: int = Field(default=ASSET_CARD_MAX_DEPTH, ge=0, le=ASSET_CARD_MAX_DEPTH)
    docker_vulnerability_pdql: str = DOCKER_VULNERABILITY_PDQL


class FrontendDiagnosticEvent(BaseModel):
    event: str = Field(min_length=1, max_length=128)
    level: Literal["debug", "info", "warning", "error"] = "info"
    timestamp: str | None = Field(default=None, max_length=64)
    trace_id: str | None = Field(default=None, max_length=128)
    request_id: str | None = Field(default=None, max_length=128)
    url: str | None = Field(default=None, max_length=2048)
    section: str | None = Field(default=None, max_length=128)
    stack: str | None = Field(default=None, max_length=128000)
    fields: dict[str, Any] = Field(default_factory=dict)


class FrontendDiagnosticBatch(BaseModel):
    events: list[FrontendDiagnosticEvent] = Field(min_length=1, max_length=100)


class SavedViewRequest(BaseModel):
    route: str = Field(min_length=1, max_length=128)
    name: str = Field(min_length=1, max_length=128)
    filters: dict[str, Any] = Field(default_factory=dict)


class AutomationStepRequest(BaseModel):
    step_id: str = Field(min_length=1, max_length=128)
    type: Literal[
        "scanner_task_start", "pdql_export", "passport_sync", "asset_card_build", "asset_query", "notification"
    ]
    config: dict[str, Any] = Field(default_factory=dict)
    condition: dict[str, Any] | None = None
    on_error: Literal["stop", "continue"] = "stop"
    max_retries: int = Field(default=0, ge=0, le=3)


class AutomationRunbookRequest(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    description: str = Field(default="", max_length=2000)
    steps: list[AutomationStepRequest] = Field(min_length=1, max_length=50)


class AutomationPublishRequest(BaseModel):
    confirm_name: str | None = None


class AutomationRunRequest(BaseModel):
    dry_run: bool = False


class AutomationScheduleRequest(BaseModel):
    runbook_id: str
    name: str = Field(min_length=1, max_length=160)
    cron_expression: str = Field(min_length=1, max_length=128)
    timezone: str = Field(default="UTC", min_length=1, max_length=128)
    enabled: bool = True
