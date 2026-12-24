"""Input contracts shared by HTTP, CLI and background workers."""
from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator

from .mpvm.endpoints import SOFTWARE_VULN_PDQL, VULNER_PASSPORT_PDQL

# Практически неограниченная глубина обхода карточки актива: цикличность
# уже отсекается через seen_nodes/seen_collections, поэтому лимит — лишь предохранитель.
ASSET_CARD_MAX_DEPTH = 64


Weekday = Literal["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"]
ScheduleType = Literal[
    "Daily", "Periodic", "RepeatableDaily", "Weekly", "Fortnightly", "Monthly", "CronScheduler"
]


class TaskTriggerParameters(BaseModel):
    model_config = {"extra": "forbid"}

    isEnabled: bool = False
    fromDate: str | None = None
    toDate: str | None = None
    timeZone: str = "+00:00"
    type: ScheduleType = "Daily"
    atTime: str | None = None
    daysOfWeek: list[Weekday] | None = None
    interval: int | None = Field(default=None, ge=1)
    intervalUnit: Literal["Minutes", "Hours", "Days"] | None = None
    startTime: str | None = None
    endTime: str | None = None
    dayOfMonth: int | None = Field(default=None, ge=1, le=31)
    cronExpression: str | None = Field(default=None, max_length=255)

    @model_validator(mode="after")
    def require_schedule_fields(self) -> TaskTriggerParameters:
        if not self.isEnabled:
            return self
        required = {
            "Daily": (self.atTime,),
            "Periodic": (self.interval, self.intervalUnit),
            "RepeatableDaily": (self.interval, self.startTime, self.endTime),
            "Weekly": (self.atTime, self.daysOfWeek),
            "Fortnightly": (self.atTime, self.daysOfWeek),
            "Monthly": (self.atTime, self.dayOfMonth),
            "CronScheduler": (self.cronExpression,),
        }[self.type]
        if any(value is None or value == [] or value == "" for value in required):
            raise ValueError(f"Schedule type {self.type} is missing required fields.")
        return self


class DeniedScanPeriod(BaseModel):
    model_config = {"extra": "forbid"}

    daysOfWeek: list[Weekday] = Field(min_length=1)
    timeZone: str = "+00:00"
    isAllDay: bool = False
    fromTime: str | None = None
    toTime: str | None = None

    @model_validator(mode="after")
    def require_time_range(self) -> DeniedScanPeriod:
        if not self.isAllDay and (not self.fromTime or not self.toTime):
            raise ValueError("A denied scan period requires both fromTime and toTime unless it is all day.")
        return self


class DeniedScanSettings(BaseModel):
    model_config = {"extra": "forbid"}

    isEnabled: bool = False
    periods: list[DeniedScanPeriod] = Field(default_factory=list, max_length=100)

    @model_validator(mode="after")
    def require_enabled_periods(self) -> DeniedScanSettings:
        if self.isEnabled and not self.periods:
            raise ValueError("At least one denied scan period is required when settings are enabled.")
        return self


class ScannerTaskRequest(BaseModel):
    name: str
    description: str | None = ""
    scope_id: str
    profile_id: str
    include_targets: list[str] = Field(default_factory=list)
    exclude_targets: list[str] = Field(default_factory=list)
    agent_ids: list[str] = Field(default_factory=list)
    credential_id: str | None = None
    credential_transport: Literal["windows", "ssh"] = "windows"
    host_discovery_enabled: bool = False
    host_discovery_profile_id: str | None = None
    time_zone: str = "+05:00"
    is_fqdn_priority: bool = True
    trigger_parameters: TaskTriggerParameters | None = None
    denied_scan_settings: DeniedScanSettings | None = None
    raw_payload: dict[str, Any] | None = None


class DeleteScannerTaskRequest(BaseModel):
    mode: Literal["delete_v3", "put_v4", "local_only", "auto"] = "delete_v3"
    put_payload: dict[str, Any] | None = None


class StartScannerTaskRequest(BaseModel):
    precheck_enabled: bool = False
    precheck_profile_id: str | None = None
    precheck_task_prefix: str = "MP VM credential precheck"
    precheck_timeout_minutes: float = Field(default=10, gt=0)
    precheck_max_runtime_minutes: float = Field(default=5, ge=0)
    precheck_poll_seconds: float = Field(default=10, gt=0)
    precheck_jobs_limit: int = Field(default=1000, gt=0)
    wait_for_finish: bool = False
    task_timeout_minutes: float = Field(default=120, gt=0)
    task_poll_seconds: float = Field(default=15, gt=0)
    require_clean_jobs: bool = False
    create_settle_seconds: float = Field(default=30, ge=0)
    skip_validation: bool = False


class AssetCardRefreshScanRequest(BaseModel):
    template_task_id: str | None = None
    start_options: StartScannerTaskRequest = Field(default_factory=StartScannerTaskRequest)


class PdqlExportRequest(BaseModel):
    pdql: str = SOFTWARE_VULN_PDQL
    utc_offset: str | None = "+05:00"
    group_ids: list[str] = Field(default_factory=list)
    asset_ids: list[str] = Field(default_factory=list)
    include_nested_groups: bool = True
    import_results: bool = True
    delete_assets_after_export: bool = True
    delete_timeout_minutes: float = 30
    delete_poll_seconds: float = 10


class VulnerabilityPassportQueryRequest(BaseModel):
    pdql: str = VULNER_PASSPORT_PDQL
    utc_offset: str | None = "+05:00"
    group_ids: list[str] = Field(default_factory=list)
    asset_ids: list[str] = Field(default_factory=list)
    include_nested_groups: bool = True
    limit: int | None = Field(default=None, ge=1)
    batch_size: int = Field(default=5000, ge=1, le=10000)
    save_to_db: bool = True
    load_details: bool = True


class AssetCardFieldQueryRequest(BaseModel):
    query: dict[str, Any]
    sort_by: str = "display_name"
    sort_dir: Literal["asc", "desc"] = "asc"
    limit: int = Field(default=50, ge=1, le=50000)
    offset: int = Field(default=0, ge=0)


