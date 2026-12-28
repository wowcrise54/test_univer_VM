"""Explicit dependencies supplied by the application composition root."""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, TypeVar

if TYPE_CHECKING:
    from logging import Logger
    from pathlib import Path
    from threading import BoundedSemaphore, Lock

    from ..automations import AutomationRepository
    from .config import Settings
    from .container import AppContainer, RuntimeSession


T = TypeVar("T")
Provider = Callable[[], T]


class Bindings:
    """Immutable constructor wiring per application, including background tasks."""

    def __init__(self, providers: Mapping[type[Any], Provider[Any]]) -> None:
        self._providers = MappingProxyType(dict(providers))

    def resolve(self, contract: type[T]) -> T:
        return self._providers[contract]()

    @property
    def contracts(self) -> tuple[type[Any], ...]:
        return tuple(self._providers)

    @contextmanager
    def scope(self) -> Iterator[None]:
        marker = _active.set(self)
        try:
            yield
        finally:
            _active.reset(marker)


_active: ContextVar[Bindings | None] = ContextVar("application_bindings", default=None)
_process: Bindings | None = None


def install_process(bindings: Bindings) -> None:
    """Only the process entry point publishes a fallback for legacy call sites."""
    global _process
    if _process is not None and _process is not bindings:
        raise RuntimeError("The process application is already configured")
    _process = bindings


def provider[T](contract: type[T], *, fallback: Provider[T] | None = None) -> Provider[T]:
    def resolve() -> T:
        bindings = _active.get() or _process
        if bindings is None:
            if fallback is not None:
                return fallback()
            raise RuntimeError("Service dependencies have not been configured")
        return bindings.resolve(contract)

    return resolve


@dataclass(slots=True)
class RuntimeState:
    MPVM_ENV_CONNECT_ERROR: str | None = None
    MPVM_ENV_CONNECT_RETRY_AFTER: float = 0.0
    DATABASE_STARTUP_ERROR: str | None = None


@dataclass(frozen=True, slots=True)
class ApiAssetCardsPorts:
    build_asset_card: Callable[..., Any]
    capture_vulnerability_snapshot: Callable[..., Any]
    CONTAINER: AppContainer
    current_trace_id: Callable[..., Any]
    DOCKER_DYNAMIC_GROUP_ITERATIONS: int
    fetch_asset_grid_records: Callable[..., Any]
    finish_provisional_scan_start_failure: Callable[..., Any]
    require_mpvm: Callable[..., Any]
    resolve_asset_card_refresh_template: Callable[..., Any]
    run_asset_card_build_job: Callable[..., Any]
    run_asset_card_build_jobs: Callable[..., Any]
    schedule_scan_postprocess: Callable[..., Any]
    start_scanner_task_impl: Callable[..., Any]


@dataclass(frozen=True, slots=True)
class ApiAssetQueryPorts:
    CONTAINER: AppContainer
    start_asset_search_backfill: Callable[..., Any]


@dataclass(frozen=True, slots=True)
class ApiAssetsPorts:
    CONTAINER: AppContainer


@dataclass(frozen=True, slots=True)
class ApiAuthPorts:
    SETTINGS: Settings


@dataclass(frozen=True, slots=True)
class ApiAutomationsPorts:
    AUTOMATION_REPOSITORY: AutomationRepository
    cancel_operation: Callable[..., Any]
    get_automation_service: Callable[..., Any]


@dataclass(frozen=True, slots=True)
class ApiImportsExportsPorts:
    decode_csv_bytes: Callable[..., Any]
    EXPORTS_DIR: Path
    require_mpvm: Callable[..., Any]
    SAMPLE_CSV: Path
    SETTINGS: Settings


@dataclass(frozen=True, slots=True)
class ApiMiddlewarePorts:
    AUDITED_PERMISSIONS: set[str]
    current_trace_id: Callable[..., Any]
    log_exception: Callable[..., Any]
    PUBLIC_API_PATHS: set[str]
    SETTINGS: Settings
    UVICORN_LOGGER: Logger


@dataclass(frozen=True, slots=True)
class ApiOperationsPorts:
    cancel_automation_run: Callable[..., Any]
    AUTOMATION_REPOSITORY: AutomationRepository
    cancel_asset_card_build_job: Callable[..., Any]
    cancel_operation: Callable[..., Any]
    cancel_scan_postprocess_run: Callable[..., Any]
    cancel_vulnerability_passport_detail_job: Callable[..., Any]
    cancel_vulnerability_passport_refresh_job: Callable[..., Any]
    CONTAINER: AppContainer
    create_asset_card_build_job: Callable[..., Any]
    current_trace_id: Callable[..., Any]
    get_automation_service: Callable[..., Any]
    query_vulnerability_passports: Callable[..., Any]


@dataclass(frozen=True, slots=True)
class ApiPassportsPorts:
    CONTAINER: AppContainer
    require_mpvm: Callable[..., Any]
    sync_trending_vulnerability_passports: Callable[..., Any]


@dataclass(frozen=True, slots=True)
class ApiScannerTasksPorts:
    CONTAINER: AppContainer
    log_exception: Callable[..., Any]
    require_mpvm: Callable[..., Any]


@dataclass(frozen=True, slots=True)
class ApiSessionPorts:
    state: RuntimeState
    mpvm_session_connected: Callable[..., Any]
    MpVmClient: Callable[..., Any]
    require_mpvm: Callable[..., Any]
    resume_connected_workflows: Callable[..., Any]
    SESSION: RuntimeSession


@dataclass(frozen=True, slots=True)
class ApiSystemPorts:
    state: RuntimeState
    ASSET_CARD_REFRESH_WORKERS: int
    ASSET_CARD_REQUEST_WORKERS: int
    CONTAINER: AppContainer
    PASSPORT_DETAIL_WORKERS: int
    SAMPLE_CSV: Path
    SCAN_ASSET_PROCESS_WORKERS: int
    SCAN_POSTPROCESS_WORKERS: int
    SESSION: RuntimeSession


@dataclass(frozen=True, slots=True)
class ServicesAssetCardBuildJobsPorts:
    ASSET_CARD_BUILD_SEMAPHORE: BoundedSemaphore
    ASSET_CARD_BUILD_WORKERS: int
    ASSET_CARD_REQUEST_WORKERS: int
    build_asset_card: Callable[..., Any]
    capture_vulnerability_snapshot: Callable[..., Any]
    CONTAINER: AppContainer
    log_exception: Callable[..., Any]
    register_asset_card_build_job: Callable[..., Any]
    run_asset_card_build_job: Callable[..., Any]


@dataclass(frozen=True, slots=True)
class ServicesAssetCardRefreshPorts:
    asset_card_query: Callable[..., Any]
    ASSET_CARD_REFRESH_SEMAPHORE: BoundedSemaphore
    ASSET_CARD_REFRESH_WORKERS: int
    cancel_operation: Callable[..., Any]
    CONTAINER: AppContainer
    export_pdql: Callable[..., Any]
    log_exception: Callable[..., Any]
    query_vulnerability_passports: Callable[..., Any]
    refresh_asset_card_by_scan: Callable[..., Any]
    refresh_one_asset_card_for_automation: Callable[..., Any]
    require_mpvm: Callable[..., Any]
    resolve_asset_card_refresh_template: Callable[..., Any]
    run_background_tasks: Callable[..., Any]
    start_scanner_task: Callable[..., Any]
    wait_for_automation_operation: Callable[..., Any]


@dataclass(frozen=True, slots=True)
class ServicesDockerScanGroupsPorts:
    CONTAINER: AppContainer
    DOCKER_DYNAMIC_GROUP_ITERATIONS: int
    DOCKER_DYNAMIC_GROUP_PARENT_ID: str
    DOCKER_DYNAMIC_GROUP_POLL_SECONDS: float
    DOCKER_DYNAMIC_GROUP_PREDICATE: str
    DOCKER_DYNAMIC_GROUP_RETENTION_SECONDS: float
    DOCKER_DYNAMIC_GROUP_SETTLE_SECONDS: float
    DOCKER_DYNAMIC_GROUP_TIMEOUT_SECONDS: float
    MpVmClient: Callable[..., Any]
    schedule_scan_docker_group_cleanup: Callable[..., Any]


@dataclass(frozen=True, slots=True)
class ServicesMpvmSessionPorts:
    state: RuntimeState
    configure_session_from_env: Callable[..., Any]
    log_exception: Callable[..., Any]
    MPVM_ENV_CONNECT_BACKOFF_SECONDS: float
    MPVM_ENV_CONNECT_LOCK: Lock
    mpvm_session_connected: Callable[..., Any]
    MpVmClient: Callable[..., Any]
    SESSION: RuntimeSession


@dataclass(frozen=True, slots=True)
class ServicesPassportRefreshPorts:
    CONTAINER: AppContainer


@dataclass(frozen=True, slots=True)
class ServicesScanPostprocessPorts:
    BACKGROUND_REQUEST_SEMAPHORE: BoundedSemaphore
    build_docker_vulnerability_source: Callable[..., Any]
    cancel_asset_card_build_job: Callable[..., Any]
    capture_vulnerability_snapshot: Callable[..., Any]
    CONTAINER: AppContainer
    MpVmClient: Callable[..., Any]
    query_scanned_asset_records: Callable[..., Any]
    register_asset_card_build_job: Callable[..., Any]
    remember_docker_scan_finished_at: Callable[..., Any]
    require_mpvm: Callable[..., Any]
    run_asset_card_build_job: Callable[..., Any]
    SCAN_ASSET_PROCESS_WORKERS: int
    SCAN_ASSET_REMOVAL_POLL_SECONDS: float
    SCAN_ASSET_REMOVAL_TIMEOUT_SECONDS: float
    SCAN_ASSET_RESOLUTION_POLL_SECONDS: float
    SCAN_ASSET_RESOLUTION_TIMEOUT_SECONDS: float
    SCAN_TARGET_RESOLUTION_WORKERS: int
    schedule_scan_docker_group_cleanup: Callable[..., Any]
    schedule_scan_postprocess: Callable[..., Any]
    SESSION: RuntimeSession


@dataclass(frozen=True, slots=True)
class ServicesScannerTaskLaunchPorts:
    CONTAINER: AppContainer
    DOCKER_DYNAMIC_GROUP_ITERATIONS: int
    finish_provisional_scan_start_failure: Callable[..., Any]
    prepare_docker_dynamic_group_for_scan: Callable[..., Any]
    require_mpvm: Callable[..., Any]
    scanner_task_payload: Callable[..., Any]
    schedule_scan_postprocess: Callable[..., Any]
    start_scanner_task_impl: Callable[..., Any]
    sync_scanner_task_configuration_before_start: Callable[..., Any]


@dataclass(frozen=True, slots=True)
class ServicesStaleScanAssetsPorts:
    BACKGROUND_REQUEST_SEMAPHORE: BoundedSemaphore


@dataclass(frozen=True, slots=True)
class ServicesVmWorkflowCallsPorts:
    CONTAINER: AppContainer
    log_exception: Callable[..., Any]
    refresh_asset_card_by_scan: Callable[..., Any]
    require_mpvm: Callable[..., Any]


@dataclass(frozen=True, slots=True)
class ServicesVulnerabilityPassportJobsPorts:
    _execute_vulnerability_passport_query: Callable[..., Any]
    BACKGROUND_REQUEST_SEMAPHORE: BoundedSemaphore
    CONTAINER: AppContainer
    fetch_asset_grid_records: Callable[..., Any]
    MpVmClient: Callable[..., Any]
    PASSPORT_DETAIL_DB_BATCH_SIZE: int
    PASSPORT_DETAIL_TTL_HOURS: int
    PASSPORT_DETAIL_WORKERS: int
    require_mpvm: Callable[..., Any]
    sync_trending_vulnerability_passports: Callable[..., Any]


@dataclass(frozen=True, slots=True)
class ServicesVulnerabilitySnapshotsPorts:
    CONTAINER: AppContainer
    log_exception: Callable[..., Any]
