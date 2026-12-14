from __future__ import annotations

from typing import Any

from .api import asset_cards as api_asset_cards
from .api import asset_query as api_asset_query
from .api import assets as api_assets
from .api import auth as api_auth
from .api import automations as api_automations
from .api import imports_exports as api_imports_exports
from .api import middleware as api_middleware
from .api import operations as api_operations
from .api import passports as api_passports
from .api import scanner_tasks as api_scanner_tasks
from .api import session as api_session
from .api import system as api_system
from .core import ports
from .services import asset_card_build_jobs as services_asset_card_build_jobs
from .services import asset_card_refresh as services_asset_card_refresh
from .services import docker_scan_groups as services_docker_scan_groups
from .services import mpvm_session as services_mpvm_session
from .services import passport_refresh as services_passport_refresh
from .services import scan_postprocess as services_scan_postprocess
from .services import scanner_task_launch as services_scanner_task_launch
from .services import stale_scan_assets as services_stale_scan_assets
from .services import vm_workflow_calls as services_vm_workflow_calls
from .services import vulnerability_passport_jobs as services_vulnerability_passport_jobs
from .services import vulnerability_snapshots as services_vulnerability_snapshots


def bind_ports(runtime: Any) -> None:
    api_asset_cards.ports = lambda: ports.ApiAssetCardsPorts(
        build_asset_card=runtime.build_asset_card,
        capture_vulnerability_snapshot=runtime.capture_vulnerability_snapshot,
        CONTAINER=runtime.CONTAINER,
        current_trace_id=runtime.current_trace_id,
        DOCKER_DYNAMIC_GROUP_ITERATIONS=runtime.DOCKER_DYNAMIC_GROUP_ITERATIONS,
        fetch_asset_grid_records=runtime.fetch_asset_grid_records,
        finish_provisional_scan_start_failure=runtime.finish_provisional_scan_start_failure,
        require_mpvm=runtime.require_mpvm,
        resolve_asset_card_refresh_template=runtime.resolve_asset_card_refresh_template,
        run_asset_card_build_job=runtime.run_asset_card_build_job,
        run_asset_card_build_jobs=runtime.run_asset_card_build_jobs,
        schedule_scan_postprocess=runtime.schedule_scan_postprocess,
        start_scanner_task_impl=runtime.start_scanner_task_impl,
    )
    api_asset_query.ports = lambda: ports.ApiAssetQueryPorts(
        CONTAINER=runtime.CONTAINER,
        start_asset_search_backfill=runtime.start_asset_search_backfill,
    )
    api_assets.ports = lambda: ports.ApiAssetsPorts(
        CONTAINER=runtime.CONTAINER,
    )
    api_auth.ports = lambda: ports.ApiAuthPorts(
        SETTINGS=runtime.SETTINGS,
    )
    api_automations.ports = lambda: ports.ApiAutomationsPorts(
        AUTOMATION_REPOSITORY=runtime.AUTOMATION_REPOSITORY,
        cancel_operation=runtime.cancel_operation,
        get_automation_service=runtime.get_automation_service,
    )
    api_imports_exports.ports = lambda: ports.ApiImportsExportsPorts(
        decode_csv_bytes=runtime.decode_csv_bytes,
        EXPORTS_DIR=runtime.EXPORTS_DIR,
        require_mpvm=runtime.require_mpvm,
        SAMPLE_CSV=runtime.SAMPLE_CSV,
        SETTINGS=runtime.SETTINGS,
    )
    api_middleware.ports = lambda: ports.ApiMiddlewarePorts(
        AUDITED_PERMISSIONS=runtime.AUDITED_PERMISSIONS,
        current_trace_id=runtime.current_trace_id,
        log_exception=runtime.log_exception,
        PUBLIC_API_PATHS=runtime.PUBLIC_API_PATHS,
        SETTINGS=runtime.SETTINGS,
        UVICORN_LOGGER=runtime.UVICORN_LOGGER,
    )
    api_operations.ports = lambda: ports.ApiOperationsPorts(
        AUTOMATION_REPOSITORY=runtime.AUTOMATION_REPOSITORY,
        cancel_asset_card_build_job=runtime.cancel_asset_card_build_job,
        cancel_operation=runtime.cancel_operation,
        cancel_scan_postprocess_run=runtime.cancel_scan_postprocess_run,
        cancel_vulnerability_passport_detail_job=runtime.cancel_vulnerability_passport_detail_job,
        cancel_vulnerability_passport_refresh_job=runtime.cancel_vulnerability_passport_refresh_job,
        CONTAINER=runtime.CONTAINER,
        create_asset_card_build_job=runtime.create_asset_card_build_job,
        current_trace_id=runtime.current_trace_id,
        get_automation_service=runtime.get_automation_service,
        query_vulnerability_passports=runtime.query_vulnerability_passports,
    )
    api_passports.ports = lambda: ports.ApiPassportsPorts(
        CONTAINER=runtime.CONTAINER,
        require_mpvm=runtime.require_mpvm,
        sync_trending_vulnerability_passports=runtime.sync_trending_vulnerability_passports,
    )
    api_scanner_tasks.ports = lambda: ports.ApiScannerTasksPorts(
        CONTAINER=runtime.CONTAINER,
        log_exception=runtime.log_exception,
        require_mpvm=runtime.require_mpvm,
    )
    api_session.ports = lambda: ports.ApiSessionPorts(
        state=runtime,
        mpvm_session_connected=runtime.mpvm_session_connected,
        MpVmClient=runtime.MpVmClient,
        require_mpvm=runtime.require_mpvm,
        resume_connected_workflows=runtime.resume_connected_workflows,
        SESSION=runtime.SESSION,
    )
    api_system.ports = lambda: ports.ApiSystemPorts(
        state=runtime,
        ASSET_CARD_REFRESH_WORKERS=runtime.ASSET_CARD_REFRESH_WORKERS,
        ASSET_CARD_REQUEST_WORKERS=runtime.ASSET_CARD_REQUEST_WORKERS,
        CONTAINER=runtime.CONTAINER,
        PASSPORT_DETAIL_WORKERS=runtime.PASSPORT_DETAIL_WORKERS,
        SAMPLE_CSV=runtime.SAMPLE_CSV,
        SCAN_ASSET_PROCESS_WORKERS=runtime.SCAN_ASSET_PROCESS_WORKERS,
        SCAN_POSTPROCESS_WORKERS=runtime.SCAN_POSTPROCESS_WORKERS,
        SESSION=runtime.SESSION,
    )
    services_asset_card_build_jobs.ports = lambda: ports.ServicesAssetCardBuildJobsPorts(
        ASSET_CARD_BUILD_SEMAPHORE=runtime.ASSET_CARD_BUILD_SEMAPHORE,
        ASSET_CARD_BUILD_WORKERS=runtime.ASSET_CARD_BUILD_WORKERS,
        ASSET_CARD_REQUEST_WORKERS=runtime.ASSET_CARD_REQUEST_WORKERS,
        build_asset_card=runtime.build_asset_card,
        capture_vulnerability_snapshot=runtime.capture_vulnerability_snapshot,
        CONTAINER=runtime.CONTAINER,
        log_exception=runtime.log_exception,
        register_asset_card_build_job=runtime.register_asset_card_build_job,
        run_asset_card_build_job=runtime.run_asset_card_build_job,
    )
    services_asset_card_refresh.ports = lambda: ports.ServicesAssetCardRefreshPorts(
        asset_card_query=runtime.asset_card_query,
        ASSET_CARD_REFRESH_SEMAPHORE=runtime.ASSET_CARD_REFRESH_SEMAPHORE,
        ASSET_CARD_REFRESH_WORKERS=runtime.ASSET_CARD_REFRESH_WORKERS,
        cancel_operation=runtime.cancel_operation,
        CONTAINER=runtime.CONTAINER,
        export_pdql=runtime.export_pdql,
        log_exception=runtime.log_exception,
        query_vulnerability_passports=runtime.query_vulnerability_passports,
        refresh_asset_card_by_scan=runtime.refresh_asset_card_by_scan,
        refresh_one_asset_card_for_automation=runtime.refresh_one_asset_card_for_automation,
        require_mpvm=runtime.require_mpvm,
        resolve_asset_card_refresh_template=runtime.resolve_asset_card_refresh_template,
        run_background_tasks=runtime.run_background_tasks,
        start_scanner_task=runtime.start_scanner_task,
        wait_for_automation_operation=runtime.wait_for_automation_operation,
    )
    services_docker_scan_groups.ports = lambda: ports.ServicesDockerScanGroupsPorts(
        CONTAINER=runtime.CONTAINER,
        DOCKER_DYNAMIC_GROUP_ITERATIONS=runtime.DOCKER_DYNAMIC_GROUP_ITERATIONS,
        DOCKER_DYNAMIC_GROUP_PARENT_ID=runtime.DOCKER_DYNAMIC_GROUP_PARENT_ID,
        DOCKER_DYNAMIC_GROUP_POLL_SECONDS=runtime.DOCKER_DYNAMIC_GROUP_POLL_SECONDS,
        DOCKER_DYNAMIC_GROUP_PREDICATE=runtime.DOCKER_DYNAMIC_GROUP_PREDICATE,
        DOCKER_DYNAMIC_GROUP_RETENTION_SECONDS=runtime.DOCKER_DYNAMIC_GROUP_RETENTION_SECONDS,
        DOCKER_DYNAMIC_GROUP_SETTLE_SECONDS=runtime.DOCKER_DYNAMIC_GROUP_SETTLE_SECONDS,
        DOCKER_DYNAMIC_GROUP_TIMEOUT_SECONDS=runtime.DOCKER_DYNAMIC_GROUP_TIMEOUT_SECONDS,
        MpVmClient=runtime.MpVmClient,
        schedule_scan_docker_group_cleanup=runtime.schedule_scan_docker_group_cleanup,
    )
    services_mpvm_session.ports = lambda: ports.ServicesMpvmSessionPorts(
        state=runtime,
        configure_session_from_env=runtime.configure_session_from_env,
        log_exception=runtime.log_exception,
        MPVM_ENV_CONNECT_BACKOFF_SECONDS=runtime.MPVM_ENV_CONNECT_BACKOFF_SECONDS,
        MPVM_ENV_CONNECT_LOCK=runtime.MPVM_ENV_CONNECT_LOCK,
        mpvm_session_connected=runtime.mpvm_session_connected,
        MpVmClient=runtime.MpVmClient,
        SESSION=runtime.SESSION,
    )
    services_passport_refresh.ports = lambda: ports.ServicesPassportRefreshPorts(
        CONTAINER=runtime.CONTAINER,
    )
    services_scan_postprocess.ports = lambda: ports.ServicesScanPostprocessPorts(
        BACKGROUND_REQUEST_SEMAPHORE=runtime.BACKGROUND_REQUEST_SEMAPHORE,
        build_docker_vulnerability_source=runtime.build_docker_vulnerability_source,
        cancel_asset_card_build_job=runtime.cancel_asset_card_build_job,
        capture_vulnerability_snapshot=runtime.capture_vulnerability_snapshot,
        CONTAINER=runtime.CONTAINER,
        MpVmClient=runtime.MpVmClient,
        query_scanned_asset_records=runtime.query_scanned_asset_records,
        register_asset_card_build_job=runtime.register_asset_card_build_job,
        remember_docker_scan_finished_at=runtime.remember_docker_scan_finished_at,
        require_mpvm=runtime.require_mpvm,
        run_asset_card_build_job=runtime.run_asset_card_build_job,
        SCAN_ASSET_PROCESS_WORKERS=runtime.SCAN_ASSET_PROCESS_WORKERS,
        SCAN_ASSET_REMOVAL_POLL_SECONDS=runtime.SCAN_ASSET_REMOVAL_POLL_SECONDS,
        SCAN_ASSET_REMOVAL_TIMEOUT_SECONDS=runtime.SCAN_ASSET_REMOVAL_TIMEOUT_SECONDS,
        SCAN_ASSET_RESOLUTION_POLL_SECONDS=runtime.SCAN_ASSET_RESOLUTION_POLL_SECONDS,
        SCAN_ASSET_RESOLUTION_TIMEOUT_SECONDS=runtime.SCAN_ASSET_RESOLUTION_TIMEOUT_SECONDS,
        SCAN_TARGET_RESOLUTION_WORKERS=runtime.SCAN_TARGET_RESOLUTION_WORKERS,
        schedule_scan_docker_group_cleanup=runtime.schedule_scan_docker_group_cleanup,
        schedule_scan_postprocess=runtime.schedule_scan_postprocess,
        SESSION=runtime.SESSION,
    )
    services_scanner_task_launch.ports = lambda: ports.ServicesScannerTaskLaunchPorts(
        CONTAINER=runtime.CONTAINER,
        DOCKER_DYNAMIC_GROUP_ITERATIONS=runtime.DOCKER_DYNAMIC_GROUP_ITERATIONS,
        finish_provisional_scan_start_failure=runtime.finish_provisional_scan_start_failure,
        prepare_docker_dynamic_group_for_scan=runtime.prepare_docker_dynamic_group_for_scan,
        require_mpvm=runtime.require_mpvm,
        scanner_task_payload=runtime.scanner_task_payload,
        schedule_scan_postprocess=runtime.schedule_scan_postprocess,
        start_scanner_task_impl=runtime.start_scanner_task_impl,
        sync_scanner_task_configuration_before_start=runtime.sync_scanner_task_configuration_before_start,
    )
    services_stale_scan_assets.ports = lambda: ports.ServicesStaleScanAssetsPorts(
        BACKGROUND_REQUEST_SEMAPHORE=runtime.BACKGROUND_REQUEST_SEMAPHORE,
    )
    services_vm_workflow_calls.ports = lambda: ports.ServicesVmWorkflowCallsPorts(
        CONTAINER=runtime.CONTAINER,
        log_exception=runtime.log_exception,
        refresh_asset_card_by_scan=runtime.refresh_asset_card_by_scan,
        require_mpvm=runtime.require_mpvm,
    )
    services_vulnerability_passport_jobs.ports = lambda: ports.ServicesVulnerabilityPassportJobsPorts(
        _execute_vulnerability_passport_query=runtime._execute_vulnerability_passport_query,
        BACKGROUND_REQUEST_SEMAPHORE=runtime.BACKGROUND_REQUEST_SEMAPHORE,
        CONTAINER=runtime.CONTAINER,
        fetch_asset_grid_records=runtime.fetch_asset_grid_records,
        MpVmClient=runtime.MpVmClient,
        PASSPORT_DETAIL_DB_BATCH_SIZE=runtime.PASSPORT_DETAIL_DB_BATCH_SIZE,
        PASSPORT_DETAIL_TTL_HOURS=runtime.PASSPORT_DETAIL_TTL_HOURS,
        PASSPORT_DETAIL_WORKERS=runtime.PASSPORT_DETAIL_WORKERS,
        require_mpvm=runtime.require_mpvm,
        sync_trending_vulnerability_passports=runtime.sync_trending_vulnerability_passports,
    )
    services_vulnerability_snapshots.ports = lambda: ports.ServicesVulnerabilitySnapshotsPorts(
        CONTAINER=runtime.CONTAINER,
        log_exception=runtime.log_exception,
    )
