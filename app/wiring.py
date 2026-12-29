from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from . import diagnostics, mpvm_client
from .contracts import DeleteScannerTaskRequest
from .core import ports
from .modules.assets.application import AssetCommands
from .modules.assets.export import ExportAssets, decode_csv_bytes
from .modules.assets.queries import QueryAssets
from .modules.assets.refresh import AssetRefresh
from .modules.assets.resources import AssetResources
from .modules.automations.application import AutomationCommands
from .modules.operations.application import OperationCommands
from .modules.operations.status import SystemStatus
from .modules.passports.application import PassportCommands
from .modules.scanning.application import ScanCommands
from .modules.scanning.lookups import ScannerLookups
from .mpvm import docker_vulnerabilities as mpvm_docker_vulnerabilities
from .mpvm import scan_results as mpvm_scan_results
from .repositories import operations
from .services import asset_card_build_jobs as services_asset_card_build_jobs
from .services import asset_card_builder, asset_search_backfill
from .services import asset_card_refresh as services_asset_card_refresh
from .services import docker_scan_groups as services_docker_scan_groups
from .services import mpvm_session as services_mpvm_session
from .services import scan_postprocess as services_scan_postprocess
from .services import scanner_task_launch as services_scanner_task_launch
from .services import vm_workflow_calls as services_vm_workflow_calls
from .services import vulnerability_passport_jobs as services_vulnerability_passport_jobs
from .services import vulnerability_snapshots as services_vulnerability_snapshots

if TYPE_CHECKING:
    from .bootstrap import Application


def bind_ports(runtime: Application) -> ports.Bindings:
    # Resolve at call time so cross-module commands never eagerly construct
    # one another. Each command receives its owning application's dependencies.
    def command(factory: Callable[[], Callable[..., Any]]) -> Callable[..., Any]:
        def invoke(*args: Any, **kwargs: Any) -> Any:
            with bindings.scope():
                return factory()(*args, **kwargs)

        return invoke

    bindings = ports.Bindings({
        AssetResources: lambda: AssetResources(
            semaphore=runtime.CONTAINER.background_request_semaphore,
            cache=runtime.CONTAINER.asset_metadata_cache,
            inflight=runtime.CONTAINER.asset_metadata_inflight,
            lock=runtime.CONTAINER.asset_metadata_cache_lock,
            ttl=runtime.ASSET_METADATA_TTL_SECONDS,
            client_factory=runtime.CONTAINER.client_factory,
            empty_collections=runtime.SETTINGS.asset_card_empty_collections,
            verify_percent=runtime.SETTINGS.asset_card_verify_percent,
            full_node_types=frozenset(
                name.strip() for name in runtime.SETTINGS.asset_card_full_node_types.split(",") if name.strip()
            ),
        ),
        ports.ApiAssetCardsPorts: lambda: ports.ApiAssetCardsPorts(
            build_asset_card=asset_card_builder.build_asset_card,
            capture_vulnerability_snapshot=services_vulnerability_snapshots.capture_vulnerability_snapshot,
            CONTAINER=runtime.CONTAINER,
            current_trace_id=diagnostics.current_trace_id,
            DOCKER_DYNAMIC_GROUP_ITERATIONS=runtime.DOCKER_DYNAMIC_GROUP_ITERATIONS,
            fetch_asset_grid_records=mpvm_scan_results.fetch_asset_grid_records,
            finish_provisional_scan_start_failure=services_docker_scan_groups.finish_provisional_scan_start_failure,
            require_mpvm=services_mpvm_session.require_mpvm,
            resolve_asset_card_refresh_template=services_asset_card_refresh.resolve_asset_card_refresh_template,
            run_asset_card_build_job=services_asset_card_build_jobs.run_asset_card_build_job,
            run_asset_card_build_jobs=services_asset_card_build_jobs.run_asset_card_build_jobs,
            schedule_scan_postprocess=services_scan_postprocess.schedule_scan_postprocess,
            start_scanner_task_impl=services_scanner_task_launch.start_scanner_task_impl,
        ),
        ports.ApiAssetQueryPorts: lambda: ports.ApiAssetQueryPorts(
            CONTAINER=runtime.CONTAINER,
            start_asset_search_backfill=asset_search_backfill.start_asset_search_backfill,
        ),
        ports.ApiAssetsPorts: lambda: ports.ApiAssetsPorts(
            CONTAINER=runtime.CONTAINER,
        ),
        ports.ApiAuthPorts: lambda: ports.ApiAuthPorts(
            SETTINGS=runtime.SETTINGS,
        ),
        ports.ApiAutomationsPorts: lambda: ports.ApiAutomationsPorts(
            AUTOMATION_REPOSITORY=runtime.AUTOMATION_REPOSITORY,
            cancel_operation=command(lambda: OperationCommands(bindings.resolve(ports.ApiOperationsPorts)).cancel_operation),
            get_automation_service=runtime.get_automation_service,
        ),
        ports.ApiImportsExportsPorts: lambda: ports.ApiImportsExportsPorts(
            decode_csv_bytes=decode_csv_bytes,
            EXPORTS_DIR=runtime.EXPORTS_DIR,
            require_mpvm=services_mpvm_session.require_mpvm,
            SAMPLE_CSV=runtime.SAMPLE_CSV,
            SETTINGS=runtime.SETTINGS,
        ),
        ports.ApiMiddlewarePorts: lambda: ports.ApiMiddlewarePorts(
            AUDITED_PERMISSIONS=runtime.AUDITED_PERMISSIONS,
            current_trace_id=diagnostics.current_trace_id,
            log_exception=diagnostics.log_exception,
            PUBLIC_API_PATHS=runtime.PUBLIC_API_PATHS,
            SETTINGS=runtime.SETTINGS,
            UVICORN_LOGGER=runtime.UVICORN_LOGGER,
        ),
        ports.ApiOperationsPorts: lambda: ports.ApiOperationsPorts(
            AUTOMATION_REPOSITORY=runtime.AUTOMATION_REPOSITORY,
            cancel_automation_run=command(lambda: AutomationCommands(bindings.resolve(ports.ApiAutomationsPorts)).cancel_automation_run),
            cancel_asset_card_build_job=command(lambda: AssetCommands(bindings.resolve(ports.ApiAssetCardsPorts)).cancel_asset_card_build_job),
            cancel_operation=command(lambda: OperationCommands(bindings.resolve(ports.ApiOperationsPorts)).cancel_operation),
            cancel_scan_postprocess_run=services_scan_postprocess.cancel_scan_postprocess_run,
            cancel_vulnerability_passport_detail_job=command(lambda: PassportCommands(bindings.resolve(ports.ApiPassportsPorts)).cancel_vulnerability_passport_detail_job),
            cancel_vulnerability_passport_refresh_job=command(lambda: PassportCommands(bindings.resolve(ports.ApiPassportsPorts)).cancel_vulnerability_passport_refresh_job),
            CONTAINER=runtime.CONTAINER,
            create_asset_card_build_job=command(lambda: AssetCommands(bindings.resolve(ports.ApiAssetCardsPorts)).create_asset_card_build_job),
            current_trace_id=diagnostics.current_trace_id,
            get_automation_service=runtime.get_automation_service,
            query_vulnerability_passports=command(lambda: PassportCommands(bindings.resolve(ports.ApiPassportsPorts)).query_vulnerability_passports),
        ),
        ports.ApiPassportsPorts: lambda: ports.ApiPassportsPorts(
            CONTAINER=runtime.CONTAINER,
            require_mpvm=services_mpvm_session.require_mpvm,
            sync_trending_vulnerability_passports=services_vulnerability_passport_jobs.sync_trending_vulnerability_passports,
        ),
        ports.ApiScannerTasksPorts: lambda: ports.ApiScannerTasksPorts(
            CONTAINER=runtime.CONTAINER,
            log_exception=diagnostics.log_exception,
            require_mpvm=services_mpvm_session.require_mpvm,
        ),
        ports.ApiSessionPorts: lambda: ports.ApiSessionPorts(
            state=runtime.state,
            mpvm_session_connected=services_mpvm_session.mpvm_session_connected,
            MpVmClient=runtime.CONTAINER.client_factory or mpvm_client.MpVmClient,
            require_mpvm=services_mpvm_session.require_mpvm,
            resume_connected_workflows=runtime.resume_connected_workflows,
            SESSION=runtime.SESSION,
        ),
        ports.ApiSystemPorts: lambda: ports.ApiSystemPorts(
            state=runtime.state,
            ASSET_CARD_REFRESH_WORKERS=runtime.ASSET_CARD_REFRESH_WORKERS,
            ASSET_CARD_REQUEST_WORKERS=runtime.ASSET_CARD_REQUEST_WORKERS,
            CONTAINER=runtime.CONTAINER,
            PASSPORT_DETAIL_WORKERS=runtime.PASSPORT_DETAIL_WORKERS,
            SAMPLE_CSV=runtime.SAMPLE_CSV,
            SCAN_ASSET_PROCESS_WORKERS=runtime.SCAN_ASSET_PROCESS_WORKERS,
            SCAN_POSTPROCESS_WORKERS=runtime.SCAN_POSTPROCESS_WORKERS,
            SESSION=runtime.SESSION,
        ),
        ports.ServicesAssetCardBuildJobsPorts: lambda: ports.ServicesAssetCardBuildJobsPorts(
            ASSET_CARD_BUILD_SEMAPHORE=runtime.ASSET_CARD_BUILD_SEMAPHORE,
            ASSET_CARD_BUILD_WORKERS=runtime.ASSET_CARD_BUILD_WORKERS,
            ASSET_CARD_REQUEST_WORKERS=runtime.ASSET_CARD_REQUEST_WORKERS,
            build_asset_card=asset_card_builder.build_asset_card,
            capture_vulnerability_snapshot=services_vulnerability_snapshots.capture_vulnerability_snapshot,
            CONTAINER=runtime.CONTAINER,
            log_exception=diagnostics.log_exception,
            register_asset_card_build_job=services_asset_card_build_jobs.register_asset_card_build_job,
            run_asset_card_build_job=services_asset_card_build_jobs.run_asset_card_build_job,
        ),
        ports.ServicesAssetCardRefreshPorts: lambda: ports.ServicesAssetCardRefreshPorts(
            asset_card_query=command(lambda: QueryAssets(bindings.resolve(ports.ApiAssetQueryPorts)).asset_card_query),
            ASSET_CARD_REFRESH_SEMAPHORE=runtime.ASSET_CARD_REFRESH_SEMAPHORE,
            ASSET_CARD_REFRESH_WORKERS=runtime.ASSET_CARD_REFRESH_WORKERS,
            cancel_operation=command(lambda: OperationCommands(bindings.resolve(ports.ApiOperationsPorts)).cancel_operation),
            CONTAINER=runtime.CONTAINER,
            export_pdql=command(lambda: ExportAssets(bindings.resolve(ports.ApiImportsExportsPorts)).export_pdql),
            log_exception=diagnostics.log_exception,
            query_vulnerability_passports=command(lambda: PassportCommands(bindings.resolve(ports.ApiPassportsPorts)).query_vulnerability_passports),
            refresh_asset_card_by_scan=command(lambda: AssetRefresh(bindings.resolve(ports.ApiAssetCardsPorts)).refresh_asset_card_by_scan),
            refresh_one_asset_card_for_automation=services_asset_card_refresh.refresh_one_asset_card_for_automation,
            require_mpvm=services_mpvm_session.require_mpvm,
            resolve_asset_card_refresh_template=services_asset_card_refresh.resolve_asset_card_refresh_template,
            run_background_tasks=services_asset_card_refresh.run_background_tasks,
            start_scanner_task=command(lambda: ScanCommands(bindings.resolve(ports.ApiScannerTasksPorts)).start_scanner_task),
            wait_for_automation_operation=services_asset_card_refresh.wait_for_automation_operation,
        ),
        ports.ServicesDockerScanGroupsPorts: lambda: ports.ServicesDockerScanGroupsPorts(
            CONTAINER=runtime.CONTAINER,
            DOCKER_DYNAMIC_GROUP_ITERATIONS=runtime.DOCKER_DYNAMIC_GROUP_ITERATIONS,
            DOCKER_DYNAMIC_GROUP_PARENT_ID=runtime.DOCKER_DYNAMIC_GROUP_PARENT_ID,
            DOCKER_DYNAMIC_GROUP_POLL_SECONDS=runtime.DOCKER_DYNAMIC_GROUP_POLL_SECONDS,
            DOCKER_DYNAMIC_GROUP_PREDICATE=runtime.DOCKER_DYNAMIC_GROUP_PREDICATE,
            DOCKER_DYNAMIC_GROUP_RETENTION_SECONDS=runtime.DOCKER_DYNAMIC_GROUP_RETENTION_SECONDS,
            DOCKER_DYNAMIC_GROUP_SETTLE_SECONDS=runtime.DOCKER_DYNAMIC_GROUP_SETTLE_SECONDS,
            DOCKER_DYNAMIC_GROUP_TIMEOUT_SECONDS=runtime.DOCKER_DYNAMIC_GROUP_TIMEOUT_SECONDS,
            MpVmClient=runtime.CONTAINER.client_factory or mpvm_client.MpVmClient,
            schedule_scan_docker_group_cleanup=services_docker_scan_groups.schedule_scan_docker_group_cleanup,
        ),
        ports.ServicesMpvmSessionPorts: lambda: ports.ServicesMpvmSessionPorts(
            state=runtime.state,
            configure_session_from_env=services_mpvm_session.configure_session_from_env,
            log_exception=diagnostics.log_exception,
            MPVM_ENV_CONNECT_BACKOFF_SECONDS=runtime.MPVM_ENV_CONNECT_BACKOFF_SECONDS,
            MPVM_ENV_CONNECT_LOCK=runtime.MPVM_ENV_CONNECT_LOCK,
            mpvm_session_connected=services_mpvm_session.mpvm_session_connected,
            MpVmClient=runtime.CONTAINER.client_factory or mpvm_client.MpVmClient,
            SESSION=runtime.SESSION,
        ),
        ports.ServicesPassportRefreshPorts: lambda: ports.ServicesPassportRefreshPorts(
            CONTAINER=runtime.CONTAINER,
        ),
        ports.ServicesScanPostprocessPorts: lambda: ports.ServicesScanPostprocessPorts(
            BACKGROUND_REQUEST_SEMAPHORE=runtime.BACKGROUND_REQUEST_SEMAPHORE,
            build_docker_vulnerability_source=mpvm_docker_vulnerabilities.build_docker_vulnerability_source,
            cancel_asset_card_build_job=command(lambda: AssetCommands(bindings.resolve(ports.ApiAssetCardsPorts)).cancel_asset_card_build_job),
            capture_vulnerability_snapshot=services_vulnerability_snapshots.capture_vulnerability_snapshot,
            CONTAINER=runtime.CONTAINER,
            MpVmClient=runtime.CONTAINER.client_factory or mpvm_client.MpVmClient,
            query_scanned_asset_records=mpvm_scan_results.query_scanned_asset_records,
            register_asset_card_build_job=services_asset_card_build_jobs.register_asset_card_build_job,
            remember_docker_scan_finished_at=services_docker_scan_groups.remember_docker_scan_finished_at,
            require_mpvm=services_mpvm_session.require_mpvm,
            run_asset_card_build_job=services_asset_card_build_jobs.run_asset_card_build_job,
            SCAN_ASSET_PROCESS_WORKERS=runtime.SCAN_ASSET_PROCESS_WORKERS,
            SCAN_ASSET_REMOVAL_POLL_SECONDS=runtime.SCAN_ASSET_REMOVAL_POLL_SECONDS,
            SCAN_ASSET_REMOVAL_TIMEOUT_SECONDS=runtime.SCAN_ASSET_REMOVAL_TIMEOUT_SECONDS,
            SCAN_ASSET_RESOLUTION_POLL_SECONDS=runtime.SCAN_ASSET_RESOLUTION_POLL_SECONDS,
            SCAN_ASSET_RESOLUTION_TIMEOUT_SECONDS=runtime.SCAN_ASSET_RESOLUTION_TIMEOUT_SECONDS,
            SCAN_TARGET_RESOLUTION_WORKERS=runtime.SCAN_TARGET_RESOLUTION_WORKERS,
            schedule_scan_docker_group_cleanup=services_docker_scan_groups.schedule_scan_docker_group_cleanup,
            schedule_scan_postprocess=services_scan_postprocess.schedule_scan_postprocess,
            SESSION=runtime.SESSION,
        ),
        ports.ServicesScannerTaskLaunchPorts: lambda: ports.ServicesScannerTaskLaunchPorts(
            CONTAINER=runtime.CONTAINER,
            DOCKER_DYNAMIC_GROUP_ITERATIONS=runtime.DOCKER_DYNAMIC_GROUP_ITERATIONS,
            finish_provisional_scan_start_failure=services_docker_scan_groups.finish_provisional_scan_start_failure,
            prepare_docker_dynamic_group_for_scan=services_docker_scan_groups.prepare_docker_dynamic_group_for_scan,
            require_mpvm=services_mpvm_session.require_mpvm,
            scanner_task_payload=services_scanner_task_launch.scanner_task_payload,
            schedule_scan_postprocess=services_scan_postprocess.schedule_scan_postprocess,
            start_scanner_task_impl=services_scanner_task_launch.start_scanner_task_impl,
            sync_scanner_task_configuration_before_start=services_scanner_task_launch.sync_scanner_task_configuration_before_start,
        ),
        ports.ServicesStaleScanAssetsPorts: lambda: ports.ServicesStaleScanAssetsPorts(
            BACKGROUND_REQUEST_SEMAPHORE=runtime.BACKGROUND_REQUEST_SEMAPHORE,
        ),
        ports.ServicesVmWorkflowCallsPorts: lambda: ports.ServicesVmWorkflowCallsPorts(
            CONTAINER=runtime.CONTAINER,
            log_exception=diagnostics.log_exception,
            refresh_asset_card_by_scan=command(lambda: AssetRefresh(bindings.resolve(ports.ApiAssetCardsPorts)).refresh_asset_card_by_scan),
            require_mpvm=services_mpvm_session.require_mpvm,
        ),
        ports.ServicesVulnerabilityPassportJobsPorts: lambda: ports.ServicesVulnerabilityPassportJobsPorts(
            _execute_vulnerability_passport_query=services_vulnerability_passport_jobs._execute_vulnerability_passport_query,
            BACKGROUND_REQUEST_SEMAPHORE=runtime.BACKGROUND_REQUEST_SEMAPHORE,
            CONTAINER=runtime.CONTAINER,
            fetch_asset_grid_records=mpvm_scan_results.fetch_asset_grid_records,
            MpVmClient=runtime.CONTAINER.client_factory or mpvm_client.MpVmClient,
            PASSPORT_DETAIL_DB_BATCH_SIZE=runtime.PASSPORT_DETAIL_DB_BATCH_SIZE,
            PASSPORT_DETAIL_TTL_HOURS=runtime.PASSPORT_DETAIL_TTL_HOURS,
            PASSPORT_DETAIL_WORKERS=runtime.PASSPORT_DETAIL_WORKERS,
            require_mpvm=services_mpvm_session.require_mpvm,
            sync_trending_vulnerability_passports=services_vulnerability_passport_jobs.sync_trending_vulnerability_passports,
        ),
        ports.ServicesVulnerabilitySnapshotsPorts: lambda: ports.ServicesVulnerabilitySnapshotsPorts(
            CONTAINER=runtime.CONTAINER,
            log_exception=diagnostics.log_exception,
        ),
    })

    runtime.CONTAINER.services.task_presets.configure(
        lookups_provider=command(lambda: ScannerLookups(bindings.resolve(ports.ApiSessionPorts)).mpvm_lookups),
        groups_provider=lambda: services_vm_workflow_calls._mpvm_call(lambda client, token: client.get_asset_group_hierarchy(token)),
    )
    runtime.CONTAINER.services.team_tasks.configure(
        create_remote=lambda payload: services_vm_workflow_calls._mpvm_call(lambda client, token: client.create_scanner_task(token, payload)),
        update_remote=lambda task_id, payload: services_vm_workflow_calls._mpvm_call(
            lambda client, token: client.update_scanner_task(token, task_id, payload),
        ),
        start_task=services_vm_workflow_calls.start_team_scanner_task,
        stop_task=services_vm_workflow_calls.stop_team_scanner_task,
        delete_task=lambda task_id, key: services_scanner_task_launch.delete_scanner_task_idempotent(
            task_id, DeleteScannerTaskRequest(mode="auto"), key,
        ),
    )

    runtime.CONTAINER.services.vm_workflows.configure(
        scan_starter=services_vm_workflow_calls.start_vm_scan_child,
        verification_starter=services_vm_workflow_calls.start_vm_verification_children,
        operation_canceller=command(lambda: OperationCommands(bindings.resolve(ports.ApiOperationsPorts)).cancel_operation),
        status_provider=command(lambda: SystemStatus(bindings.resolve(ports.ApiSystemPorts)).system_status),
        task_provider=runtime.CONTAINER.services.tasks.list,
        operation_provider=lambda: operations.list_operations(limit=200, sync_sources=False),
    )
    return bindings
