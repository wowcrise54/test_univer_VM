"""Process resources shared by the API and dedicated worker entry points."""
from __future__ import annotations

import logging
import os
import threading
from pathlib import Path

from .automations import AutomationRepository, AutomationService
from .core import AppContainer, Settings, get_settings
from .core.ports import RuntimeState
from .diagnostics import log_event
from .persistence.connection import close_connection_pool
from .services import asset_card_builder, mpvm_session
from .services.asset_card_refresh import execute_automation_step
from .services.execution_mode import external
from .services.passport_link_repair import PassportLinkRepairScheduler
from .services.passport_scheduler import PassportSyncScheduler
from .services.personal_sessions import resume_personal
from .services.scan_lease import drain as drain_scans
from .services.scan_postprocess import resume_scan_postprocess_runs, scan_log
from .services.vulnerability_dashboard import VulnerabilityDashboardScheduler
from .services.vulnerability_passport_jobs import run_periodic_vulnerability_passport_refresh_job
from .wiring import bind_ports


class Application:
    def __init__(self, settings: Settings, *, container: AppContainer | None = None) -> None:
        if container is not None and container.settings != settings:
            raise ValueError("Container settings must match the application")
        self.CONTAINER = container if container is not None else AppContainer(settings)
        limits = self.CONTAINER.limits
        self.state = RuntimeState()
        self.EXPORTS_DIR = Path(os.getenv("MPVM_EXPORTS_DIR", "exports"))
        self.SAMPLE_CSV = Path("host_software_vulnerabilities_10.104.103.0_24.csv")
        self.SETTINGS = settings
        self.BACKGROUND_REQUEST_LIMIT = limits.requests
        self.ASSET_CARD_REQUEST_WORKERS = limits.card_requests
        self.SCAN_POSTPROCESS_WORKERS = limits.scans
        self.ASSET_CARD_REFRESH_WORKERS = limits.card_refresh
        self.SCAN_ASSET_PROCESS_WORKERS = limits.scan_assets
        self.SCAN_TARGET_RESOLUTION_WORKERS = limits.scan_targets
        self.RECONCILIATION_WORKERS = limits.reconciliation
        self.PASSPORT_DETAIL_WORKERS = limits.passport_details
        self.PASSPORT_DETAIL_TTL_HOURS = min(8760, self.SETTINGS.passport_detail_ttl_hours)
        self.PASSPORT_DETAIL_DB_BATCH_SIZE = 100
        self.ASSET_METADATA_TTL_SECONDS = min(86400, self.SETTINGS.asset_metadata_ttl_seconds)
        self.SCAN_ASSET_RESOLUTION_TIMEOUT_SECONDS = min(3600, self.SETTINGS.scan_asset_resolution_timeout_seconds)
        self.SCAN_ASSET_RESOLUTION_POLL_SECONDS = min(300, self.SETTINGS.scan_asset_resolution_poll_seconds)
        self.SCAN_ASSET_REMOVAL_TIMEOUT_SECONDS = min(7200, self.SETTINGS.scan_asset_removal_timeout_seconds)
        self.SCAN_ASSET_REMOVAL_POLL_SECONDS = min(300, self.SETTINGS.scan_asset_removal_poll_seconds)
        self.DOCKER_DYNAMIC_GROUP_ITERATIONS = min(10, self.SETTINGS.docker_dynamic_group_iterations)
        self.DOCKER_DYNAMIC_GROUP_SETTLE_SECONDS = min(300, self.SETTINGS.docker_dynamic_group_settle_seconds)
        self.DOCKER_DYNAMIC_GROUP_TIMEOUT_SECONDS = min(900, self.SETTINGS.docker_dynamic_group_timeout_seconds)
        self.DOCKER_DYNAMIC_GROUP_POLL_SECONDS = min(60, self.SETTINGS.docker_dynamic_group_poll_seconds)
        self.DOCKER_DYNAMIC_GROUP_RETENTION_SECONDS = min(86400, self.SETTINGS.docker_dynamic_group_retention_seconds)
        self.DOCKER_DYNAMIC_GROUP_PARENT_ID = "00000000-0000-0000-0000-000000000002"
        self.DOCKER_DYNAMIC_GROUP_PREDICATE = "(ImageSet)"
        self.SESSION = self.CONTAINER.session
        self.AUTOMATION_REPOSITORY = AutomationRepository()
        self.AUTOMATION_SERVICE: AutomationService | None = None
        self.MPVM_ENV_CONNECT_LOCK = threading.Lock()
        self.MPVM_ENV_CONNECT_BACKOFF_SECONDS = 30.0
        self.BACKGROUND_REQUEST_SEMAPHORE = self.CONTAINER.background_request_semaphore
        self.ASSET_CARD_REFRESH_SEMAPHORE = self.CONTAINER.asset_card_refresh_semaphore
        self.ASSET_CARD_BUILD_WORKERS = limits.card_builds
        self.ASSET_CARD_BUILD_SEMAPHORE = self.CONTAINER.asset_card_build_semaphore
        self.ASSET_METADATA_CACHE = self.CONTAINER.asset_metadata_cache
        self.ASSET_METADATA_INFLIGHT = self.CONTAINER.asset_metadata_inflight
        self.ASSET_METADATA_CACHE_LOCK = self.CONTAINER.asset_metadata_cache_lock
        asset_card_builder.configure(
            background_semaphore=self.BACKGROUND_REQUEST_SEMAPHORE,
            metadata_cache=self.ASSET_METADATA_CACHE,
            metadata_inflight=self.ASSET_METADATA_INFLIGHT,
            metadata_cache_lock=self.ASSET_METADATA_CACHE_LOCK,
            metadata_ttl_seconds=self.ASSET_METADATA_TTL_SECONDS,
        )
        self.VULNERABILITY_DASHBOARD_SCHEDULER = VulnerabilityDashboardScheduler(self.CONTAINER.operation_runner)
        self.PASSPORT_LINK_REPAIR = PassportLinkRepairScheduler(
            self.CONTAINER.operation_runner, replace_existing=settings.passport_link_replace_existing,
        )
        self.PASSPORT_SYNC_SCHEDULER = PassportSyncScheduler(
            settings=self.SETTINGS,
            runner=self.CONTAINER.operation_runner,
            ready=mpvm_session.mpvm_session_connected,
            execute=run_periodic_vulnerability_passport_refresh_job,
        )
        self.PUBLIC_API_PATHS = {
            "/api/auth/login",
            "/api/auth/bootstrap-status",
            "/api/health",
            "/api/live",
            "/api/ready",
            # Authenticated by MPVM_METRICS_TOKEN inside the handler (404 when unset).
            "/api/metrics",
        }
        self.AUDITED_PERMISSIONS = {
            "security.jobs.manage",
            "security.users.manage", "security.roles.manage", "connection.manage",
            "remediation.policy", "diagnostics.read", "operations.clear",
            # Write permissions: who started, stopped, retried or changed what.
            # task_presets.manage and tasks.team are audited in their own handlers.
            "tasks.manage", "tasks.execute", "operations.cancel", "operations.retry",
            "remediation.manage", "risk.manage", "asset_groups.manage",
            "asset_cards.manage", "asset_cards.build", "passports.manage",
            "automations.manage", "automations.execute", "imports_exports.manage",
        }
        self.UVICORN_LOGGER = logging.getLogger("uvicorn.error")
        bind_ports(self)

    def automation_service_account_ready(self) -> bool:
        configured = bool(
            self.SETTINGS.api_url
            and (self.SETTINGS.access_token or (self.SETTINGS.username and self.SETTINGS.password and self.SETTINGS.client_secret))
        )
        return configured and self.SESSION.client is not None and self.SESSION.access_token is not None

    def _housekeeping(self) -> None:
        retry = self.CONTAINER.operation_runner.rediscover
        if not external() and retry.is_set():
            retry.clear()
            try:
                self.resume_connected_workflows()
                resume_personal(self.resume_connected_workflows, cleanup=True)
                self.get_automation_service().resume_deferred()
            except Exception:
                retry.set()
                raise
        self.CONTAINER.services.remediation.ensure_daily_digest(
            webhook_enabled=bool(self.SETTINGS.automation_webhook_url)
        )

    def get_automation_service(self) -> AutomationService:
        if self.AUTOMATION_SERVICE is None:
            self.AUTOMATION_SERVICE = AutomationService(
                self.AUTOMATION_REPOSITORY,
                self.CONTAINER.operation_runner,
                self.SETTINGS,
                execute_automation_step,
                self.automation_service_account_ready,
                self._housekeeping,
            )
        return self.AUTOMATION_SERVICE

    def shutdown(self) -> None:
        self.CONTAINER.database_recovery.stop()
        if self.AUTOMATION_SERVICE is not None:
            self.AUTOMATION_SERVICE.stop_scheduler()
        self.PASSPORT_SYNC_SCHEDULER.stop()
        self.VULNERABILITY_DASHBOARD_SCHEDULER.stop()
        self.PASSPORT_LINK_REPAIR.stop()
        drain_scans()
        self.CONTAINER.shutdown()
        close_connection_pool()
        log_event("app", "app.shutdown.completed", active_operations=self.CONTAINER.operation_runner.active_count())

    def startup(self) -> None:
        self.CONTAINER.start()
        log_event("app", "app.startup.started", process_id=os.getpid())

        from .services.startup import database_startup_steps

        self.EXPORTS_DIR.mkdir(parents=True, exist_ok=True)
        mpvm_session.configure_session_from_env()
        self.CONTAINER.database_recovery.configure(database_startup_steps(self))
        state = self.CONTAINER.database_recovery.check()
        self.state.DATABASE_STARTUP_ERROR = None if state["ready"] else state.get("reason", "RecoveryPending")
        self.CONTAINER.database_recovery.start()
        scan_log(
            logging.INFO,
            "worker_limits",
            scan_postprocess_workers=self.SCAN_POSTPROCESS_WORKERS,
            scan_asset_process_workers=self.SCAN_ASSET_PROCESS_WORKERS,
            scan_target_resolution_workers=self.SCAN_TARGET_RESOLUTION_WORKERS,
            reconciliation_workers=self.RECONCILIATION_WORKERS,
            asset_card_request_workers=self.ASSET_CARD_REQUEST_WORKERS,
            asset_card_refresh_workers=self.ASSET_CARD_REFRESH_WORKERS,
        )
        log_event(
            "app",
            "app.startup.completed",
            database_ready=self.state.DATABASE_STARTUP_ERROR is None,
            connected=self.SESSION.client is not None and self.SESSION.access_token is not None,
        )

    def resume_connected_workflows(self) -> None:
        resume_scan_postprocess_runs()
        self.CONTAINER.services.vm_workflows.resume()


runtime = Application(get_settings())
