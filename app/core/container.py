from __future__ import annotations

import threading
from dataclasses import dataclass

from ..mpvm_client import MpVmClient
from ..repositories import RepositoryBundle, execution
from ..repositories.readiness import ReadinessRepository
from ..services import ServiceBundle
from ..services.recovery import DatabaseRecovery
from .config import Settings
from .runtime import EmbeddedJobs, OperationRunner


@dataclass
class RuntimeSession:
    client: MpVmClient | None = None
    access_token: str | None = None
    api_url: str | None = None
    token_url: str | None = None
    username: str | None = None
    verify_tls: bool = True


class AppContainer:
    """Explicit owner of mutable process-scoped application state."""

    def __init__(self, settings: Settings) -> None:
        scan_postprocess_workers = min(10, settings.scan_postprocess_workers)
        asset_card_refresh_workers = min(
            10,
            settings.asset_card_refresh_workers,
            scan_postprocess_workers,
        )
        self.settings = settings
        self.execution_owner = execution.EmbeddedOwner()
        self.recovery_stop = threading.Event()
        self.database_recovery = DatabaseRecovery(probe=self.execution_owner.guard(ReadinessRepository().probe))
        self.session = RuntimeSession()
        self.repositories = RepositoryBundle(coverage_stale_days=settings.coverage_stale_days)
        self.operation_runner = OperationRunner(
            {
                "scan-postprocess": scan_postprocess_workers,
                "docker-group-cleanup": 4,
                "vm-workflow": 4,
                "automation-run": 2,
                "automation-scheduler": 1,
                "passport-sync-scheduler": 1,
                "asset-card-bulk-refresh": 1,
                "asset-card": 2,
            }
        )
        self.background = EmbeddedJobs(self.operation_runner)
        self.services = ServiceBundle(
            self.repositories,
            coverage_stale_days=settings.coverage_stale_days,
            automation_webhook_enabled=bool(settings.automation_webhook_url),
            operation_runner=self.operation_runner,
            reconciliation_workers=settings.reconciliation_workers,
        )
        self.background_request_semaphore = threading.BoundedSemaphore(settings.background_request_limit)
        self.asset_card_refresh_semaphore = threading.BoundedSemaphore(asset_card_refresh_workers)
        self.asset_metadata_cache: dict[tuple[str, str], tuple[float, dict]] = {}
        self.asset_metadata_inflight: dict[tuple[str, str], threading.Event] = {}
        self.asset_metadata_cache_lock = threading.Lock()

    def start(self) -> None:
        self.recovery_stop.clear()
        self.operation_runner.start()

    def shutdown(self) -> None:
        self.database_recovery.stop()
        self.recovery_stop.set()
        self.background.stop()
        self.operation_runner.shutdown(wait=True, timeout=30)
        self.execution_owner.close()
