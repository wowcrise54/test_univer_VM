from __future__ import annotations

import threading
from collections.abc import Callable
from concurrent.futures import Future
from dataclasses import dataclass

from ..mpvm.asset_metadata import AssetMetadata
from ..mpvm.client import MpVmClient
from ..mpvm.client_base import AuthConfig
from ..repositories import RepositoryBundle, execution
from ..repositories.readiness import ReadinessRepository
from ..services import ServiceBundle
from ..services.recovery import DatabaseRecovery
from .config import Settings
from .limits import ExecutionLimits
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

    def __init__(
        self, settings: Settings, *, repositories: RepositoryBundle | None = None,
        runner: OperationRunner | None = None, session: RuntimeSession | None = None,
        execution_owner: execution.EmbeddedOwner | None = None,
        client_factory: Callable[[AuthConfig], MpVmClient] | None = None,
    ) -> None:
        self.settings = settings
        self.client_factory = client_factory
        self.limits = ExecutionLimits.from_settings(settings)
        self.execution_owner = execution_owner if execution_owner is not None else execution.EmbeddedOwner()
        self.recovery_stop = threading.Event()
        self.database_recovery = DatabaseRecovery(probe=self.execution_owner.guard(ReadinessRepository().probe))
        self.session = session if session is not None else RuntimeSession()
        self.repositories = repositories if repositories is not None else RepositoryBundle(
            coverage_stale_days=settings.coverage_stale_days,
        )
        self.operation_runner = runner if runner is not None else OperationRunner(self.limits.queues())
        self.background = EmbeddedJobs(self.operation_runner)
        self.services = ServiceBundle(
            self.repositories,
            coverage_stale_days=settings.coverage_stale_days,
            automation_webhook_enabled=bool(settings.automation_webhook_url),
            operation_runner=self.operation_runner,
            reconciliation_workers=self.limits.reconciliation,
        )
        self.background_request_semaphore = threading.BoundedSemaphore(self.limits.requests)
        self.asset_card_refresh_semaphore = threading.BoundedSemaphore(self.limits.card_refresh)
        self.asset_card_build_semaphore = threading.BoundedSemaphore(self.limits.card_builds)
        self.asset_metadata_cache: dict[tuple[str, str], tuple[float, AssetMetadata]] = {}
        self.asset_metadata_inflight: dict[tuple[str, str], Future[AssetMetadata | None]] = {}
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
