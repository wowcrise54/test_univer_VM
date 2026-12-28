from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from .. import auth
from ..persistence import schema
from ..repositories import operations as operations_repo
from ..repositories import passport_refresh
from ..repositories.asset_cards import build_jobs as build_jobs_repo
from ..repositories.jobs import submit_singleton
from ..repositories.passports import detail_jobs as detail_jobs_repo
from ..repositories.scan_tasks import postprocess as postprocess_repo
from . import asset_search_backfill, removal_recovery, scan_postprocess
from .execution_mode import external
from .personal_sessions import resume_personal

if TYPE_CHECKING:
    from ..bootstrap import Application


def database_startup_steps(runtime: Application) -> list[tuple[str, Callable[[], Any]]]:
    """Compatibility wiring for existing use cases, in dependency order.

    Each completed stage is checkpointed by DatabaseRecovery. Keeping scheduler
    activation last prevents it from observing partially initialized state.
    """
    steps: list[tuple[str, Callable[[], Any]]] = [
        ("migrations", lambda: schema.init_db()),
        ("rbac", lambda: auth.ensure_rbac_catalog()),
        ("bootstrap", lambda: auth.ensure_bootstrap_admin(
            runtime.SETTINGS.bootstrap_admin_username,
            runtime.SETTINGS.bootstrap_admin_password,
            runtime.SETTINGS.bootstrap_admin_display_name,
        )),
        ("embedded_owner", lambda: runtime.CONTAINER.execution_owner.acquire()),
        ("passport_jobs", lambda: detail_jobs_repo.interrupt_active_vulnerability_passport_detail_jobs()),
        ("passport_refresh", lambda: passport_refresh.interrupt_active()),
        ("card_jobs", lambda: build_jobs_repo.interrupt_active_asset_card_build_jobs()),
        ("postprocess_leases", lambda: postprocess_repo.release_scan_postprocess_leases(runtime.CONTAINER.execution_owner.remote)),
        ("operations", lambda: operations_repo.sync_operations_from_sources()),
        ("stale_operations", lambda: operations_repo.interrupt_stale_operations()),
        ("snapshot", lambda: runtime.CONTAINER.services.vulnerabilities.ensure_baseline()),
        # Walks every asset one by one; the API does not need it to start serving.
        ("remediation", lambda: submit_singleton(
            "remediation", {"stale_days": runtime.SETTINGS.coverage_stale_days},
        )),
        ("digest", lambda: runtime.CONTAINER.services.remediation.ensure_daily_digest(
            webhook_enabled=bool(runtime.SETTINGS.automation_webhook_url),
        )),
        ("backfill", lambda: asset_search_backfill.start_asset_search_backfill(strict=True)),
        ("removal_recovery", lambda: runtime.CONTAINER.operation_runner.submit(
            "removal-recovery", removal_recovery.run, runtime.CONTAINER.recovery_stop,
        )),
        ("postprocess_resume", lambda: scan_postprocess.resume_scan_postprocess_runs(strict=True)),
        ("workflow_resume", lambda: runtime.CONTAINER.services.vm_workflows.resume()),
        ("personal_resume", lambda: resume_personal(runtime.resume_connected_workflows)),
        ("automation_resume", lambda: runtime.get_automation_service().resume_runs()),
        ("scheduler", lambda: runtime.get_automation_service().start_scheduler()),
        ("vulnerability_dashboard", lambda: runtime.VULNERABILITY_DASHBOARD_SCHEDULER.start()),
        ("passport_link_repair", lambda: runtime.PASSPORT_LINK_REPAIR.start()),
        ("background", lambda: runtime.CONTAINER.background.start()),
        ("passport_sync_scheduler", lambda: runtime.PASSPORT_SYNC_SCHEDULER.start()),
    ]
    if external():
        delegated = {"removal_recovery", "embedded_owner", "passport_jobs", "passport_refresh", "card_jobs", "postprocess_leases", "postprocess_resume", "workflow_resume",
                     "personal_resume", "automation_resume", "scheduler", "passport_sync_scheduler"}
        return [step for step in steps if step[0] not in delegated]
    return steps
