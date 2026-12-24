from threading import Event
from unittest.mock import Mock

import pytest

from app.core.config import Settings
from app.core.container import AppContainer, RuntimeSession
from app.core.limits import ExecutionLimits
from app.core.runtime import OperationRunner
from app.domain.errors import InvalidInput
from app.domain.workflows import Resume, recovery, settle_attempt
from app.services.workflow_engine import WorkflowEngine


def test_recovery_requires_positive_evidence_before_resuming_remote_work():
    assert recovery("cancelled", cancelled=True) == Resume.IGNORE
    assert recovery("cancelling", cancelled=False, checkpoint=True) == Resume.CANCEL
    assert recovery("running", cancelled=False, uncertain=True) == Resume.REVIEW
    assert recovery("running", cancelled=False, checkpoint=True) == Resume.MONITOR
    assert recovery("queued", cancelled=False) == Resume.RUN
    assert settle_attempt(3, 5, error="timeout", interrupted=False).delay == 8
    assert settle_attempt(5, 5, error="timeout", interrupted=False).state == "failed"
    assert settle_attempt(1, 5, error=None, interrupted=True).restore_attempt


def test_engine_rejects_bad_contracts_and_permanent_errors_without_replaying_them():
    store = Mock()
    job = {"id": 4, "kind": "build", "attempts": 1, "payload_version": 2}
    store.claim.return_value = job
    handler = Mock(side_effect=InvalidInput("bad input"))
    engine = WorkflowEngine(store, {"build": handler})
    with pytest.raises(ValueError):
        engine.work_once(Event(), ["unknown"])
    store.claim.assert_not_called()
    assert engine.work_once(Event())
    handler.assert_not_called()
    store.settle.assert_called_once_with(job, "unsupported_payload_version", interrupted=False, retryable=False)
    job["payload_version"] = 1
    assert engine.work_once(Event())
    store.settle.assert_called_with(job, "InvalidInput", interrupted=False, retryable=False)
    handler.side_effect = TimeoutError()
    assert engine.work_once(Event())
    store.settle.assert_called_with(job, "TimeoutError", interrupted=False, retryable=True)


def test_container_uses_injected_resources_and_consistent_limits():
    settings = Settings(background_request_limit=3, scan_postprocess_workers=2, asset_card_refresh_workers=5)
    limits = ExecutionLimits.from_settings(settings)
    assert limits.card_requests <= 3 and limits.passport_details <= 3 and limits.card_refresh == 2
    runner = OperationRunner(limits.queues())
    session = RuntimeSession()
    container = AppContainer(settings, runner=runner, session=session)
    assert container.session is session
    assert container.services.vm_workflows.runner is runner
    assert runner.available("scan-postprocess") == limits.scans
    container.shutdown()


def test_scoped_factory_override_reaches_all_external_handlers(monkeypatch):
    from app import main, wiring

    factory = Mock()
    monkeypatch.setattr(main.CONTAINER, "client_factory", factory)
    configured = [
        module.ports().MpVmClient
        for name, module in vars(wiring).items()
        if name.startswith(("api_", "services_")) and hasattr(module.ports(), "MpVmClient")
    ]
    assert len(configured) == 5
    assert all(handler is factory for handler in configured)


def test_late_automation_dispatch_cannot_rerun_terminal_steps():
    from app.automations.service import AutomationService

    repository = Mock()
    repository.get_run.return_value = {"status": "completed"}
    runner = OperationRunner({"automation-run": 1})
    handler = Mock()
    service = AutomationService(repository, runner, Settings(_env_file=None), handler, lambda: False)
    service.execute_run("complete")
    handler.assert_not_called()
    repository.set_run_status.assert_not_called()
    runner.shutdown()
