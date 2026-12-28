from concurrent.futures import BrokenExecutor, Future, ThreadPoolExecutor
from threading import Event
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from app.core.runtime import OperationRunner
from app.execution_worker import Consumer


def test_atomic_admission_and_lane_isolation():
    runner = OperationRunner({"cards": 2})
    release = Event()
    try:
        with ThreadPoolExecutor(8) as pool:
            jobs = list(pool.map(lambda _: runner.try_submit("cards", release.wait, 10), range(32)))
        assert sum(job is not None for job in jobs) == 2
        assert runner.available("cards") == 0
        assert runner.try_submit("other", lambda: 5).result(timeout=2) == 5
    finally:
        release.set()
        runner.shutdown(wait=True)
    runner.start()
    assert runner.available("cards") == 2
    runner.shutdown()


def test_job_exception_isolated_but_executor_loss_is_fatal():
    runner = OperationRunner({"cards": 1})
    consumer = Consumer(SimpleNamespace(operation_runner=runner, services=SimpleNamespace(vm_workflows=None)))
    failed = Mock()
    try:
        assert consumer.dispatch("bad", "cards", lambda: 1 / 0, on_error=failed)
        assert consumer.dispatch("good", "other", lambda: 5)
        assert consumer.active["good"].result(timeout=2) == 5
        with pytest.raises(ZeroDivisionError):
            consumer.active["bad"].result(timeout=2)
        consumer.reap()
        assert not consumer.active
        failed.assert_called_once_with()
        assert consumer.dispatch("next", "cards", lambda: 1)
        assert consumer.active["next"].result(timeout=2) == 1
        consumer.active["fatal"] = Future()
        consumer.active["fatal"].set_exception(BrokenExecutor())
        with pytest.raises(BrokenExecutor):
            consumer.reap()
    finally:
        runner.shutdown(wait=True)


def test_embedded_backlog_is_bounded_and_rejects_before_bulk_registration():
    from app.domain.errors import QueueFull
    from app.services.asset_card_refresh import bulk_admission

    runner = OperationRunner({"asset-card-bulk-refresh": 1})
    release = Event()
    try:
        for _ in range(2):
            runner.submit("asset-card-bulk-refresh", release.wait, 5)
        with pytest.raises(QueueFull) as rejected, bulk_admission(runner):
            pytest.fail("No operation should be registered without a slot")
        assert rejected.value.status_code == 429
        with pytest.raises(QueueFull):
            runner.submit("asset-card-bulk-refresh", release.wait, 5)
        assert runner.rediscover.is_set()
        assert runner.active_count() == 2
    finally:
        release.set()
        runner.shutdown(wait=True)


def test_embedded_rediscovery_does_not_duplicate_a_running_automation():
    from app.automations.service import AutomationService
    from app.core.config import Settings

    repository = Mock()
    runner = OperationRunner({"automation-run": 1})
    service = AutomationService(repository, runner, Settings(_env_file=None), Mock(), lambda: False)
    release = Event()
    second = Event()

    def execute(key):
        if key == "b":
            second.set()
        assert release.wait(10)

    service.execute_run = Mock(side_effect=execute)
    try:
        service._submit_embedded("a")
        service._submit_embedded("a")
        service._submit_embedded("b")
        service._submit_embedded("c")
        assert runner.rediscover.is_set()
        runner.rediscover.clear()
        repository.resumable_runs.return_value = [{"run_id": "c", "status": "queued"}]
        service.resume_deferred()
        assert runner.rediscover.is_set()
        assert runner.active_count() == 2
        release.set()
        assert second.wait(5)
        runner.shutdown(wait=True)
        runner.start()
        runner.rediscover.clear()
        service.resume_deferred()
        assert not runner.rediscover.is_set()
        runner.shutdown(wait=True)
        assert [call.args[0] for call in service.execute_run.call_args_list] == ["a", "b", "c"]
    finally:
        release.set()
        runner.shutdown(wait=True)
