from concurrent.futures import Future
from unittest.mock import Mock

import pytest

from app.core.runtime import EmbeddedJobs


def test_external_mode_disables_both_embedded_loops(monkeypatch):
    monkeypatch.setenv("MPVM_EXTERNAL_WORKERS", "1")
    runner = Mock()
    runtime = EmbeddedJobs(runner)
    runtime.start()
    runner.submit.assert_not_called()


def test_embedded_start_is_idempotent_and_stop_signals_both_roles(monkeypatch):
    monkeypatch.delenv("MPVM_EXTERNAL_WORKERS", raising=False)
    runner = Mock()
    runner.submit.side_effect = lambda *_: Future()
    runtime = EmbeddedJobs(runner)
    runtime.start()
    runtime.start()
    calls = runner.submit.call_args_list
    assert [call.args[2] for call in calls] == ["scheduler", "worker"]
    runtime.stop()
    assert all(call.args[3].is_set() for call in calls)
    runtime.start()
    assert len(calls) == 4
    assert not calls[-1].args[3].is_set()
    runtime.stop()


@pytest.mark.parametrize("index", [0, 1])
def test_restart_only_finished_role(monkeypatch, index):
    monkeypatch.delenv("MPVM_EXTERNAL_WORKERS", raising=False)
    tasks = [Future(), Future(), Future()]
    runner = Mock()
    runner.submit.side_effect = tasks
    runtime = EmbeddedJobs(runner)
    runtime.start()
    tasks[index].set_result(None)
    runtime.start()
    runtime.start()
    calls = runner.submit.call_args_list
    assert len(calls) == 3
    assert calls[2] == calls[index]
    runtime.stop()
    assert all(call.args[3].is_set() for call in calls)


def test_retry_partial_start_preserves_scheduler(monkeypatch):
    monkeypatch.delenv("MPVM_EXTERNAL_WORKERS", raising=False)
    runner = Mock()
    runner.submit.side_effect = [Future(), RuntimeError("busy"), Future()]
    runtime = EmbeddedJobs(runner)
    with pytest.raises(RuntimeError, match="busy"):
        runtime.start()
    runtime.start()
    calls = runner.submit.call_args_list
    assert [call.args[2] for call in calls] == ["scheduler", "worker", "worker"]
    runtime.stop()
    assert all(call.args[3].is_set() for call in calls)


def test_composition_root_resolves_all_declared_dependencies():
    from app import main

    bindings = main.runtime.bindings
    assert bindings.contracts
    for contract in bindings.contracts:
        dependencies = bindings.resolve(contract)
        assert isinstance(dependencies, contract)
        assert dependencies is not main
        assert not hasattr(dependencies, "__dict__")
        if hasattr(dependencies, "state"):
            assert dependencies.state is main.runtime.state
            assert not hasattr(dependencies.state, "CONTAINER")


def test_worker_bootstrap_does_not_load_http_application():
    import subprocess
    import sys

    subprocess.run(
        [sys.executable, "-c", """
import sys
from app.bootstrap import runtime
from app.execution_worker import Consumer
assert Consumer(runtime.CONTAINER).runner is runtime.CONTAINER.operation_runner
assert 'app.main' not in sys.modules
"""],
        check=True, timeout=30,
    )
