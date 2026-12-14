from concurrent.futures import Future
from unittest.mock import Mock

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


def test_composition_root_resolves_all_declared_dependencies():
    from app import main, wiring

    for name, module in vars(wiring).items():
        if name.startswith(("api_", "services_")):
            dependencies = module.ports()
            assert dependencies is not main
            assert not hasattr(dependencies, "__dict__")
