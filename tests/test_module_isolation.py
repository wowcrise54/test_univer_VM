"""An app created for a worker or a test must not replace another app's dependencies."""
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

from app.api import asset_cards, session
from app.bootstrap import Application, runtime
from app.core.config import Settings
from app.services import asset_card_build_jobs, asset_card_refresh, scan_postprocess, vm_workflow_calls


def test_building_another_application_does_not_replace_live_bindings():
    first = asset_cards.ports().CONTAINER
    second = Application(Settings(_env_file=None, background_request_limit=2))
    try:
        assert asset_cards.ports().CONTAINER is first is runtime.CONTAINER
        with second.scope():
            assert asset_cards.ports().CONTAINER is second.CONTAINER
            assert scan_postprocess.ports().CONTAINER is second.CONTAINER
            with runtime.scope():
                assert session.ports().SESSION is first.session
            assert session.ports().SESSION is second.SESSION
        assert session.ports().SESSION is first.session
    finally:
        second.CONTAINER.shutdown()


def test_interleaved_scopes_keep_dependencies_when_handed_to_worker_threads():
    apps = [Application(Settings(_env_file=None, background_request_limit=n)) for n in (2, 4)]
    ready = Barrier(2, timeout=5)

    def visit(app):
        with app.scope():
            ready.wait()
            runner = app.CONTAINER.operation_runner
            return runner.submit("asset-card", lambda: asset_card_build_jobs.ports().CONTAINER).result(5)

    try:
        assert all(hasattr(app, "scope") for app in apps)
        with ThreadPoolExecutor(2) as pool:
            result = list(pool.map(visit, apps))
        assert result == [app.CONTAINER for app in apps]
        assert asset_cards.ports().CONTAINER is runtime.CONTAINER
    finally:
        for app in apps:
            app.CONTAINER.shutdown()


def test_workflow_and_automation_adapters_are_application_services():
    for deps in (asset_card_refresh.ports(), vm_workflow_calls.ports(),
                 scan_postprocess.ports()):
        for slot in deps.__slots__:
            target = getattr(deps, slot)
            if callable(target):
                assert not getattr(target, "__module__", "").startswith("app.api."), slot
    workflow = runtime.CONTAINER.services.vm_workflows
    assert not workflow.operation_canceller.__module__.startswith("app.api.")
    assert not workflow.status_provider.__module__.startswith("app.api.")


def test_metadata_cache_belongs_to_the_application_not_the_imported_module(monkeypatch):
    from types import SimpleNamespace

    from app.services import asset_card_builder

    class Client:
        auth = SimpleNamespace(api_url="https://synthetic.invalid/isolated")

        def __init__(self, value):
            self.value = value

        def create_asset_timeline_token(self, *_):
            return "timeline"

        def get_asset_tree_root(self, *_):
            return {"objectId": "asset", "type": "Fixture", "data": {"name": "sample"}}

        def get_asset_metadata(self, *_):
            return {"properties": [], "label": self.value}

    monkeypatch.setattr(asset_card_builder, "build_asset_vulnerability_snapshot", lambda **kw: {})
    apps = [Application(Settings(_env_file=None)) for _ in range(2)]
    try:
        for index, value in [(0, "A"), (1, "B"), (0, "A")]:
            with apps[index].scope():
                result = asset_card_builder.build_asset_card(
                    client=Client(value), token="synthetic", asset_id="asset",
                    timeline_timestamp=1, limit_per_collection=1, max_items_per_collection=1, max_depth=3,
                )
                assert result["metadata"]["Fixture"]["label"] == value
                assert apps[index].CONTAINER.asset_metadata_cache
    finally:
        for app in apps:
            app.CONTAINER.shutdown()


def test_domain_and_wiring_guards_cover_nested_imports(monkeypatch):
    import ast

    from tests import architecture_rules

    sample = {
        "app.modules.assets.domain": ast.parse("def submit():\n    from app.repositories import operations"),
        "app.modules.scanning.application": ast.parse("from app.api import scanner_tasks"),
        "app.wiring": ast.parse("from app.api import operations"),
    }
    monkeypatch.setattr(architecture_rules, "modules", lambda: sample)
    issues = architecture_rules.boundary_violations()
    assert len(issues) == 3, issues


def test_extracted_commands_keep_the_critical_branch_budget():
    from scripts.check_coverage_thresholds import module_key

    for path in ("app/modules/assets/application.py", "app/modules/assets/refresh.py",
                 "app/modules/operations/application.py", "app/modules/scanning/application.py"):
        assert module_key(path) == "critical"
