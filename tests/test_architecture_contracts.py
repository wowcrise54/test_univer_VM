"""Contract fingerprints intentionally omit labels, docs and generated operation IDs."""
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from alembic.config import Config
from alembic.script import ScriptDirectory

from app import main
from tests.architecture_rules import ROOT, boundary_violations

BASELINE = Path(__file__).with_name("contracts") / "openapi-v1.json"


def fingerprint(data: Any) -> str:
    def normalize(value: Any) -> Any:
        if isinstance(value, dict):
            return {k: normalize(v) for k, v in value.items()
                    if not (isinstance(v, str) and k in {"summary", "description", "operationId", "title"})}
        if isinstance(value, list):
            return [normalize(v) for v in value]
        return value

    encoded = json.dumps(normalize(data), sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()[:24]


def contracts() -> dict[str, str]:
    schema = main.app.openapi()
    return {
        **{f"{verb.upper()} {path}": fingerprint(spec)
           for path, methods in schema["paths"].items() for verb, spec in methods.items()},
        **{f"schema {name}": fingerprint(spec) for name, spec in schema["components"]["schemas"].items()},
    }


def test_openapi_compatibility():
    current = contracts()
    baseline = json.loads(BASELINE.read_text(encoding="utf-8"))
    changed = [key for key, digest in baseline.items() if current.get(key) != digest]
    assert not changed, f"Review removed/changed contracts: {changed}"


def test_single_migration_head():
    script = ScriptDirectory.from_config(Config(str(ROOT / "alembic.ini")))
    assert len(script.get_heads()) == 1


@pytest.mark.parametrize("module", ["app.main", "app.background", "app.execution_worker", "app.services", "app.mpvm.client"])
def test_entry_points_import_without_prior_module_state(module):
    result = subprocess.run(
        [sys.executable, "-c", f"import {module}"], capture_output=True, timeout=60, text=True,
    )
    assert result.returncode == 0, result.stderr[-1500:]


def test_layer_dependencies():
    assert not (issues := boundary_violations()), issues


if __name__ == "__main__":
    print(json.dumps(contracts(), indent=2, sort_keys=True))
