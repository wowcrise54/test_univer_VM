"""Source-level dependency checks, independent of optional runtime imports."""
from __future__ import annotations

import ast
from collections.abc import Iterator
from functools import cache
from importlib.util import resolve_name
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


@cache
def modules() -> dict[str, ast.Module]:
    return {
        ".".join(path.relative_to(ROOT).with_suffix("").parts): ast.parse(path.read_text(encoding="utf-8"))
        for path in sorted((ROOT / "app").rglob("*.py"))
    }


def imports(name: str, tree: ast.Module, *, nested: bool = True) -> Iterator[tuple[int, str]]:
    package = name.rsplit(".", 1)[0]
    for node in ast.walk(tree) if nested else tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield node.lineno, alias.name
        if isinstance(node, ast.ImportFrom):
            base = resolve_name("." * node.level + (node.module or ""), package)
            for alias in node.names:
                child = f"{base}.{alias.name}"
                yield node.lineno, child if child in modules() or child + ".__init__" in modules() else base


def import_edges() -> dict[str, set[str]]:
    return {
        name: {
            target if target in modules() else target + ".__init__"
            for _, target in imports(name, tree, nested=False)
            if target in modules() or target + ".__init__" in modules()
        } - {name}
        for name, tree in modules().items()
    }


def boundary_violations() -> list[str]:
    violations = []
    for name, tree in modules().items():
        for line, target in imports(name, tree):
            if target == "app.mpvm_client" and name not in {"app.main", "app.wiring"}:
                violations.append(f"{name}:{line} -> {target}")
            if name.startswith("app.persistence.") and target.startswith("app.repositories"):
                violations.append(f"{name}:{line} -> {target}")
            if name.startswith("app.repositories.") and target.startswith(("app.api.", "app.services.", "app.db")):
                violations.append(f"{name}:{line} -> {target}")
            domain = name.startswith("app.domain.") or (
                name.startswith("app.modules.") and name.endswith((".domain", ".projections"))
            )
            if domain and target.startswith(
                ("app.api", "app.services", "app.repositories", "app.persistence", "fastapi", "starlette", "psycopg")
            ):
                violations.append(f"{name}:{line} -> {target}")
            if (name.startswith(("app.services.", "app.modules.")) or name == "app.wiring") and not domain and target.startswith(("app.api", "fastapi")):
                violations.append(f"{name}:{line} -> {target}")
        if name.startswith(("app.api.", "app.modules.")):
            aliases = {}
            for entry in ast.walk(tree):
                if isinstance(entry, ast.Import):
                    aliases.update((a.asname or a.name, a.name) for a in entry.names)
                if isinstance(entry, ast.ImportFrom) and entry.module in {"httpx", "requests"}:
                    aliases.update((a.asname or a.name, f"{entry.module}.{a.name}") for a in entry.names)
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                method = ast.unparse(node.func)
                root, _, suffix = method.partition(".")
                qualified = aliases.get(root, root) + (f".{suffix}" if suffix else "")
                if method.endswith((".execute", ".executemany", ".executescript")) or qualified in {
                    f"{lib}.{verb}" for lib in ("requests", "httpx")
                    for verb in ("get", "put", "post", "patch", "delete", "request", "Session", "Client", "AsyncClient")
                }:
                    violations.append(f"{name}:{node.lineno} -> {method}")
    return violations
