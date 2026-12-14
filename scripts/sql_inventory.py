"""List runtime SQL call sites, without logging SQL literals or parameters.

Run inside the tests image from the repository root. Optional coverage JSON
must come from the same source revision. A line hit is not a timing sample.
"""

import argparse
import ast
import csv
import json
import sys
from pathlib import Path


def inventory(path: Path, coverage: dict):
    tree = ast.parse(path.read_text(encoding="utf-8-sig"))
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    hits = set(coverage.get(path.as_posix(), {}).get("executed_lines", []))
    for node in sorted(
        (node for node in ast.walk(tree) if isinstance(node, ast.Call)),
        key=lambda node: node.lineno,
    ):
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr in {"execute", "executemany", "copy"}:
            if ast.unparse(func.value) in {"copy", "super()"}:
                continue
            method = func.attr
        elif isinstance(func, ast.Name) and func.id == "copy_rows":
            method = func.id
        else:
            continue
        child: ast.AST = node
        parent = parents.get(child)
        loop = False
        owner = "<module>"
        while parent is not None:
            if isinstance(parent, ast.FunctionDef | ast.AsyncFunctionDef):
                owner = parent.name
                break
            if isinstance(parent, ast.For | ast.AsyncFor) and child is not parent.iter:
                loop = True
            if isinstance(parent, ast.While | ast.ListComp | ast.DictComp | ast.GeneratorExp | ast.SetComp):
                # The outermost iterable is evaluated once, before the loop.
                if isinstance(parent, ast.While) or child is not parent.generators[0] or parent.generators[0].ifs:
                    loop = True
            child = parent
            parent = parents.get(parent)
        yield path.as_posix(), node.lineno, owner, method, int(loop), int(node.lineno in hits) if coverage else ""


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--coverage", type=Path)
    args = parser.parse_args()
    coverage = json.loads(args.coverage.read_text(encoding="utf-8"))["files"] if args.coverage else {}
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(("file", "line", "function", "method", "in_loop", "line_hit"))
    for root in ("app", "mcp_server"):
        for path in sorted(Path(root).rglob("*.py")):
            writer.writerows(inventory(path, coverage))


if __name__ == "__main__":
    main()
