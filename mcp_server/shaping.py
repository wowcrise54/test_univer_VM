from __future__ import annotations

import json
from typing import Any


def _dumps(value: Any) -> str:
    # Compact form: indentation and spaces cost an LLM client tokens and push the answer over the size limit.
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str)


def _size(value: Any) -> int:
    return len(_dumps(value))


def _update_page(page: dict[str, Any]) -> None:
    key, total_key = ("hosts", "total_hosts") if "hosts" in page else ("rows", "total")
    rows, total, offset = page.get(key), page.get(total_key), page.get("offset")
    if isinstance(rows, list) and isinstance(total, int) and isinstance(offset, int):
        page["returned"] = len(rows)
        end = offset + len(rows)
        page["next_offset"] = end if rows and end < total else None
        if "has_more" in page:
            page["has_more"] = end < total


def _fit(data: Any, max_chars: int) -> tuple[dict[str, Any], str]:
    """Keep the serialized result of the size check for the MCP response."""
    result: dict[str, Any] = dict(data) if isinstance(data, dict) else {"rows": data}
    pages = [result]
    for key in ("operations", "assets", "resolution_stats"):
        if isinstance(result.get(key), dict):
            result[key] = dict(result[key])
            pages.append(result[key])
    for page in pages:
        _update_page(page)
    while True:
        encoded = _dumps(result)
        if len(encoded) <= max_chars:
            return result, encoded
        candidates = [
            (page, key, value) for page in pages for key, value in page.items()
            if key not in {"host_columns", "columns"} and isinstance(value, list) and len(value) > 1
        ]
        if not candidates:
            notice = {
                "truncated": True,
                "truncated_note": "Result exceeds the size limit even without extra rows. Narrow the query or use brief detail.",
            }
            return notice, _dumps(notice)
        page, key, value = max(candidates, key=lambda item: _size(item[2]))
        page[key] = value[: len(value) // 2]
        if key == "rows" and "has_more" in page:
            page["has_more"] = True
        _update_page(page)
        result["truncated"] = True
        result["truncated_note"] = "Result shortened. Use next_offset if available or narrow the query."


def fit_response(data: Any, max_chars: int) -> dict[str, Any]:
    """Preserve positional column definitions and advance only by delivered rows."""
    return _fit(data, max_chars)[0]


def render(data: Any, max_chars: int) -> str:
    """The tool result: ``data`` fitted to ``max_chars`` and serialized as compact JSON."""
    return _fit(data, max_chars)[1]
