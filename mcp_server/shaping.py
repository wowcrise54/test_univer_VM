from __future__ import annotations

import json
from typing import Any

from .client import ApiError


def _dumps(value: Any) -> str:
    # Compact form: indentation and spaces cost an LLM client tokens.
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str)


def _size(value: Any) -> int:
    return len(_dumps(value))


def _page_key(value: dict[str, Any]) -> str | None:
    if not isinstance(value.get("offset"), int):
        return None
    for key, total_key in (("hosts", "total_hosts"), ("rows", "total"), ("items", "total")):
        if isinstance(value.get(key), list) and isinstance(value.get(total_key), int):
            return key
    return None


def _mark_page(value: dict[str, Any], key: str) -> None:
    returned = len(value[key])
    next_offset = value["offset"] + returned
    total = value["total_hosts" if key == "hosts" else "total"]
    value["returned"] = returned
    value["next_offset"] = next_offset if returned and next_offset < total else None
    value["has_more"] = next_offset < total


def _fit(data: Any, max_chars: int, *, paged: bool) -> tuple[dict[str, Any], str]:
    """Fit the JSON response without silently skipping rows or splitting a schema.

    For a paginated response only the page rows may be shortened. Metadata and
    positional column definitions remain intact. If even one row or required
    metadata cannot fit, report an explicit tool error rather than invalid JSON
    or a misleading partial row.
    """
    result: dict[str, Any] = data if isinstance(data, dict) else {"rows": data}
    result = dict(result)
    initial_key = _page_key(result) if paged else None
    if initial_key:
        _mark_page(result, initial_key)
    for name in ("operations", "assets"):
        if paged and isinstance(result.get(name), dict) and (nested_page := _page_key(result[name])):
            result[name] = dict(result[name])
            _mark_page(result[name], nested_page)
    encoded = _dumps(result)
    if len(encoded) <= max_chars:
        return result, encoded

    result = dict(result)
    result["truncated"] = True
    result["truncated_note"] = (
        "Response shortened to fit the size limit. Continue with next_offset if present; "
        "otherwise narrow the query or request a smaller page."
    )
    key = _page_key(result) if paged else None

    # These tools return a single paginated object nested inside a summary.
    nested_key = next(
        (name for name in ("operations", "assets")
         if paged and isinstance(result.get(name), dict) and _page_key(result[name])),
        None,
    )
    if nested_key:
        result[nested_key] = dict(result[nested_key])
    if isinstance(result.get("resolution_stats"), dict):
        result["resolution_stats"] = dict(result["resolution_stats"])

    for _ in range(40):
        encoded = _dumps(result)
        if len(encoded) <= max_chars:
            return result, encoded
        if key:
            target, list_key = result, key
        elif nested_key:
            target = result[nested_key]
            nested_list_key = _page_key(target)
            assert nested_list_key is not None
            list_key = nested_list_key
        else:
            target = result["resolution_stats"] if isinstance(result.get("resolution_stats"), dict) else result
            candidates = [
                (name, value) for name, value in target.items()
                if isinstance(value, list) and len(value) > 1
                and name not in ("columns", "host_columns")
            ]
            if not candidates:
                break
            list_key = max(candidates, key=lambda item: _size(item[1]))[0]
        rows = target[list_key]
        if len(rows) <= 1:
            break
        target[list_key] = rows[: max(1, len(rows) // 2)]
        if list_key == "rows" and "has_more" in target:
            target["has_more"] = True
        if key or nested_key:
            _mark_page(target, list_key)
            target["truncated"] = True

    encoded = _dumps(result)
    if len(encoded) <= max_chars:
        return result, encoded
    if not key and not nested_key:
        notice = {
            "truncated": True,
            "truncated_note": "Result exceeds the size limit even without extra rows. Narrow the query or use brief detail.",
        }
        return notice, _dumps(notice)
    raise ApiError(413, "RESPONSE_TOO_LARGE", "Response exceeds the size limit; narrow the query or request a smaller page.")


def fit_response(data: Any, max_chars: int, *, paged: bool = True) -> dict[str, Any]:
    return _fit(data, max_chars, paged=paged)[0]


def render(data: Any, max_chars: int, *, paged: bool = True) -> str:
    """The tool result: a bounded, compact JSON response."""
    return _fit(data, max_chars, paged=paged)[1]
