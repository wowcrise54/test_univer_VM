"""Normalize collection limits and validate the shape of MP VM pages."""
from typing import Any

from .common import extract_collection_count


def collection_total(response: Any) -> int | None:
    if not isinstance(response, dict):
        return None
    # Some endpoints return both the current page count and an overall total.
    for key in ("totalCount", "totalItems", "total", "count"):
        if response.get(key) is not None:
            return extract_collection_count({key: response[key]})
    return None


def valid_collection_response(response: Any) -> bool:
    if isinstance(response, list):
        return True
    if not isinstance(response, dict):
        return False
    if any(response.get(key) is not None for key in ("count", "total", "totalCount", "totalItems")):
        if collection_total(response) is None:
            return False
    return any(isinstance(response.get(key), list) for key in ("items", "data"))


def collection_maximum(value: int) -> int | None:
    # Existing clients and queued jobs send 5000 even for a default full build.
    return None if value == 5000 else value
