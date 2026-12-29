"""Only call after validating completeness and persistence of every local card."""
from typing import Any

from ..mpvm.client import MpVmClient
from ..mpvm.task_status import parse_asset_removal_operation
from ..repositories import external_operations as journal
from ..repositories.asset_cards import guard
from .mpvm_capacity import origin


def start(client: MpVmClient, token: str, assets: list[str], key: str, *, resume_only: bool = False) -> str:
    url = getattr(getattr(client, "auth", None), "api_url", None)
    endpoint = origin(url) if isinstance(url, str) and url else None
    existing = journal.reserve(key, assets, resume_only=resume_only, endpoint=endpoint)
    if existing:
        return existing
    try:
        guard.verify()
        operation = client.remove_assets(token, assets)
        journal.submitted(key, operation)
    except Exception as exc:
        raise journal.ReviewRequired() from exc
    return operation


def record_result(key: str, operation: str, ok: bool, raw: dict[str, Any] | None) -> None:
    # A timeout or cancellation isn't proof that MP VM stopped the operation.
    if ok or (raw and parse_asset_removal_operation(raw)[0]):
        journal.finish(key, operation, ok)
