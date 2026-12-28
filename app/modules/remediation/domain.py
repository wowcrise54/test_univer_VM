"""A failed read is distinguishable from a successful read with zero changes."""
from typing import NotRequired, TypedDict


class ReconciliationError(TypedDict):
    asset_id: str
    message: str


class ReconciliationResult(TypedDict):
    created: int
    reopened: int
    resolved: int
    errors: NotRequired[list[ReconciliationError]]


def empty_result() -> ReconciliationResult:
    return {"created": 0, "reopened": 0, "resolved": 0}


def reconciliation_error(asset_id: str) -> ReconciliationError:
    return {"asset_id": asset_id, "message": "Сверка актива не выполнена. Повторите после проверки журнала."}
