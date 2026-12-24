"""Reconcile confirmed request IDs through MP VM status reads only."""

from threading import Event
from typing import Any

from ..diagnostics import log_exception
from ..mpvm.task_status import parse_asset_removal_operation
from ..mpvm_identity import Principal, current
from ..repositories import execution
from ..repositories import external_operations as journal
from .mpvm_capacity import origin
from .mpvm_session import require_mpvm


def check(row: dict[str, Any]) -> None:
    identity = row["execution_identity"]
    principal = None
    if identity != "service":
        if not row["user_id"] or not execution.may_execute(row["user_id"], identity, "assets.read"):
            journal.checked(row["request_key"], row["version"], "awaiting_auth")
            return
        principal = Principal(row["user_id"], identity)
    handle = current.set(principal)
    client = None
    try:
        client, token = require_mpvm()
        if origin(client.auth.api_url) != row["endpoint"]:
            journal.checked(row["request_key"], row["version"], "endpoint_changed")
            return
        raw = client.get_asset_removal_operation(token, row["operation_id"])
        done, ok, _ = parse_asset_removal_operation(raw)
        if done:
            journal.finish(row["request_key"], row["operation_id"], ok)
        else:
            journal.checked(row["request_key"], row["version"], "processing")
    finally:
        current.reset(handle)
        if principal and client:
            client.session.close()


def reconcile(stop: Event) -> None:
    for row in journal.claim_checks():
        if stop.is_set():
            return
        try:
            check(row)
        except Exception:
            journal.checked(row["request_key"], row["version"], "unavailable")
            log_exception("scan", "removal.check.failed", request_key=row["request_key"])


def run(stop: Event) -> None:
    while not stop.is_set():
        try:
            reconcile(stop)
        except Exception:
            log_exception("scan", "removal.recovery.failed")
        stop.wait(30)
