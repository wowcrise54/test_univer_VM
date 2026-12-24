from __future__ import annotations

import json
import logging
import threading
from concurrent.futures import Future
from typing import Any

from ..diagnostics import log_event, redact
from . import scan_lease

SCAN_LOG = logging.getLogger("uvicorn.error")


class ScanPostprocessCancelled(RuntimeError):
    pass


def scan_log(level: int, event: str, **fields: Any) -> None:
    log_event("app", event, level=level, component="scan-postprocess", **fields)
    payload = {"event": event, **{key: value for key, value in fields.items() if value is not None}}
    SCAN_LOG.log(level, "[scan-postprocess] %s", json.dumps(redact(payload), ensure_ascii=False, default=str))


SCAN_POSTPROCESS_FUTURES: dict[str, Future[Any]] = {}


SCAN_POSTPROCESS_FUTURES_LOCK = threading.Lock()


SCAN_POSTPROCESS_CANCEL_EVENTS: dict[str, threading.Event] = {}


def raise_if_scan_postprocess_cancelled(run_id: str) -> None:
    scan_lease.check()
    with SCAN_POSTPROCESS_FUTURES_LOCK:
        cancel_event = SCAN_POSTPROCESS_CANCEL_EVENTS.get(run_id)
    if cancel_event and cancel_event.is_set():
        raise ScanPostprocessCancelled("Scan post-processing was cancelled.")


def scan_postprocess_cancel_event(run_id: str) -> threading.Event | None:
    with SCAN_POSTPROCESS_FUTURES_LOCK:
        return SCAN_POSTPROCESS_CANCEL_EVENTS.get(run_id)
