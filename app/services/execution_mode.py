import json
import os
import socket
from http.client import HTTPConnection
from http.client import HTTPException as ProtocolError
from typing import Any

from pydantic import BaseModel

from .. import tracing
from ..diagnostics import current_trace_id
from ..domain.errors import IntegrationUnavailable, ServiceError
from ..mpvm_identity import current

SOCKET = "/run/mpvm-execution/remote.sock"
PROTOCOL_VERSION = 2


def external() -> bool:
    return os.getenv("MPVM_EXTERNAL_EXECUTION") == "1"


def owns(role: str) -> bool:
    return not external() or os.getenv("MPVM_EXECUTION_ROLE") == role


def forward() -> bool:
    return external() and not os.getenv("MPVM_EXECUTION_ROLE")


class WorkerConnection(HTTPConnection):
    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(5)
        self.sock.connect(SOCKET)
        self.sock.settimeout(7200)


def invoke(action: str, payload: BaseModel, target: str = "", key: str | None = None,
           *, defer_start: bool = False) -> dict[str, Any]:
    """Only validated application DTOs and a pinned identity travel over the private socket."""
    from .personal_sessions import ReconnectRequired, read

    principal = current.get()
    if not principal or not read(principal):
        raise ReconnectRequired()
    if action == "start" and defer_start and key:
        from .deferred_scan import queued_scan

        existing = queued_scan(target, payload, key, create=False)
        if existing:
            return existing
    body = json.dumps({
        "protocol_version": PROTOCOL_VERSION,
        "traceparent": tracing.header(),
        "user_id": principal.user_id, "binding": principal.binding, "trace": current_trace_id(),
        "payload": payload.model_dump(mode="json"), "target": target, "key": key,
    })
    conn = WorkerConnection("localhost")
    try:
        try:
            conn.connect()
        except (FileNotFoundError, ConnectionRefusedError, TimeoutError):
            if action != "start" or not defer_start:
                raise
            from .deferred_scan import queued_scan

            queued = queued_scan(target, payload, key, create=True)
            assert queued is not None
            return queued
        conn.request("POST", f"/{action}", body, {"Content-Type": "application/json"})
        response = conn.getresponse()
        data = json.loads(response.read())
        if not isinstance(data, dict):
            raise ValueError("Invalid execution response")
        if response.status >= 400:
            raise ServiceError(response.status, detail=data.get("detail"))
        return data
    except (OSError, ProtocolError, ValueError) as exc:
        # Never replay an ambiguous remote start automatically.
        raise IntegrationUnavailable("Worker MP VM недоступен. Проверьте состояние операции.") from exc
    finally:
        conn.close()
