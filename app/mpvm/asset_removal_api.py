from __future__ import annotations

import threading
import time
from typing import Any

from ..diagnostics import log_event
from .client_base import (
    ClientBase,
    MpVmApiError,
    compact_json_summary,
)
from .endpoints import (
    ASSET_REMOVE_OPERATION_PATH,
)
from .task_status import (
    parse_asset_removal_operation,
)


class AssetRemovalApi(ClientBase):
    def remove_assets(self, access_token: str, asset_ids: list[str]) -> str:
        response = self.session.post(
            self._api_url(ASSET_REMOVE_OPERATION_PATH),
            headers=self._bearer_headers(access_token),
            json={"assetsIds": asset_ids},
            timeout=self.auth.timeout,
        )
        data = self._json_response(response, "start asset removal")
        operation_id = data.get("operationId")
        if not operation_id:
            raise MpVmApiError(f"Asset removal response does not contain operationId: {compact_json_summary(data)}")
        return str(operation_id)

    def get_asset_removal_operation(self, access_token: str, operation_id: str) -> dict[str, Any]:
        response = self.session.get(
            self._api_url(ASSET_REMOVE_OPERATION_PATH),
            headers=self._bearer_headers(access_token),
            params={"operationId": operation_id},
            timeout=self.auth.timeout,
        )
        self._raise_for_status(response, "get asset removal operation")
        if response.status_code == 202 and not response.content.strip():
            return {"status": "processing", "httpStatus": 202}
        try:
            data = response.json()
        except ValueError as exc:
            raise MpVmApiError("Cannot parse JSON while trying to get asset removal operation.") from exc
        if not isinstance(data, dict):
            raise MpVmApiError(f"Unexpected asset removal operation response: {compact_json_summary(data)}")
        return data

    def wait_for_asset_removal(
        self,
        access_token: str,
        operation_id: str,
        timeout_seconds: float = 1800,
        poll_seconds: float = 10,
        cancel_event: threading.Event | None = None,
    ) -> tuple[bool, str, dict[str, Any] | None]:
        started = time.monotonic()
        deadline = started + timeout_seconds
        last_data: dict[str, Any] | None = None
        last_message = f"operation {operation_id} is not finished"
        delay = min(1.0, poll_seconds)
        polls = 0
        while time.monotonic() < deadline:
            if cancel_event and cancel_event.is_set():
                return False, "cancelled by operator", last_data
            requested = time.monotonic()
            last_data = self.get_asset_removal_operation(access_token, operation_id)
            polls += 1
            done, ok, message = parse_asset_removal_operation(last_data)
            if polls == 1 or done:
                log_event("app", "asset_removal_poll", operation_id=operation_id, polls=polls, done=done,
                          requested_ms=round((requested - started) * 1000, 2),
                          elapsed_ms=round((time.monotonic() - started) * 1000, 2))
            last_message = message
            if done:
                return ok, message, last_data
            # First read is immediate. Check short operations again at 1, 3, 7s,
            # then back off to the caller's cadence without oversleeping the deadline.
            now = time.monotonic()
            until_regular = started + poll_seconds - now
            interval = min(delay, until_regular) if until_regular > 0 else poll_seconds
            wait = max(0.0, min(interval, deadline - now))
            delay = min(poll_seconds, delay * 2)
            if cancel_event:
                if cancel_event.wait(wait):
                    return False, "cancelled by operator", last_data
            else:
                time.sleep(wait)
        return False, f"timeout after {timeout_seconds / 60:.1f} minute(s); last status: {last_message}", last_data
