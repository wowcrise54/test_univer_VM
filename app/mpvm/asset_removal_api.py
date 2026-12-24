from __future__ import annotations

import threading
import time
from typing import Any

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
        deadline = time.monotonic() + timeout_seconds
        last_data: dict[str, Any] | None = None
        last_message = f"operation {operation_id} is not finished"
        while time.monotonic() < deadline:
            if cancel_event and cancel_event.is_set():
                return False, "cancelled by operator", last_data
            last_data = self.get_asset_removal_operation(access_token, operation_id)
            done, ok, message = parse_asset_removal_operation(last_data)
            last_message = message
            if done:
                return ok, message, last_data
            if cancel_event:
                if cancel_event.wait(poll_seconds):
                    return False, "cancelled by operator", last_data
            else:
                time.sleep(poll_seconds)
        return False, f"timeout after {timeout_seconds / 60:.1f} minute(s); last status: {last_message}", last_data
