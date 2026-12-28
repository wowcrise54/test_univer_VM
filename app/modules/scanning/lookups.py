from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import requests

from ...core.ports import ApiSessionPorts
from ...mpvm.client_base import MpVmApiError
from ...mpvm.common import request_error, simplify_named_items


@dataclass(frozen=True, slots=True)
class ScannerLookups:
    deps: ApiSessionPorts

    def mpvm_lookups(self) -> dict[str, Any]:
        client, token = self.deps.require_mpvm()
        try:
            return {
                "credentials": simplify_named_items(client.list_credentials(token)),
                "scopes": simplify_named_items(client.list_scopes(token)),
                "scanner_profiles": simplify_named_items(client.list_scanner_profiles(token)),
                "agents": client.list_scanner_agents(token),
            }
        except (MpVmApiError, requests.RequestException) as exc:
            raise request_error(exc) from exc
