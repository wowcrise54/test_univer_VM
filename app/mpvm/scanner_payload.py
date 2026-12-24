from __future__ import annotations

from typing import Any

from .client_base import (
    utc_now_iso_millis,
)


def build_scanner_task_payload(
    *,
    name: str,
    description: str | None,
    scope_id: str,
    profile_id: str,
    include_targets: list[str],
    exclude_targets: list[str] | None = None,
    agent_ids: list[str] | None = None,
    credential_id: str | None = None,
    credential_transport: str = "windows",
    host_discovery_enabled: bool = False,
    host_discovery_profile_id: str | None = None,
    time_zone: str = "+00:00",
    is_fqdn_priority: bool = True,
    trigger_parameters: dict[str, Any] | None = None,
    denied_scan_settings: dict[str, Any] | None = None,
    include_asset_group_ids: list[str] | None = None,
) -> dict[str, Any]:
    host_discovery: dict[str, Any] = {"enabled": host_discovery_enabled}
    if host_discovery_profile_id:
        host_discovery["profile"] = host_discovery_profile_id

    task: dict[str, Any] = {
        "name": name,
        "description": description or "",
        "scope": scope_id,
        "profile": profile_id,
        "overrides": build_credential_overrides(credential_id, credential_transport),
        "include": {
            "assets": [],
            "targets": include_targets,
            # MP VM expects group objects, not bare ids ("Unable to cast jToken to JObject").
            "assetsGroups": [{"id": str(group_id)} for group_id in include_asset_group_ids or []],
        },
        "exclude": {
            "assets": [],
            "targets": exclude_targets or [],
            "assetsGroups": [],
        },
        "hostDiscovery": host_discovery,
        "triggerParameters": trigger_parameters or build_disabled_daily_trigger(time_zone),
        "deniedScanSettings": denied_scan_settings or {"isEnabled": False, "periods": []},
        "isFqdnPriority": is_fqdn_priority,
        "groups": [],
    }
    if agent_ids:
        task["agents"] = {"agentIds": agent_ids}
    return task


def build_windows_credential_overrides(credential_id: str | None) -> dict[str, Any]:
    return build_credential_overrides(credential_id, "windows")


def build_credential_overrides(credential_id: str | None, transport: str) -> dict[str, Any]:
    if not credential_id:
        return {}
    if transport == "ssh":
        return {
            "transports": {
                "terminal": {
                    "ssh": {
                        "connection": {
                            "auth": {
                                "ref_value": credential_id,
                                "ref_type": "credential",
                            },
                            "privilege_elevation": {"sudo": {}},
                        }
                    }
                }
            }
        }
    if transport != "windows":
        raise ValueError(f"Unsupported credential transport: {transport}")
    return {
        "transports": {
            "windows": {
                "wmi_and_rpc_and_re": {
                    "connection": {
                        "auth": {
                            "ref_value": credential_id,
                            "ref_type": "credential",
                        }
                    }
                }
            }
        }
    }


def build_disabled_daily_trigger(time_zone: str) -> dict[str, Any]:
    return {
        "isEnabled": False,
        "fromDate": utc_now_iso_millis(),
        "timeZone": time_zone,
        "type": "Daily",
        "atTime": "09:00:00",
        "daysOfWeek": ["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"],
    }
