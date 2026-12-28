from __future__ import annotations

import ipaddress

from .client_base import (
    MpVmApiError,
)
from .endpoints import (
    ASSET_ID_PDQL,
    ASSET_RESOLUTION_PDQL,
)


def build_asset_id_pdql_for_ips(ips: list[str]) -> str:
    normalized: list[str] = []
    for ip in ips:
        try:
            normalized.append(str(ipaddress.ip_address(ip.strip())))
        except ValueError:
            continue
    if not normalized:
        return ASSET_ID_PDQL
    return f"filter(Host.@IpAddresses intersect [{', '.join(normalized)}]) | {ASSET_ID_PDQL}"


def build_asset_resolution_pdql(target: str) -> str:
    value = target.strip()
    if not value:
        raise MpVmApiError("Cannot build an asset resolution query for an empty target.")
    try:
        if "/" in value:
            network = str(ipaddress.ip_network(value, strict=False))
            predicate = f"Host.@IpAddresses.Item in {network}"
        else:
            address = str(ipaddress.ip_address(value))
            predicate = f"Host.@IpAddresses contains {address}"
    except ValueError:
        quoted = pdql_quote(value)
        predicate = f"Host.Fqdn = {quoted}"
    return f"filter({predicate}) | {ASSET_RESOLUTION_PDQL}"


def pdql_quote(value: str) -> str:
    return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"
