"""Resolve MP VM export rows without a live client."""
import csv
import io
import ipaddress
import re
from typing import Any


def extract_asset_ids_from_csv(csv_text: str) -> list[str]:
    reader = csv_dict_reader(csv_text)
    asset_ids: list[str] = []
    for row in reader:
        asset_id = asset_id_from_csv_row(row)
        if asset_id:
            asset_ids.append(asset_id)
    return list(dict.fromkeys(asset_ids))


def extract_ips_from_csv(csv_text: str) -> list[str]:
    reader = csv_dict_reader(csv_text)
    ips: list[str] = []
    for row in reader:
        for key, value in row.items():
            normalized_key = normalize_csv_key(key)
            if normalized_key in {"hostipaddress", "ipaddress", "ip"} and value:
                try:
                    ips.append(str(ipaddress.ip_address(value.strip())))
                except ValueError:
                    pass
    return list(dict.fromkeys(ips))


def csv_dict_reader(csv_text: str) -> csv.DictReader:
    if not csv_text.strip():
        return csv.DictReader(io.StringIO(""))
    try:
        dialect = csv.Sniffer().sniff(csv_text[:4096], delimiters=",;\t")
    except csv.Error:
        dialect = csv.excel
    return csv.DictReader(io.StringIO(csv_text), dialect=dialect)


def asset_id_from_csv_row(row: dict[str, str | None]) -> str | None:
    preferred_keys = {"assetid", "@host", "hostid", "id"}
    for key, value in row.items():
        if normalize_csv_key(key) in preferred_keys:
            asset_id = extract_uuid(value)
            if asset_id:
                return asset_id
    for value in row.values():
        asset_id = extract_uuid(value)
        if asset_id:
            return asset_id
    return None


def extract_uuid(value: Any) -> str | None:
    if value is None:
        return None
    match = re.search(
        r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b",
        str(value),
    )
    return match.group(0) if match else None


def normalize_csv_key(value: str | None) -> str:
    return re.sub(r"[^a-z0-9@]+", "", (value or "").strip("\ufeff").casefold())
