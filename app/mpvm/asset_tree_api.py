from __future__ import annotations

from typing import Any
from urllib.parse import quote

from .client_base import (
    ClientBase,
    MpVmApiError,
    VulnerabilityGroupsNoContent,
    compact_json_summary,
)
from .endpoints import (
    ASSET_METADATA_PATH,
    ASSET_OS_VULNERABILITIES_PATH,
    ASSET_SOFTWARE_VULNERABILITIES_PATH,
    ASSET_TIMELINE_TOKEN_PATH,
    ASSET_TREE_COLLECTION_PATH,
    ASSET_TREE_NODE_PATH,
    ASSET_TREE_ROOT_PATH,
    ASSET_VULNERABILITIES_HEADER_PATH,
    ASSET_VULNERABILITY_COLLECTION_PATH,
    VULNERABILITY_DETAIL_PATH,
)


class AssetTreeApi(ClientBase):
    def get_vulnerability_passport(self, access_token: str, passport_id: str) -> dict[str, Any]:
        safe_id = quote(passport_id, safe="")
        data = self.get_json(access_token, VULNERABILITY_DETAIL_PATH.format(passport_id=safe_id))
        if not isinstance(data, dict):
            raise MpVmApiError(f"Unexpected vulnerability passport response: {compact_json_summary(data)}")
        return data

    def create_asset_timeline_token(self, access_token: str, asset_id: str, timestamp: int) -> str:
        safe_id = quote(asset_id, safe="")
        data = self.get_json(
            access_token,
            ASSET_TIMELINE_TOKEN_PATH.format(asset_id=safe_id),
            params={"datetime": timestamp},
        )
        if not isinstance(data, dict) or not data.get("token"):
            raise MpVmApiError(f"Asset timeline token response does not contain token: {compact_json_summary(data)}")
        return str(data["token"])

    def get_asset_tree_root(self, access_token: str, timeline_token: str) -> dict[str, Any]:
        data = self.get_json(access_token, ASSET_TREE_ROOT_PATH, params={"token": timeline_token})
        if not isinstance(data, dict):
            raise MpVmApiError(f"Unexpected asset tree root response: {compact_json_summary(data)}")
        return data

    def get_asset_metadata(self, access_token: str, asset_type: str) -> dict[str, Any]:
        safe_type = quote(asset_type, safe="")
        data = self.get_json(access_token, ASSET_METADATA_PATH.format(asset_type=safe_type))
        if not isinstance(data, dict):
            raise MpVmApiError(f"Unexpected asset metadata response: {compact_json_summary(data)}")
        return data

    def get_asset_tree_node(self, access_token: str, asset_type: str, object_id: str, timeline_token: str) -> dict[str, Any]:
        safe_type = quote(asset_type, safe="")
        safe_id = quote(object_id, safe="")
        data = self.get_json(
            access_token,
            ASSET_TREE_NODE_PATH.format(asset_type=safe_type, object_id=safe_id),
            params={"token": timeline_token},
        )
        if not isinstance(data, dict):
            raise MpVmApiError(f"Unexpected asset tree node response: {compact_json_summary(data)}")
        return data

    def get_asset_tree_collection(
        self,
        access_token: str,
        asset_type: str,
        object_id: str,
        collection_name: str,
        timeline_token: str,
        *,
        full: bool = True,
        limit: int = 500,
        offset: int = 0,
    ) -> dict[str, Any]:
        safe_type = quote(asset_type, safe="")
        safe_id = quote(object_id, safe="")
        safe_collection_name = quote(collection_name, safe="")
        data = self.get_json(
            access_token,
            ASSET_TREE_COLLECTION_PATH.format(
                asset_type=safe_type,
                object_id=safe_id,
                collection_name=safe_collection_name,
            ),
            params={
                "full": "true" if full else "false",
                "limit": limit,
                "offset": offset,
                "token": timeline_token,
            },
        )
        if not isinstance(data, dict):
            raise MpVmApiError(f"Unexpected asset tree collection response: {compact_json_summary(data)}")
        return data

    def get_asset_vulnerabilities_header(self, access_token: str, timeline_token: str) -> dict[str, Any]:
        safe_token = quote(timeline_token, safe="")
        data = self.get_json(
            access_token,
            ASSET_VULNERABILITIES_HEADER_PATH.format(timeline_token=safe_token),
        )
        if not isinstance(data, dict):
            raise MpVmApiError(f"Unexpected asset vulnerabilities header response: {compact_json_summary(data)}")
        return data

    def get_asset_vulnerability_groups(
        self,
        access_token: str,
        collection_type: str,
        timeline_token: str,
    ) -> dict[str, Any] | VulnerabilityGroupsNoContent:
        paths = {
            "HostOSVulnerabilities": ASSET_OS_VULNERABILITIES_PATH,
            "HostSoftVulnerabilities": ASSET_SOFTWARE_VULNERABILITIES_PATH,
        }
        path = paths.get(collection_type)
        if not path:
            raise ValueError(f"Unsupported asset vulnerability collection type: {collection_type}")
        safe_token = quote(timeline_token, safe="")
        response = self.session.get(
            self._api_url(path.format(timeline_token=safe_token)),
            headers=self._bearer_headers(access_token),
            timeout=self.auth.timeout,
        )
        if response.status_code == 204 and not response.content:
            return VulnerabilityGroupsNoContent()
        if response.ok and response.status_code != 200:
            raise MpVmApiError(f"Unexpected {collection_type} HTTP {response.status_code}")
        return self._json_response(response, f"get {collection_type} groups")

    def get_asset_vulnerability_collection(
        self,
        access_token: str,
        collection_type: str,
        timeline_token: str,
        collection_id: str,
        *,
        limit: int = 1000,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        if collection_type not in {"HostOSVulnerabilities", "HostSoftVulnerabilities"}:
            raise ValueError(f"Unsupported asset vulnerability collection type: {collection_type}")
        safe_collection_type = quote(collection_type, safe="")
        safe_token = quote(timeline_token, safe="")
        safe_collection_id = quote(collection_id, safe="")
        data = self.get_json(
            access_token,
            ASSET_VULNERABILITY_COLLECTION_PATH.format(
                collection_type=safe_collection_type,
                timeline_token=safe_token,
                collection_id=safe_collection_id,
            ),
            params={"offset": offset, "limit": limit},
        )
        if isinstance(data, list):
            return [item for item in data if isinstance(item, dict)]
        if isinstance(data, dict):
            items = data.get("items")
            if not isinstance(items, list):
                items = data.get("data")
            if isinstance(items, list):
                return [item for item in items if isinstance(item, dict)]
        raise MpVmApiError(f"Unexpected {collection_type} collection response: {compact_json_summary(data)}")
