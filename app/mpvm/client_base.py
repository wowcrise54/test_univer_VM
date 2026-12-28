from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse, urlunparse

import requests
from requests.adapters import HTTPAdapter

from ..diagnostics import redact
from . import build_retry_adapter, build_session, resolve_access_token
from .endpoints import (
    DEFAULT_SCOPE,
)


class VulnerabilityGroupsNoContent:
    """HTTP 204 for a group widget. The snapshot must still verify the count."""


class MpVmApiError(RuntimeError):
    """Raised when MP VM returns an unexpected API response."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        retry_after: str | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.retry_after = retry_after


@dataclass(frozen=True)
class AuthConfig:
    api_url: str
    token_url: str
    username: str | None = None
    password: str | None = None
    client_id: str = "mpx"
    client_secret: str | None = None
    scope: str = DEFAULT_SCOPE
    access_token: str | None = None
    verify_tls: bool = True
    timeout: float = 120


class ClientBase:
    def __init__(self, auth: AuthConfig) -> None:
        self.auth = auth
        self.refresh_token: str | None = None
        self.session = build_session(verify_tls=auth.verify_tls)

    @staticmethod
    def _build_retry_adapter() -> HTTPAdapter:
        return build_retry_adapter()

    def ensure_access_token(self) -> str:
        def remember(data: dict[str, Any]) -> None:
            self.refresh_token = data.get("refresh_token")

        return resolve_access_token(self.auth, self.session, self._json_response, MpVmApiError, on_grant=remember)

    def get_json(self, access_token: str, path: str, params: dict[str, Any] | None = None) -> Any:
        response = self.session.get(
            self._api_url(path),
            headers=self._bearer_headers(access_token),
            params=params,
            timeout=self.auth.timeout,
        )
        self._raise_for_status(response, f"GET {path}")
        try:
            return response.json()
        except ValueError as exc:
            raise MpVmApiError(f"Cannot parse JSON from GET {path}.") from exc

    def _api_url(self, path: str) -> str:
        return f"{self.auth.api_url.rstrip('/')}{path}"

    @staticmethod
    def _bearer_headers(access_token: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {access_token}"}

    def _json_response(self, response: requests.Response, action: str) -> dict[str, Any]:
        self._raise_for_status(response, action)
        try:
            data = response.json()
        except ValueError as exc:
            raise MpVmApiError(f"Cannot parse JSON while trying to {action}.") from exc
        if not isinstance(data, dict):
            raise MpVmApiError(f"Unexpected JSON payload while trying to {action}.")
        return data

    @staticmethod
    def _raise_for_status(response: requests.Response, action: str) -> None:
        if response.ok:
            return
        body = ClientBase._response_summary(response)
        message = f"MP VM API failed to {action}: HTTP {response.status_code}"
        if body:
            message += f"; response: {body[:1000]}"
        raise MpVmApiError(
            message,
            status_code=response.status_code,
            retry_after=response.headers.get("Retry-After"),
        )

    @staticmethod
    def _response_summary(response: requests.Response) -> str:
        try:
            data = response.json()
        except ValueError:
            # Plain text has no field names to distinguish diagnostics from
            # credentials. Never echo an untrusted upstream body to clients.
            return "non-JSON response"
        return compact_json_summary(data)


def ensure_list(data: Any, label: str) -> list[dict[str, Any]]:
    if isinstance(data, list):
        return as_dict_list(data, label)
    if isinstance(data, dict):
        for key in ("items", "scopes", "profiles", "credentials", "data", "values"):
            value = data.get(key)
            if isinstance(value, list):
                return as_dict_list(value, label)
    raise MpVmApiError(f"Unexpected {label} response: {compact_json_summary(data)}")


def ensure_items(data: Any, label: str) -> list[dict[str, Any]]:
    if isinstance(data, list):
        return as_dict_list(data, label)
    if isinstance(data, dict) and isinstance(data.get("items"), list):
        return as_dict_list(data["items"], label)
    raise MpVmApiError(f"Unexpected {label} response: {compact_json_summary(data)}")


def as_dict_list(items: list[Any], label: str) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            raise MpVmApiError(f"Unexpected item in {label} response: {item!r}")
        result.append(item)
    return result


def normalize_url(url: str | None) -> str:
    if not url:
        raise MpVmApiError("URL is empty.")
    parsed = urlparse(url)
    if not parsed.scheme or not parsed.netloc:
        raise MpVmApiError(f"Invalid URL: {url!r}. Use full URL with scheme, for example https://srv-siem.local")
    return url.rstrip("/")


def build_default_token_url(api_url: str) -> str:
    parsed = urlparse(api_url)
    netloc = parsed.hostname or parsed.netloc
    if parsed.username or parsed.password:
        raise MpVmApiError("Credentials in API URL are not supported.")
    if ":" in netloc and not netloc.startswith("["):
        netloc = f"[{netloc}]"
    return urlunparse((parsed.scheme, f"{netloc}:3334", "/connect/token", "", "", ""))


def utc_now_iso_millis() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def optional_int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def status_strings(value: Any) -> set[str]:
    result: set[str] = set()
    if value is None:
        return result
    if isinstance(value, str):
        result.add(re.sub(r"[^a-z0-9]+", "", value.casefold()))
        return result
    if isinstance(value, list):
        for item in value:
            result.update(status_strings(item))
        return result
    if isinstance(value, dict):
        for item in value.values():
            result.update(status_strings(item))
        return result
    return result


def compact_json_summary(data: Any) -> str:
    try:
        return json.dumps(redact(data), ensure_ascii=False, separators=(",", ":"))[:1000]
    except TypeError:
        return "unserializable response"


def dedupe_keep_order(items: list[Any]) -> list[Any]:
    seen: set[Any] = set()
    result: list[Any] = []
    for item in items:
        if item in seen:
            continue
        seen.add(item)
        result.append(item)
    return result


def format_limited_list(items: list[str], limit: int = 20) -> str:
    if len(items) <= limit:
        return ", ".join(items)
    shown = ", ".join(items[:limit])
    return f"{shown}, ... (+{len(items) - limit} more)"
