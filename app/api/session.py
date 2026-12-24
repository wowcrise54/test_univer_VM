from __future__ import annotations

from typing import Any

import requests
from fastapi import BackgroundTasks

from ..core.ports import ApiSessionPorts, Provider, unbound
from ..mpvm.client_base import AuthConfig, MpVmApiError, build_default_token_url, normalize_url
from ..mpvm.common import http_error, simplify_named_items
from ..mpvm_identity import current
from ..services import personal_sessions
from .routers import session_router
from .schemas import ConnectionRequest

ports: Provider[ApiSessionPorts] = unbound


@session_router.post("/api/session/connect")
def connect_session(payload: ConnectionRequest, background_tasks: BackgroundTasks) -> dict[str, Any]:
    deps = ports()
    try:
        api_url = normalize_url(payload.api_url)
        token_url = normalize_url(payload.token_url) if payload.token_url else build_default_token_url(api_url)
        auth = AuthConfig(
            api_url=api_url,
            token_url=token_url,
            username=payload.username,
            password=payload.password,
            client_id=payload.client_id,
            client_secret=payload.client_secret,
            scope=payload.scope,
            access_token=payload.access_token,
            verify_tls=payload.verify_tls,
            timeout=payload.timeout,
        )
        client = deps.MpVmClient(auth)
        access_token = client.ensure_access_token()
    except (MpVmApiError, requests.RequestException) as exc:
        raise http_error(exc) from exc

    principal = current.get()
    if principal is not None:
        try:
            personal_sessions.save(principal, auth, access_token, client.refresh_token)
        finally:
            client.session.close()
    else:
        deps.SESSION.client = client
        deps.SESSION.access_token = access_token
        deps.SESSION.api_url = api_url
        deps.SESSION.token_url = token_url
        deps.SESSION.username = payload.username
        deps.SESSION.verify_tls = payload.verify_tls
        deps.state.MPVM_ENV_CONNECT_RETRY_AFTER = 0.0
        deps.state.MPVM_ENV_CONNECT_ERROR = None
    # Returning the authenticated session must not wait for stale scan recovery.
    # Recovery is queued after the HTTP response and uses its own bounded executor.
    background_tasks.add_task(deps.resume_connected_workflows)
    return {
        "connected": True,
        "api_url": api_url,
        "token_url": token_url,
        "username": payload.username,
        "verify_tls": payload.verify_tls,
    }


@session_router.post("/api/session/disconnect")
def disconnect_session() -> dict[str, Any]:
    principal = current.get()
    if principal is not None:
        personal_sessions.disconnect(principal)
        return {"connected": False}
    deps = ports()
    deps.SESSION.client = None
    deps.SESSION.access_token = None
    deps.SESSION.api_url = None
    deps.SESSION.token_url = None
    deps.SESSION.username = None
    deps.state.MPVM_ENV_CONNECT_RETRY_AFTER = 0.0
    return {"connected": False}


@session_router.get("/api/session")
def session_info() -> dict[str, Any]:
    principal = current.get()
    if principal is not None:
        auth = personal_sessions.read(principal)
        return {
            "connected": auth is not None,
            "api_url": auth.api_url if auth else None,
            "token_url": auth.token_url if auth else None,
            "username": auth.username if auth else None,
            "verify_tls": auth.verify_tls if auth else True,
            "env_connect_error": None,
        }
    deps = ports()
    connected = deps.mpvm_session_connected()
    return {
        "connected": connected,
        "api_url": deps.SESSION.api_url,
        "token_url": deps.SESSION.token_url,
        "username": deps.SESSION.username,
        "verify_tls": deps.SESSION.verify_tls,
        "env_connect_error": None if connected else deps.state.MPVM_ENV_CONNECT_ERROR,
    }


@session_router.get("/api/mpvm/lookups")
def mpvm_lookups() -> dict[str, Any]:
    client, token = ports().require_mpvm()
    try:
        return {
            "credentials": simplify_named_items(client.list_credentials(token)),
            "scopes": simplify_named_items(client.list_scopes(token)),
            "scanner_profiles": simplify_named_items(client.list_scanner_profiles(token)),
            "agents": client.list_scanner_agents(token),
        }
    except (MpVmApiError, requests.RequestException) as exc:
        raise http_error(exc) from exc
