from __future__ import annotations

import os
import time
from typing import TYPE_CHECKING

from ..core.ports import Provider, ServicesMpvmSessionPorts, provider
from ..domain.errors import Conflict
from ..mpvm.client_base import AuthConfig, MpVmApiError, build_default_token_url, normalize_url
from ..mpvm_identity import current
from . import personal_sessions

if TYPE_CHECKING:
    from ..mpvm.client import MpVmClient


ports: Provider[ServicesMpvmSessionPorts] = provider(ServicesMpvmSessionPorts)


def configure_session_from_env(*, force: bool = False) -> None:
    deps = ports()
    api_url = os.getenv("MPVM_API_URL") or os.getenv("MP10_API_URL")
    if not api_url:
        return
    now = time.monotonic()
    if not force and now < deps.state.MPVM_ENV_CONNECT_RETRY_AFTER:
        return
    if not force and deps.SESSION.client is not None and deps.SESSION.access_token is not None:
        return
    with deps.MPVM_ENV_CONNECT_LOCK:
        now = time.monotonic()
        if not force and now < deps.state.MPVM_ENV_CONNECT_RETRY_AFTER:
            return
        if not force and deps.SESSION.client is not None and deps.SESSION.access_token is not None:
            return
        _configure_session_from_env_unlocked()


def _configure_session_from_env_unlocked() -> None:
    deps = ports()
    api_url = os.getenv("MPVM_API_URL") or os.getenv("MP10_API_URL")
    if not api_url:
        return
    try:
        normalized_api_url = normalize_url(api_url)
        token_url = normalize_url(os.getenv("MPVM_TOKEN_URL") or os.getenv("MP10_TOKEN_URL")) if (
            os.getenv("MPVM_TOKEN_URL") or os.getenv("MP10_TOKEN_URL")
        ) else build_default_token_url(normalized_api_url)
        verify_tls_env = os.getenv("MPVM_VERIFY_TLS") or os.getenv("MP10_VERIFY_TLS")
        if verify_tls_env is not None:
            verify_tls = verify_tls_env.lower() in {"1", "true", "yes", "on"}
        else:
            verify_tls = (os.getenv("MPVM_INSECURE") or os.getenv("MP10_INSECURE") or "").lower() not in {
                "1",
                "true",
                "yes",
                "on",
            }

        auth = AuthConfig(
            api_url=normalized_api_url,
            token_url=token_url,
            username=os.getenv("MPVM_USERNAME") or os.getenv("MP10_USERNAME"),
            password=os.getenv("MPVM_PASSWORD") or os.getenv("MP10_PASSWORD"),
            client_id=os.getenv("MPVM_CLIENT_ID") or os.getenv("MP10_CLIENT_ID") or "mpx",
            client_secret=os.getenv("MPVM_CLIENT_SECRET") or os.getenv("MP10_CLIENT_SECRET"),
            scope=os.getenv("MPVM_SCOPE") or os.getenv("MP10_SCOPE") or "authorization offline_access mpx.api ptkb.api",
            access_token=os.getenv("MPVM_ACCESS_TOKEN") or os.getenv("MP10_ACCESS_TOKEN"),
            verify_tls=verify_tls,
            timeout=float(os.getenv("MPVM_TIMEOUT") or os.getenv("MP10_TIMEOUT") or "120"),
        )
        client = deps.MpVmClient(auth)
        deps.SESSION.client = client
        deps.SESSION.access_token = client.ensure_access_token()
        deps.SESSION.api_url = normalized_api_url
        deps.SESSION.token_url = token_url
        deps.SESSION.username = auth.username
        deps.SESSION.verify_tls = auth.verify_tls
        deps.state.MPVM_ENV_CONNECT_RETRY_AFTER = 0.0
        deps.state.MPVM_ENV_CONNECT_ERROR = None
    except Exception as exc:
        deps.SESSION.client = None
        deps.SESSION.access_token = None
        deps.state.MPVM_ENV_CONNECT_RETRY_AFTER = time.monotonic() + deps.MPVM_ENV_CONNECT_BACKOFF_SECONDS
        deps.state.MPVM_ENV_CONNECT_ERROR = env_connect_error_message(exc)
        deps.log_exception("mpvm", "session.env_connect.failed")


def env_connect_error_message(exc: Exception) -> str:
    message = str(exc).strip()
    if isinstance(exc, MpVmApiError) and message.startswith("Missing authentication fields:"):
        # Report only presence, never the value: the variable is fixed when the
        # container is created, so "not passed" usually means a stale container.
        token = os.environ.get("MPVM_ACCESS_TOKEN", os.environ.get("MP10_ACCESS_TOKEN"))
        if token is None:
            token_state = "не передана в контейнер"
        elif not token.strip():
            token_state = "передана, но пустая (проверьте environment: в compose-файле)"
        else:
            token_state = "задана"
        message += (
            f". MPVM_ACCESS_TOKEN: {token_state}."
            " Задайте в .env MPVM_ACCESS_TOKEN или MPVM_USERNAME, MPVM_PASSWORD и MPVM_CLIENT_SECRET,"
            " затем пересоздайте контейнер (docker compose up -d)."
        )
    elif not message:
        message = type(exc).__name__
    return message[:500]


def mpvm_session_connected() -> bool:
    principal = current.get()
    if principal is not None:
        return personal_sessions.read(principal) is not None
    deps = ports()
    if not deps.SESSION.client or not deps.SESSION.access_token:
        deps.configure_session_from_env()
    return deps.SESSION.client is not None and deps.SESSION.access_token is not None


def require_mpvm() -> tuple[MpVmClient, str]:
    deps = ports()
    principal = current.get()
    if principal is not None:
        auth = personal_sessions.read(principal)
        if auth is None or not auth.access_token:
            raise personal_sessions.ReconnectRequired()
        return deps.MpVmClient(auth), auth.access_token
    deps.mpvm_session_connected()
    if not deps.SESSION.client or not deps.SESSION.access_token:
        raise Conflict({
            "message": "MP VM connection is not configured. Connect first.",
            "operator_message": "Сначала настройте подключение к MP VM.",
            "context": {"requires_connection": True},
        })
    return deps.SESSION.client, deps.SESSION.access_token
