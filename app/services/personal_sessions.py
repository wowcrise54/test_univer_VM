"""Personal credentials are encrypted before crossing the repository boundary."""
import hashlib
import hmac
import json
import os
from collections.abc import Callable
from dataclasses import asdict, replace
from pathlib import Path
from threading import Lock
from typing import Any
from uuid import uuid4

import requests
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..domain.errors import Conflict, IntegrationUnavailable, ServiceError
from ..mpvm.client_base import AuthConfig
from ..mpvm.transport import build_session
from ..mpvm_identity import Principal, current
from ..repositories import personal_sessions as store

_refresh_locks = [Lock() for _ in range(64)]


class ReconnectRequired(Conflict):
    def __init__(self) -> None:
        message = "Требуется повторное подключение к MP VM."
        super().__init__({
            "message": message,
            "operator_message": message,
            "context": {"requires_connection": True},
        })


def _key(*, create: bool = False) -> bytes:
    try:
        path = Path(os.environ["MPVM_SESSION_KEY_FILE"])
        if create and not path.exists():
            # Publish only a fully written file, even on parallel first login.
            tmp = path.with_name(f".{uuid4()}")
            with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
                stream.write(os.urandom(32))
                stream.flush()
                os.fsync(stream.fileno())
            try:
                os.link(tmp, path)
            except FileExistsError:
                pass
            finally:
                tmp.unlink()
        key = path.read_bytes()
        if len(key) == 32:
            return key
    except (OSError, KeyError):
        pass
    raise IntegrationUnavailable("Ключ шифрования сессий MP VM недоступен.")


def _aad(user_id: int, binding: str, version: Any) -> bytes:
    return f"mpvm:v1:{user_id}:{binding}:{version}".encode()


def _seal(user_id: int, binding: str, payload: dict[str, Any]) -> tuple[Any, bytes]:
    nonce = os.urandom(12)
    version = uuid4()
    ciphertext = AESGCM(_key()).encrypt(nonce, json.dumps(payload).encode(), _aad(user_id, binding, version))
    return version, nonce + ciphertext


def save(principal: Principal, auth: AuthConfig, token: str, refresh_token: str | None = None) -> None:
    key = _key(create=True)
    identity = [principal.user_id, auth.api_url, auth.token_url, auth.client_id,
                auth.username if not auth.access_token else hashlib.sha256(token.encode()).hexdigest()]
    binding = hmac.new(key, json.dumps(identity).encode(), "sha256").hexdigest()
    safe = replace(auth, password=None, client_secret=None, access_token=token)
    payload = {"auth": asdict(safe), "refresh": refresh_token,
               "secret": auth.client_secret if refresh_token else None}
    version, ciphertext = _seal(principal.user_id, binding, payload)
    store.save(principal.user_id, binding, version, ciphertext)
    principal.binding = binding


def _load(principal: Principal) -> dict[str, Any] | None:
    row = store.load(principal.user_id)
    if row is None or principal.binding not in (None, row["binding"]):
        return None
    data = bytes(row["ciphertext"])
    try:
        raw = AESGCM(_key()).decrypt(data[:12], data[12:], _aad(principal.user_id, row["binding"], row["version"]))
        payload: dict[str, Any] = json.loads(raw)
    except (InvalidTag, ValueError, TypeError):
        raise ReconnectRequired() from None
    principal.binding = row["binding"]
    payload["version"] = row["version"]
    return payload


def read(principal: Principal) -> AuthConfig | None:
    payload = _load(principal)
    return AuthConfig(**payload["auth"]) if payload else None


def check_request(url: str, headers: Any) -> str | None:
    """Reject stale work after disconnect, reassignment, or account deactivation."""
    principal = current.get()
    if principal is None or not headers:
        return None
    authorization = next((v for k, v in headers.items() if k.lower() == "authorization"), None)
    if not authorization:
        return None
    bound = principal.binding
    auth = read(principal)
    if not auth or not auth.access_token or not url.startswith(auth.api_url.rstrip("/") + "/"):
        raise ReconnectRequired()
    if not hmac.compare_digest(str(authorization).encode(), f"Bearer {auth.access_token}".encode()):
        if not bound:
            raise ReconnectRequired()
        headers["Authorization"] = f"Bearer {auth.access_token}"
    return auth.access_token


def refresh(rejected: str) -> str:
    principal = current.get()
    if principal is None:
        raise ReconnectRequired()
    with _refresh_locks[principal.user_id % len(_refresh_locks)]:
        payload = _load(principal)
        if not payload or not principal.binding:
            raise ReconnectRequired()
        version = payload.pop("version")
        auth = AuthConfig(**payload["auth"])
        if auth.access_token and auth.access_token != rejected:
            return auth.access_token
        if payload["refresh"]:
            try:
                with build_session(verify_tls=auth.verify_tls) as session:
                    response = session.post(auth.token_url, data={
                        "grant_type": "refresh_token", "refresh_token": payload["refresh"],
                        "client_id": auth.client_id, "client_secret": payload["secret"],
                    }, timeout=auth.timeout, allow_redirects=False)
                    result = response.json() if response.status_code == 200 else {}
                if isinstance(result, dict) and isinstance(result.get("access_token"), str) and result["access_token"]:
                    token = str(result["access_token"])
                    payload["auth"]["access_token"] = token
                    payload["refresh"] = result.get("refresh_token") or payload["refresh"]
                    new_version, encrypted = _seal(principal.user_id, principal.binding, payload)
                    if store.rotate(principal.user_id, version, new_version, encrypted):
                        return token
            except (requests.RequestException, ValueError):
                pass
        store.remove(principal.user_id, version)
        raise ReconnectRequired()


def disconnect(principal: Principal) -> None:
    store.remove(principal.user_id)


def invalidate(rejected: str) -> None:
    principal = current.get()
    if principal:
        payload = _load(principal)
        if payload and payload["auth"]["access_token"] == rejected:
            store.remove(principal.user_id, payload["version"])


def resume_personal(
    resume: Callable[[], None], *, cleanup: bool = False, after: int = 0,
    has_capacity: Callable[[], bool] | None = None,
) -> int:
    """Rotate the first eligible owner so a backlog cannot monopolize every poll."""
    owners = store.pending_owners(cleanup=cleanup, after=after, limit=32 if has_capacity else None)
    cursor = after
    for index, user_id in enumerate(owners):
        if has_capacity and not has_capacity():
            break
        if index == 0:
            cursor = user_id
        principal = Principal(user_id)
        handle = current.set(principal)
        try:
            if read(principal):
                resume()
        except ServiceError:
            # Missing/rotated keys must not prevent unrelated users from starting.
            continue
        finally:
            current.reset(handle)
    return cursor
