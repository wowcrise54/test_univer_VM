import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock

import pytest
import requests
from fastapi.testclient import TestClient

from app import auth, main
from app.mpvm_identity import Principal, current
from app.mpvm_lanes import run_in_lane
from app.persistence.connection import connect
from app.repositories import personal_sessions as store
from app.repositories.scan_tasks import postprocess
from app.services import personal_sessions as sessions


@pytest.fixture
def users(test_db, monkeypatch, tmp_path):
    monkeypatch.setenv("MPVM_SESSION_KEY_FILE", str(tmp_path / "key"))
    role = next(role["id"] for role in auth.list_roles() if role["key"] == "admin")
    result = []
    for name in ("alpha", "beta"):
        user = auth.create_user(auth.UserCreateRequest(
            username=name, display_name=name, password="synthetic-testing-only", role_ids=[role],
        ))
        client = TestClient(main.app)
        client.cookies.set(auth.COOKIE_NAME, auth.create_session(user["id"], hours=1))
        result.append((user["id"], client))
    return result


def login(client, name):
    result = client.post("/api/session/connect", json={
        "api_url": "https://fixture.invalid", "username": name, "access_token": f"synthetic-{name}",
    })
    assert result.status_code == 200
    assert "access_token" not in result.json()


def test_personal_connections(users, monkeypatch):
    (a, first), (b, second) = users
    monkeypatch.setattr(main.SESSION, "client", Mock())
    monkeypatch.setattr(main.SESSION, "access_token", "service-fixture")
    assert not first.get("/api/session").json()["connected"]
    assert second.get("/api/mpvm/lookups").status_code == 409
    with ThreadPoolExecutor(2) as pool:
        list(pool.map(login, (first, second), ("alpha", "beta")))
    assert first.get("/api/session").json()["username"] == "alpha"
    assert second.get("/api/session").json()["username"] == "beta"
    assert b"synthetic-alpha" not in bytes(store.load(a)["ciphertext"])
    handle = current.set(Principal(a))
    try:
        assert main.require_mpvm()[1] == "synthetic-alpha"
        assert run_in_lane("automation-run", main.require_mpvm)[1] == "service-fixture"
        assert main.require_mpvm()[1] == "synthetic-alpha"
        assert first.post("/api/auth/logout").status_code == 200
        assert main.require_mpvm()[1] == "synthetic-alpha"
        first.cookies.set(auth.COOKIE_NAME, auth.create_session(a, hours=1))
        assert first.post("/api/session/disconnect").status_code == 200
        with pytest.raises(sessions.ReconnectRequired):
            main.require_mpvm()
    finally:
        current.reset(handle)
    assert store.load(a) is None
    assert sessions.read(Principal(b)).access_token == "synthetic-beta"
    assert main.SESSION.access_token == "service-fixture"


def test_binding_and_tamper(users):
    (a, first), (b, second) = users
    login(first, "alpha")
    login(second, "beta")
    handle = current.set(Principal(a))
    try:
        main.require_mpvm()
        postprocess.create_scan_postprocess_run(
            "fixture-run", mp_task_id="task", started_from="2026-12-15T00:00:00Z", options={},
        )
        assert len(postprocess.list_resumable_scan_postprocess_runs()) == 1
        current.set(Principal(b))
        main.require_mpvm()
        assert not postprocess.list_resumable_scan_postprocess_runs()
        assert postprocess.claim_scan_postprocess_run("fixture-run", "other") is None
    finally:
        current.reset(handle)
    assert not postprocess.list_resumable_scan_postprocess_runs()
    recovered = []
    sessions.resume_personal(lambda: recovered.append(current.get().user_id))
    assert recovered == [a]
    with connect() as conn:
        conn.execute("UPDATE mpvm_personal_sessions SET ciphertext=(SELECT ciphertext FROM mpvm_personal_sessions WHERE user_id=%s) WHERE user_id=%s", (a,b))
    with pytest.raises(sessions.ReconnectRequired):
        sessions.read(Principal(b))


def test_restore_in_another_process_and_disable_account(users):
    (a, first), (b, _) = users
    login(first, "alpha")
    code = """
import sys
from app.mpvm_identity import Principal
from app.services.personal_sessions import read
assert read(Principal(int(sys.argv[1]))).access_token == 'synthetic-alpha'
"""
    subprocess.run([sys.executable, "-c", code, str(a)], check=True, timeout=30)
    auth.update_user(a, auth.UserUpdateRequest(is_active=False), actor_id=b)
    with connect() as conn:
        assert not conn.execute("SELECT 1 FROM mpvm_personal_sessions WHERE user_id=%s", (a,)).fetchone()


def test_expired_bearer_never_uses_service_account(users, monkeypatch):
    (a, first), _ = users
    login(first, "alpha")
    response = requests.Response()
    response.status_code = 401
    response._content_consumed = True
    response._content = b"{}"
    send = Mock(return_value=response)
    monkeypatch.setattr(requests.Session, "send", send)
    handle = current.set(Principal(a))
    try:
        remote, token = main.require_mpvm()
        with pytest.raises(sessions.ReconnectRequired):
            remote.session.post("https://fixture.invalid/action", headers=remote._bearer_headers(token))
        assert send.call_count == 1
        assert store.load(a) is None
        with pytest.raises(sessions.ReconnectRequired):
            main.require_mpvm()
    finally:
        current.reset(handle)


def test_refresh_without_password_or_replaying_mutations(users, monkeypatch):
    (a, client), _ = users
    calls = []
    def send(self, request, **kwargs):
        calls.append(request.method)
        result = requests.Response()
        result.status_code = 200
        result._content_consumed = True
        if request.url.endswith("/token"):
            if b"grant_type=refresh_token" in request.body.encode():
                assert "password" not in request.body
                result._content = b'{"access_token":"new"}'
            else:
                result._content = b'{"access_token":"old","refresh_token":"refresh"}'
        else:
            result.status_code = 200 if request.headers["Authorization"] == "Bearer new" else 401
            result._content = b'{}'
        return result
    monkeypatch.setattr(requests.Session, "send", send)
    assert client.post("/api/session/connect", json={
        "api_url":"https://fixture.invalid", "token_url":"https://fixture.invalid/token",
        "username":"owner", "password":"fixture-password", "client_secret":"fixture-secret",
    }).status_code == 200
    handle = current.set(Principal(a))
    try:
        remote, token = main.require_mpvm()
        assert remote.auth.password is None and remote.auth.client_secret is None
        assert sessions._load(current.get())["auth"]["password"] is None
        response = remote.session.get("https://fixture.invalid/read", headers=remote._bearer_headers(token))
        assert response.status_code == 200
        assert calls == ["POST","GET","POST","GET"]
        assert main.require_mpvm()[1] == "new"
        sessions.disconnect(current.get())
        with pytest.raises(sessions.ReconnectRequired):
            remote.session.post("https://fixture.invalid/action", headers=remote._bearer_headers(token))
        assert len(calls) == 4
    finally:
        current.reset(handle)


def test_owner_cursor_rotates_without_loading_sessions_beyond_capacity(users):
    (a, first), (b, second) = users
    login(first, "alpha")
    login(second, "beta")
    for owner in [a, b]:
        handle = current.set(Principal(owner))
        try:
            main.require_mpvm()
            postprocess.create_scan_postprocess_run(
                f"waiting-{owner}", mp_task_id=f"task-{owner}", started_from="2026-01-01", options={},
            )
        finally:
            current.reset(handle)
    order = []
    cursor = 0
    for expected in [a, b, a]:
        before = len(order)
        cursor = sessions.resume_personal(
            lambda: order.append(current.get().user_id), after=cursor, has_capacity=lambda start=before: len(order) == start,
        )
        assert order[-1] == expected
        assert current.get() is None
    assert order == [a, b, a]
