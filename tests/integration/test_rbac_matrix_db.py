"""Integration: a single authorization matrix over real PostgreSQL.

The matrix crosses four real, provisioned users (``admin``, ``operator``,
``viewer`` and an authenticated-but-permissionless ``none`` account) against a
curated set of protected API routes.  For every cell the *expected* decision is
derived from the live authorization policy (``app.auth.required_permission``)
and the role's real permission set as stored in ``app_role_permissions``:

* permission required and **not** held  -> ``403 PERMISSION_DENIED``
* permission held (or no policy)        -> the request passes the gate and the
  handler answers a ``2xx`` (every route is chosen so the success is local-DB
  and deterministic on a fresh database, with no MP VM connection available).

This asserts, over a real database and real sessions, that the auth middleware
enforces exactly the declarative policy - nothing more, nothing less.  The four
roles are deliberately differentiated: ``admin`` holds every permission,
``operator`` adds the mutation permissions on top of ``viewer`` (e.g.
``saved_views.manage``), ``viewer`` holds the read-only set, and ``none`` holds
none - so the matrix is only meaningful if those sets actually differ in the
``app_role_permissions`` table.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app import auth, db, main

PASSWORD = "S3cure-Passw0rd!"

# (method, request_path, policy_path, body)
# ``policy_path`` is the path (no query string) fed to ``required_permission``;
# ``request_path`` may carry query params so the handler resolves; ``body`` is a
# JSON body for mutation routes (None for pure reads).
ROUTES: list[tuple[str, str, str, dict | None]] = [
    ("GET", "/api/system/jobs", "/api/system/jobs", None),
    ("GET", "/api/system/jobs/alerts", "/api/system/jobs/alerts", None),
    ("GET", "/api/system/jobs/alerts/failed", "/api/system/jobs/alerts/failed", None),
    ("GET", "/api/system/status", "/api/system/status", None),
    ("GET", "/api/defaults", "/api/defaults", None),
    ("GET", "/api/operations", "/api/operations", None),
    ("GET", "/api/operations/summary", "/api/operations/summary", None),
    ("GET", "/api/saved-views?route=assets", "/api/saved-views", None),
    ("GET", "/api/asset-cards/local", "/api/asset-cards/local", None),
    ("GET", "/api/assets", "/api/assets", None),
    ("GET", "/api/assets/summary", "/api/assets/summary", None),
    ("GET", "/api/asset-groups/tree", "/api/asset-groups/tree", None),
    ("GET", "/api/scanner-task-folders", "/api/scanner-task-folders", None),
    ("GET", "/api/vm/workflows", "/api/vm/workflows", None),
    ("GET", "/api/vm/overview", "/api/vm/overview", None),
    ("GET", "/api/remediation/policy", "/api/remediation/policy", None),
    ("GET", "/api/risk/queue", "/api/risk/queue", None),
    ("GET", "/api/risk/summary", "/api/risk/summary", None),
    ("GET", "/api/automations/runbooks", "/api/automations/runbooks", None),
    ("GET", "/api/notifications", "/api/notifications", None),
    ("GET", "/api/asset-card-query/fields", "/api/asset-card-query/fields", None),
    ("GET", "/api/asset-card-query/presets", "/api/asset-card-query/presets", None),
    ("GET", "/api/vulnerability-passports/local", "/api/vulnerability-passports/local", None),
    ("GET", "/api/vulnerabilities/summary", "/api/vulnerabilities/summary", None),
    ("GET", "/api/coverage/summary", "/api/coverage/summary", None),
    ("GET", "/api/attention", "/api/attention", None),
    ("GET", "/api/auth/permissions", "/api/auth/permissions", None),
    ("GET", "/api/auth/roles", "/api/auth/roles", None),
    ("GET", "/api/auth/users", "/api/auth/users", None),
    ("GET", "/api/auth/audit", "/api/auth/audit", None),
    ("GET", "/api/task-presets/templates", "/api/task-presets/templates", None),
    ("POST", "/api/diagnostics/frontend", "/api/diagnostics/frontend",
     {"events": [{"event": "matrix-probe", "level": "info"}]}),
    # A safe, local-DB mutation that differentiates operator from viewer:
    # it needs ``saved_views.manage`` (held by operator/admin, not viewer).
    ("POST", "/api/saved-views", "/api/saved-views",
     {"route": "assets", "name": "matrix-view", "filters": {}}),
]

ROLES = ["admin", "operator", "viewer", "none"]
CASES = [(role, method, request_path, policy_path, body)
         for (method, request_path, policy_path, body) in ROUTES
         for role in ROLES]


def _truncate_all() -> None:
    """Wipe every application table (keeps alembic_version) for a clean matrix."""
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT tablename FROM pg_tables WHERE schemaname='public' AND tablename<>'alembic_version'"
        ).fetchall()
        tables = [row["tablename"] for row in rows]
        if tables:
            conn.execute(f"TRUNCATE TABLE {', '.join(tables)} RESTART IDENTITY CASCADE")


def _seed_sla_policy() -> None:
    """Restore the single SLA policy row that migration 0006 seeds on install."""
    with db.connect() as conn:
        conn.execute(
            "INSERT INTO remediation_sla_policy (policy_id) VALUES (1) "
            "ON CONFLICT (policy_id) DO NOTHING"
        )


def _create_user(username: str, role_key: str | None) -> None:
    current = db.now_utc()
    with db.connect() as conn:
        row = conn.execute(
            """INSERT INTO app_users(username,display_name,password_hash,is_active,created_at,updated_at)
               VALUES(%s,%s,%s,TRUE,%s,%s) RETURNING id""",
            (username, username.title(), auth.hash_password(PASSWORD), current, current),
        ).fetchone()
        assert row is not None
        if role_key:
            role = conn.execute("SELECT id FROM app_roles WHERE role_key=%s", (role_key,)).fetchone()
            assert role is not None
            conn.execute("INSERT INTO app_user_roles(user_id,role_id) VALUES(%s,%s)", (row["id"], role["id"]))


def _login(username: str) -> TestClient:
    client = TestClient(main.app)
    response = client.post("/api/auth/login", json={"username": username, "password": PASSWORD})
    assert response.status_code == 200, response.text
    return client


def _role_permissions(role_key: str | None) -> set[str]:
    if role_key is None:
        return set()
    with db.connect() as conn:
        rows = conn.execute(
            """SELECT DISTINCT rp.permission_key FROM app_roles r
               JOIN app_role_permissions rp ON rp.role_id=r.id WHERE r.role_key=%s""",
            (role_key,),
        ).fetchall()
    return {row["permission_key"] for row in rows}


@pytest.fixture(scope="module")
def rbac_matrix(migrated_db):
    """Provision the four users once and return their logged-in clients + perms."""
    _truncate_all()
    auth.ensure_rbac_catalog()
    _seed_sla_policy()  # /api/remediation/policy needs the 0006 seed row
    _create_user("matrix.admin", "admin")
    _create_user("matrix.operator", "operator")
    _create_user("matrix.viewer", "viewer")
    _create_user("matrix.none", None)  # authenticated, but zero permissions

    clients = {role: _login(f"matrix.{role}") for role in ROLES}
    permissions = {
        "admin": _role_permissions("admin"),
        "operator": _role_permissions("operator"),
        "viewer": _role_permissions("viewer"),
        "none": set(),
    }
    # Sanity: the catalog must actually differentiate the roles, otherwise the
    # matrix would be meaningless (e.g. viewer accidentally holding security.*).
    assert "security.users.read" in permissions["admin"]
    assert "security.users.read" not in permissions["viewer"]
    assert "tasks.execute" in permissions["operator"]
    assert "tasks.execute" not in permissions["viewer"]
    assert "saved_views.manage" in permissions["operator"]
    assert "saved_views.manage" not in permissions["viewer"]
    assert permissions["none"] == set()
    return {"clients": clients, "permissions": permissions}


def test_progress_stream_and_scoped_run_enforce_permissions(rbac_matrix, monkeypatch):
    from app.api import operations
    from app.repositories.scan_tasks import postprocess
    from app.services.operation_progress import current_progress

    clients = rbac_matrix["clients"]
    path = "/api/operations/events/progress"
    assert clients["none"].get(path).status_code == 403

    async def once(authorized, disconnected):
        assert await authorized()
        assert not await disconnected()
        yield "event: progress\ndata: {}\n\n"

    monkeypatch.setattr(operations, "progress_events", once)
    response = clients["viewer"].get(path)
    assert response.status_code == 200 and response.headers["content-type"].startswith("text/event-stream")
    assert "event: progress" in response.text
    assert current_progress()["active"] >= 0
    postprocess.create_scan_postprocess_run("pinned-run", mp_task_id="task", started_from="2026-01-01", options={})
    route = "/api/scanner-tasks/{}/postprocess-runs/pinned-run"
    assert clients["none"].get(route.format("task")).status_code == 403
    assert clients["admin"].get(route.format("other")).status_code == 404
    assert clients["admin"].get(route.format("task")).json()["run_id"] == "pinned-run"


def test_removal_evidence_requires_asset_access(rbac_matrix, monkeypatch):
    from app.repositories import external_operations

    admin = rbac_matrix["clients"]["admin"]
    external_operations.reserve("scan:review:9", ["review-asset"], endpoint="https://fixture.invalid:443")
    response = admin.get("/api/system/jobs").json()
    assert response["removals"][0]["asset_ids"] == ["review-asset"]
    assert response["removals"][0]["manual_review"]
    assert "execution_identity" not in response["removals"][0]
    monkeypatch.setattr("app.api.system.effective_permissions", lambda user: {"security.jobs.read"})
    restricted = admin.get("/api/system/jobs")
    assert restricted.status_code == 200 and "removals" not in restricted.json()
    assert "review-asset" not in restricted.text


def test_job_controls(rbac_matrix):
    from app.repositories import jobs

    clients = rbac_matrix["clients"]
    admin = clients["admin"]
    path = "/api/system/jobs"
    with db.connect() as conn:
        key = jobs.enqueue(conn, "assessment", "private-key", {"asset_id": "private-asset"})
        conn.execute("UPDATE runtime_jobs SET state='failed',attempts=5,finished_at=now() WHERE id=%s", (key,))
    assert admin.get(path + "/alerts").json()["counts"]["failed"] == 1
    response = admin.get(path + "?state=failed")
    assert "private-" not in response.text
    row = response.json()["rows"][0]
    body = {"expected_version": row["version"]}
    for role in ("viewer", "operator"):
        assert clients[role].get(path).status_code == 403
        assert clients[role].post(f"{path}/{key}/retry", json=body).status_code == 403
    assert admin.post(f"{path}/{key}/retry", json=body).status_code == 200
    assert admin.post(f"{path}/{key}/cancel", json=body).status_code == 409
    assert admin.get(path + "/alerts").json()["counts"]["failed"] == 0
    job = jobs.claim(["assessment"])
    assert job["attempts"] == 1
    body["expected_version"] = admin.get(path + "?state=running").json()["rows"][0]["version"]
    assert jobs.renew(job, 42)
    assert admin.post(f"{path}/{key}/cancel", json=body).status_code == 200
    assert not jobs.settle(job)
    assert admin.get(path + "?state=cancelled").json()["rows"][0]["id"] == key


@pytest.mark.parametrize("role,method,request_path,policy_path,body", CASES,
                         ids=[f"{r}-{m}-{rp}" for (r, m, rp, _, _) in CASES])
def test_rbac_matrix_enforcement(role, method, request_path, policy_path, body, rbac_matrix):
    client = rbac_matrix["clients"][role]
    held = rbac_matrix["permissions"][role]
    required = auth.required_permission(method, policy_path)

    denied = required is not None and (required == "__deny__" or required not in held)

    response = client.request(method, request_path, json=body)

    if denied:
        assert response.status_code == 403, (role, method, request_path, response.status_code)
        assert response.json()["detail"]["code"] == "PERMISSION_DENIED"
    else:
        assert response.status_code < 400, (
            role, method, request_path, response.status_code, response.text[:300]
        )


def test_rbac_matrix_differentiates_roles(rbac_matrix):
    """The matrix must be a genuine matrix: each role yields a distinct decision profile."""
    profiles: dict[str, tuple[int, int]] = {}
    for role in ROLES:
        held = rbac_matrix["permissions"][role]
        allowed = denied = 0
        for (m, _rp, pp, _b) in ROUTES:
            required = auth.required_permission(m, pp)
            if required is not None and (required == "__deny__" or required not in held):
                denied += 1
            else:
                allowed += 1
        profiles[role] = (allowed, denied)

    # admin allows everything; none allows nothing.
    assert profiles["admin"] == (len(ROUTES), 0)
    assert profiles["none"] == (0, len(ROUTES))
    # operator is strictly more permissive than viewer on this route set
    # (via saved_views.manage), and both are strictly more permissive than none.
    assert profiles["operator"][0] > profiles["viewer"][0]
    assert profiles["viewer"][0] > profiles["none"][0]
    # the four profiles are pairwise distinct
    assert len({profiles[role] for role in ROLES}) == len(ROLES)


def test_task_folder_routes_enforce_manage_permission_and_write_audit(rbac_matrix):
    operator = rbac_matrix["clients"]["operator"]
    viewer = rbac_matrix["clients"]["viewer"]

    denied = viewer.post("/api/scanner-task-folders", json={"name": "Viewer folder"})
    assert denied.status_code == 403
    assert denied.json()["detail"]["code"] == "PERMISSION_DENIED"

    created = operator.post("/api/scanner-task-folders", json={"name": "Night shift"})
    assert created.status_code == 201, created.text
    folder_id = created.json()["folder_id"]
    renamed = operator.patch(f"/api/scanner-task-folders/{folder_id}", json={"name": "Overnight"})
    assert renamed.status_code == 200
    assert renamed.json()["name"] == "Overnight"
    assigned = operator.put(
        "/api/scanner-task-folders/assignments",
        json={"task_ids": ["rbac-task-1"], "folder_id": folder_id},
    )
    assert assigned.status_code == 200
    assert operator.get("/api/scanner-task-folders").json()["rows"][0]["task_ids"] == ["rbac-task-1"]
    deleted = operator.delete(f"/api/scanner-task-folders/{folder_id}")
    assert deleted.status_code == 200

    with db.connect() as conn:
        audit_rows = conn.execute(
            """SELECT event_type, target_id FROM app_auth_audit_events
               WHERE target_type='scanner_task_folder' AND target_id=%s""",
            (folder_id,),
        ).fetchall()
    assert {row["event_type"] for row in audit_rows} >= {
        "task_folder_created", "task_folder_renamed", "task_folder_deleted"
    }


def test_job_activity(rbac_matrix, monkeypatch):
    from uuid import uuid4

    from app.automations.repository import AutomationRepository
    from app.repositories import operations, runtime_nodes

    monkeypatch.setenv("MPVM_EXTERNAL_EXECUTION", "1")
    admin = rbac_matrix["clients"]["admin"]
    node = uuid4()
    runtime_nodes.heartbeat(node, "remote-worker")
    runtime_nodes.heartbeat(uuid4(), "automation-worker")
    operations.register_operation("op-monitor", kind="import", source_id="private-source",
                                  progress_percent=17, request={"private": True})
    repo = AutomationRepository()
    definition = {"private": True}
    book = repo.create_runbook(name="Monitor", description="", definition=definition)
    repo.create_run(runbook_id=book["runbook_id"], version=1, definition=definition,
                    trigger_type="manual", dry_run=True)
    path = "/api/system/jobs?source="
    response = admin.get(path + "operations&status=queued")
    assert response.status_code == 200 and "private" not in response.text
    data = response.json()
    assert data["executors"]["remote-worker"]["state"] == "ok"
    assert data["executors"]["automation-worker"]["state"] == "ok"
    assert any(r["id"] == "op-monitor" and r["progress"] == 17 for r in data["rows"])
    with db.connect() as conn:
        conn.execute("UPDATE runtime_nodes SET seen_at=now()-interval '40 seconds' WHERE id=%s", (node,))
    response = admin.get(path + "automations")
    assert response.status_code == 200 and "private" not in response.text
    assert response.json()["executors"]["remote-worker"]["state"] == "delayed"
    assert any(r["kind"] == "Monitor" and r["dry_run"] for r in response.json()["rows"])
    assert admin.get(path + "automations&status=failed").json()["rows"] == []
    assert admin.get(path + "invalid").status_code == 422
    with db.connect() as conn:
        conn.execute("UPDATE runtime_nodes SET seen_at=now()-interval '70 seconds' WHERE id=%s", (node,))
    assert runtime_nodes.execution_status()["remote-worker"]["state"] == "down"
    alerts = "/api/system/jobs/alerts"
    with db.connect() as conn:
        conn.execute("UPDATE operations SET status='failed' WHERE operation_id='op-monitor'")
        conn.execute("UPDATE automation_runs SET status='failed' WHERE runbook_id=%s", (book["runbook_id"],))
    result = admin.get(alerts).json()
    assert result["counts"]["operations"] >= 1 and result["counts"]["automations"] >= 1
    assert result["unavailable"]["remote-worker"] == "down"
    assert "automation-worker" not in result["unavailable"]
    assert "private" not in str(result)
    operations.register_operation("op-ok", kind="import", source_id="public-ok", status="completed")
    operations.register_operation("op-old", kind="import", source_id="public-old", status="failed")
    with db.connect() as conn:
        conn.execute("UPDATE operations SET updated_at=%s WHERE operation_id=%s", ("2020-01-01T00:00:00+00:00", "op-old"))
    for source in ("operations", "automations"):
        response = admin.get(f"{alerts}/{source}")
        assert response.status_code == 200 and "private" not in response.text
        matching = response.json()
        assert sum(matching["counts"].values()) == result["counts"][source]
        assert matching["rows"] and all(row["status"] == "failed" for row in matching["rows"])
        if source == "operations":
            assert {row["id"] for row in matching["rows"]} == {"op-monitor"}
        else:
            assert matching["rows"][0]["kind"] == "Monitor"
        assert admin.get(f"{alerts}/{source}?offset=50").json()["rows"] == []
    assert admin.get(f"{alerts}/other").status_code == 422
    monkeypatch.setattr("app.api.system.effective_permissions", lambda user: {"security.jobs.read"})
    assert set(admin.get(alerts).json()["counts"]) == {"failed", "stalled", "recovering"}
    for source in ("operations", "automations"):
        assert admin.get(path + source).status_code == 403
        assert admin.get(f"{alerts}/{source}").status_code == 403
