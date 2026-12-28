from __future__ import annotations

import builtins
import json
import time
import uuid
from typing import Any

import psycopg.errors

from ..domain.workflows import ACTIVE as ACTIVE
from ..domain.workflows import TERMINAL as TERMINAL
from ..domain.workflows import predecessors
from ..mpvm_identity import binding
from ..mpvm_identity import current as current_principal
from ..persistence import connection
from .summary_revisions import revision

STEP_KEYS = {
    "scan": ("validation", "scan", "postprocess", "reconcile"),
    "verification": ("targets", "scan", "postprocess", "reconcile"),
}


def _iso(value: Any) -> Any:
    return value.isoformat() if hasattr(value, "isoformat") else value


def _decode(row: dict[str, Any]) -> dict[str, Any]:
    result = dict(row)
    result.pop("execution_identity", None)
    for key in ("created_at", "started_at", "finished_at", "updated_at"):
        result[key] = _iso(result.get(key))
    for source, target in (("request_json", "request"), ("result_json", "result"), ("error_json", "error")):
        result[target] = result.pop(source, {}) or {}
    result["cancel_requested"] = bool(result.get("cancel_requested"))
    return result


class VmWorkflowRepository:
    def create(
        self, *, kind: str, request: dict[str, Any], requested_by: str | None,
        idempotency_key: str | None = None, retry_of: str | None = None,
    ) -> tuple[dict[str, Any], bool]:
        if idempotency_key:
            replay = self.by_idempotency_key(idempotency_key)
            if replay:
                self._validate_idempotency_replay(replay, kind=kind, request=request, retry_of=retry_of)
                return replay, True
        workflow_id = str(uuid.uuid4())
        try:
            with connection.connect() as conn:
                principal = current_principal.get()
                if principal and not principal.binding:
                    session = conn.execute(
                        "SELECT binding FROM mpvm_personal_sessions WHERE user_id=%s", (principal.user_id,)
                    ).fetchone()
                    if session:
                        principal.binding = session["binding"]
                conn.execute(
                    """INSERT INTO vm_workflow_runs(workflow_id,kind,requested_by,idempotency_key,retry_of,request_json,execution_identity)
                       VALUES(%s,%s,%s,%s,%s,%s,%s)""",
                    (workflow_id, kind, requested_by, idempotency_key, retry_of, json.dumps(request), binding()),
                )
                conn.execute(
                    """INSERT INTO vm_workflow_steps(workflow_id,step_key,position)
                       SELECT %s, step_key, position
                       FROM unnest(%s::text[]) WITH ORDINALITY AS steps(step_key,position)""",
                    (workflow_id, list(STEP_KEYS[kind])),
                )
        except psycopg.errors.UniqueViolation:
            # A concurrent request committed the same idempotency key first.
            # Return that workflow instead of failing the duplicate click.
            if not idempotency_key:
                raise
            replay = self._wait_for_idempotent_workflow(idempotency_key)
            if replay is None:
                raise
            self._validate_idempotency_replay(replay, kind=kind, request=request, retry_of=retry_of)
            return replay, True
        return self.get(workflow_id) or {}, False

    @staticmethod
    def _validate_idempotency_replay(
        replay: dict[str, Any], *, kind: str, request: dict[str, Any], retry_of: str | None,
    ) -> None:
        if replay.get("kind") != kind:
            raise ValueError("Idempotency key belongs to another workflow kind.")
        replay_retry_of = replay.get("retry_of")
        if (replay_retry_of is None) != (retry_of is None) or (
            replay_retry_of is not None and str(replay_retry_of) != str(retry_of)
        ):
            raise ValueError("Idempotency key belongs to another workflow operation.")
        if (replay.get("request") or {}) != (request or {}):
            message = "different scan request" if kind == "scan" else "different workflow request"
            raise ValueError(f"Idempotency key was already used with a {message}.")

    def _wait_for_idempotent_workflow(self, key: str, attempts: int = 25) -> dict[str, Any] | None:
        """Read the workflow a racing request committed; the winner's transaction may lag."""
        for _ in range(attempts):
            replay = self.by_idempotency_key(key)
            if replay is not None:
                return replay
            time.sleep(0.05)
        return self.by_idempotency_key(key)

    def by_idempotency_key(self, key: str) -> dict[str, Any] | None:
        with connection.connect() as conn:
            row = conn.execute("SELECT * FROM vm_workflow_runs WHERE idempotency_key=%s", (key,)).fetchone()
        return self.get(str(row["workflow_id"])) if row else None

    def by_operation(self, operation_id: str) -> dict[str, Any] | None:
        with connection.connect() as conn:
            row = conn.execute(
                "SELECT workflow_id FROM vm_workflow_runs WHERE operation_id=%s ORDER BY created_at DESC LIMIT 1",
                (operation_id,),
            ).fetchone()
        return self.get(str(row["workflow_id"])) if row else None

    def list(self, *, status: str | None = None, kind: str | None = None, limit: int = 50, offset: int = 0) -> dict[str, Any]:
        clauses, params = [], []
        if status:
            clauses.append("status=%s")
            params.append(status)
        if kind:
            clauses.append("kind=%s")
            params.append(kind)
        where = "WHERE " + " AND ".join(clauses) if clauses else ""
        limit, offset = max(1, min(int(limit), 200)), max(0, int(offset))
        with connection.connect() as conn:
            total_row = conn.execute(f"SELECT COUNT(*) count FROM vm_workflow_runs {where}", params).fetchone()
            rows = conn.execute(
                f"SELECT * FROM vm_workflow_runs {where} ORDER BY created_at DESC LIMIT %s OFFSET %s",
                (*params, limit, offset),
            ).fetchall()
        return {"rows": [_decode(dict(row)) for row in rows], "total": int(total_row["count"] if total_row else 0), "limit": limit, "offset": offset}

    def get(self, workflow_id: str) -> dict[str, Any] | None:
        # workflow_id is a UUID column: an unparsable value would raise
        # InvalidTextRepresentation inside the handler (503 + circuit breaker)
        # instead of a clean 404.
        try:
            uuid.UUID(str(workflow_id))
        except (ValueError, AttributeError, TypeError):
            return None
        with connection.connect() as conn:
            row = conn.execute("SELECT * FROM vm_workflow_runs WHERE workflow_id=%s", (workflow_id,)).fetchone()
            steps = conn.execute(
                "SELECT * FROM vm_workflow_steps WHERE workflow_id=%s ORDER BY position", (workflow_id,)
            ).fetchall() if row else []
        if not row:
            return None
        result = _decode(dict(row))
        result["steps"] = [_decode(dict(step)) for step in steps]
        result["can_cancel"] = result["status"] in ACTIVE
        result["can_retry"] = result["status"] in {"failed", "completed_with_errors", "cancelled"}
        return result

    def active(self, *, limit: int | None = None, exclude: tuple[str, ...] = ()) -> builtins.list[dict[str, Any]]:
        with connection.connect() as conn:
            rows = conn.execute(
                """SELECT workflow_id FROM vm_workflow_runs WHERE execution_identity=%s
                   AND status IN ('queued','running','cancelling') AND NOT workflow_id::text=ANY(%s::text[])
                   ORDER BY cancel_requested DESC, created_at, workflow_id LIMIT %s""",
                (binding(), list(exclude), limit),
            ).fetchall()
        return [item for row in rows if (item := self.get(str(row["workflow_id"]))) is not None]

    def active_for_campaign(self, campaign_id: str) -> dict[str, Any] | None:
        with connection.connect() as conn:
            row = conn.execute(
                """SELECT workflow_id FROM vm_workflow_runs WHERE campaign_id=%s
                   AND status IN ('queued','running','cancelling') ORDER BY created_at DESC LIMIT 1""",
                (campaign_id,),
            ).fetchone()
        return self.get(str(row["workflow_id"])) if row else None

    def update_run(self, workflow_id: str, **values: Any) -> dict[str, Any] | None:
        allowed = {"status", "stage", "progress_percent", "task_id", "campaign_id", "operation_id", "result", "error", "cancel_requested"}
        clean = {key: value for key, value in values.items() if key in allowed}
        if not clean:
            return self.get(workflow_id)
        assignments, params = [], []
        for key, value in clean.items():
            column = f"{key}_json" if key in {"result", "error"} else key
            assignments.append(f"{column}=%s")
            params.append(json.dumps(value) if key in {"result", "error"} else value)
        status = clean.get("status")
        if status == "running":
            assignments.append("started_at=COALESCE(started_at,NOW())")
        if status in TERMINAL:
            assignments.append("finished_at=COALESCE(finished_at,NOW())")
        assignments.append("updated_at=NOW()")
        with connection.connect() as conn:
            conn.execute(
                f"UPDATE vm_workflow_runs SET {','.join(assignments)} WHERE workflow_id=%s AND status=ANY(%s)",
                (*params, workflow_id, predecessors(status)),
            )
        return self.get(workflow_id)

    def update_step(self, workflow_id: str, step_key: str, **values: Any) -> None:
        allowed = {"status", "progress_percent", "operation_id", "message", "result", "error"}
        clean = {key: value for key, value in values.items() if key in allowed}
        assignments, params = [], []
        for key, value in clean.items():
            column = f"{key}_json" if key in {"result", "error"} else key
            assignments.append(f"{column}=%s")
            params.append(json.dumps(value) if key in {"result", "error"} else value)
        if clean.get("status") == "running":
            assignments.append("started_at=COALESCE(started_at,NOW())")
        if clean.get("status") in {"completed", "failed", "cancelled", "skipped"}:
            assignments.append("finished_at=NOW()")
        assignments.append("updated_at=NOW()")
        with connection.connect() as conn:
            conn.execute(
                f"""UPDATE vm_workflow_steps SET {','.join(assignments)} WHERE workflow_id=%s AND step_key=%s
                    AND EXISTS (SELECT FROM vm_workflow_runs r WHERE r.workflow_id=vm_workflow_steps.workflow_id
                        AND r.status=ANY(%s) FOR SHARE)""",
                (*params, workflow_id, step_key, sorted(ACTIVE)),
            )

    def request_cancel(self, workflow_id: str) -> dict[str, Any] | None:
        if self.get(workflow_id) is None:
            return None
        with connection.connect() as conn:
            conn.execute(
                """UPDATE vm_workflow_runs SET cancel_requested=TRUE,status='cancelling',updated_at=NOW()
                   WHERE workflow_id=%s AND status IN ('queued','running','cancelling')""", (workflow_id,)
            )
        return self.get(workflow_id)

    def campaign_targets(self, campaign_id: str) -> builtins.list[str] | None:
        with connection.connect() as conn:
            exists = conn.execute("SELECT 1 FROM remediation_campaigns WHERE campaign_id=%s", (campaign_id,)).fetchone()
            if not exists:
                return None
            rows = conn.execute(
                """SELECT DISTINCT rc.asset_id FROM remediation_campaign_cases cc
                   JOIN remediation_cases rc ON rc.case_id=cc.case_id
                   WHERE cc.campaign_id=%s AND rc.status IN ('open','in_progress') ORDER BY rc.asset_id""", (campaign_id,)
            ).fetchall()
        return [str(row["asset_id"]) for row in rows]

    def set_campaign_verification(self, campaign_id: str, workflow_id: str, status: str, message: str | None = None) -> None:
        with connection.connect() as conn:
            conn.execute(
                """UPDATE remediation_cases rc SET verification_status=%s,verification_workflow_id=%s,
                   verification_message=%s,version=version+1,updated_at=NOW()
                   FROM remediation_campaign_cases cc WHERE cc.campaign_id=%s AND cc.case_id=rc.case_id
                   AND rc.status IN ('open','in_progress')""", (status, workflow_id, message, campaign_id)
            )
            conn.execute(
                """INSERT INTO remediation_campaign_events(campaign_id,event_type,changes_json)
                   VALUES(%s,'verification_status',%s)""",
                (campaign_id, json.dumps({"workflow_id": workflow_id, "status": status, "message": message})),
            )

    def finalize_campaign_verification(self, campaign_id: str, workflow_id: str, failed_assets: builtins.list[str]) -> None:
        with connection.connect() as conn:
            conn.execute(
                """UPDATE remediation_cases rc SET
                   verification_status=CASE WHEN rc.asset_id=ANY(%s::text[]) THEN 'failed'
                     WHEN rc.status='resolved' THEN 'passed' ELSE 'failed' END,
                   verification_message=CASE WHEN rc.asset_id=ANY(%s::text[]) THEN 'Сканирование актива завершилось с ошибкой.'
                     WHEN rc.status='resolved' THEN 'Отсутствие находки подтверждено свежей полной карточкой.'
                     ELSE 'Находка сохранилась или результат проверки неполон.' END,
                   version=version+1,updated_at=NOW()
                   FROM remediation_campaign_cases cc WHERE cc.campaign_id=%s AND cc.case_id=rc.case_id
                   AND rc.verification_workflow_id=%s""",
                (failed_assets, failed_assets, campaign_id, workflow_id),
            )

    def snapshot_revision(self) -> int:
        return revision("workflow")

    def overview(self) -> dict[str, Any]:
        columns = "case_id,asset_id,title,cve,severity,status,due_at,verification_status"
        # Same expression as idx_remediation_cases_open_attention so both reads walk that index.
        rank = "CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END"
        with connection.connect() as conn:
            row = conn.execute("""SELECT
              (SELECT COUNT(*) FROM vm_workflow_runs WHERE status IN ('queued','running','cancelling')) active_workflows,
              (SELECT COUNT(*) FROM operations WHERE status IN ('queued','running','cancelling','recovering')) active_operations,
              cases.overdue_cases, cases.awaiting_verification, cases.open_cases,
              (SELECT COUNT(*) FROM asset_cards) asset_count
              FROM (SELECT
                COUNT(*) FILTER (WHERE status IN ('open','in_progress') AND due_at<NOW()) overdue_cases,
                COUNT(*) FILTER (WHERE verification_status IN ('queued','running')) awaiting_verification,
                COUNT(*) FILTER (WHERE status IN ('open','in_progress')) open_cases
                FROM remediation_cases) cases""").fetchone()
            attention = conn.execute(
                f"""SELECT {columns} FROM remediation_cases
                WHERE status IN ('open','in_progress') AND due_at<NOW()
                ORDER BY {rank},due_at LIMIT 10""").fetchall()
            if len(attention) < 10:
                attention += conn.execute(
                    f"""SELECT {columns} FROM remediation_cases
                    WHERE status IN ('open','in_progress') AND (due_at>=NOW() OR due_at IS NULL)
                    ORDER BY {rank},due_at NULLS LAST LIMIT %s""",
                    (10 - len(attention),),
                ).fetchall()
        totals = dict(row) if row else {}
        return {**totals, "attention": [{**dict(item), "due_at": _iso(item.get("due_at"))} for item in attention]}
