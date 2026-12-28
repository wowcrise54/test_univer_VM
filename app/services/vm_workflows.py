from __future__ import annotations

import builtins
import threading
from collections.abc import Callable
from concurrent.futures import FIRST_COMPLETED, Future, wait
from time import monotonic
from typing import TYPE_CHECKING, Any

from ..diagnostics import diagnostic_context
from ..domain.errors import QueueFull
from ..domain.workflows import OPERATION_TERMINAL, TERMINAL, Resume, recovery
from ..job_settings import TIMING
from ..modules.remediation.domain import ReconciliationError, ReconciliationResult, reconciliation_error
from ..mpvm_lanes import WorkloadExecutor as ThreadPoolExecutor
from ..repositories import operations as operations_repo
from ..repositories.vm_workflows import VmWorkflowRepository
from .deferred_scan import configuration_stamp, validate_deferred
from .execution_mode import forward
from .personal_sessions import ReconnectRequired
from .snapshot_cache import SnapshotCache

if TYPE_CHECKING:
    from ..core.runtime import OperationRunner

Starter = Callable[[str, dict[str, Any], str], dict[str, Any]]
VerificationStarter = Callable[[str, builtins.list[str], dict[str, Any]], dict[str, Any]]
OperationAction = Callable[[str], Any]
ACTIVE_OPERATIONS = {"queued", "running", "cancelling", "recovering"}


class VmPreflightBlocked(RuntimeError):
    def __init__(self, result: dict[str, Any]) -> None:
        super().__init__("VM scan preflight failed.")
        self.result = result


class VmWorkflowService:
    """Durable orchestration over the existing operation and scan-postprocess engines."""

    def __init__(
        self, repository: VmWorkflowRepository, runner: OperationRunner, remediation: Any,
        coverage: Any | None = None, risk: Any | None = None, reconciliation_workers: int = 3,
        *, read_children: Callable[[builtins.list[str]], builtins.list[dict[str, Any]]] = operations_repo.workflow_children,
        clock: Callable[[], float] = monotonic,
    ) -> None:
        self.repository = repository
        self.read_children = read_children
        self.clock = clock
        self.runner = runner
        self.remediation = remediation
        self.coverage = coverage
        self.risk = risk
        self.reconciliation_workers = min(4, max(1, reconciliation_workers))
        self.scan_starter: Starter | None = None
        self.verification_starter: VerificationStarter | None = None
        self.operation_canceller: OperationAction | None = None
        self.status_provider: Callable[[], dict[str, Any]] | None = None
        self.task_provider: Callable[[], builtins.list[dict[str, Any]]] | None = None
        self.operation_provider: Callable[[], dict[str, Any]] | None = None
        self._scheduled: set[str] = set()
        self._lock = threading.Lock()
        self._overview_snapshots = SnapshotCache(name="vm-overview", ttl_seconds=30)

    def configure(
        self, *, scan_starter: Starter, verification_starter: VerificationStarter,
        operation_canceller: OperationAction, status_provider: Callable[[], dict[str, Any]],
        task_provider: Callable[[], builtins.list[dict[str, Any]]] | None = None,
        operation_provider: Callable[[], dict[str, Any]] | None = None,
    ) -> None:
        self.scan_starter = scan_starter
        self.verification_starter = verification_starter
        self.operation_canceller = operation_canceller
        self.status_provider = status_provider
        self.task_provider = task_provider
        self.operation_provider = operation_provider

    def overview(self) -> dict[str, Any]:
        result = self._overview_snapshots.get(self.repository.snapshot_revision(), self.repository.overview)
        result["system"] = self.status_provider() if self.status_provider else {"state": "unknown"}
        result["coverage"] = self.coverage.summary() if self.coverage else {}
        result["risk"] = self.risk.summary() if self.risk else {}
        result["recent_workflows"] = self.repository.list(limit=8)["rows"]
        return result

    def list(self, **filters: Any) -> dict[str, Any]:
        return self.repository.list(**filters)

    def get(self, workflow_id: str) -> dict[str, Any] | None:
        return self.repository.get(workflow_id)

    def scan_preflight(
        self, *, task_id: str, options: dict[str, Any], can_execute: bool = True,
    ) -> dict[str, Any]:
        blocking: builtins.list[dict[str, str]] = []
        warnings: builtins.list[dict[str, str]] = []
        tasks = self.task_provider() if self.task_provider else []
        task = next((item for item in tasks if str(item.get("mp_task_id")) == task_id), None)
        if self.task_provider and not task:
            blocking.append({"code": "TASK_NOT_FOUND", "message": "Задача сканирования не найдена или удалена."})
        if not can_execute:
            blocking.append({"code": "PERMISSION_DENIED", "message": "Нет права tasks.execute для запуска сканирования."})

        system = self.status_provider() if self.status_provider else {}
        mpvm = (system.get("components") or {}).get("mpvm") or {}
        if self.status_provider and mpvm.get("state") != "ok":
            blocking.append({"code": "MPVM_UNAVAILABLE", "message": mpvm.get("message") or "MP VM недоступен."})

        targets: builtins.list[str] = []
        asset_groups: builtins.list[str] = []
        if task:
            include = (task.get("payload") or {}).get("include") or {}
            targets = task.get("include_targets") or include.get("targets") or []
            asset_groups = include.get("assetsGroups") or []
            if not targets and not asset_groups:
                warnings.append({
                    "code": "TARGETS_NOT_EXPLICIT",
                    "message": "В задаче нет явного списка целей; охват будет определён настройками области MP VM.",
                })

        operations = (self.operation_provider() or {}).get("rows", []) if self.operation_provider else []
        conflicts = []
        for operation in operations:
            if operation.get("status") not in ACTIVE_OPERATIONS:
                continue
            request = operation.get("request") or {}
            if str(request.get("task_id") or operation.get("subject_id") or "") == task_id:
                conflicts.append({
                    "operation_id": operation.get("operation_id"),
                    "status": operation.get("status"),
                    "progress_percent": operation.get("progress_percent") or 0,
                })
        active_workflows = self.repository.active() if hasattr(self.repository, "active") else []
        conflicts.extend({
            "workflow_id": item.get("workflow_id"),
            "status": item.get("status"),
            "progress_percent": item.get("progress_percent") or 0,
        } for item in active_workflows if str((item.get("request") or {}).get("task_id") or "") == task_id)
        if conflicts:
            issue = {
                "code": "ACTIVE_CONFLICTS",
                "message": f"Для этой задачи уже выполняется процессов: {len(conflicts)}.",
            }
            (blocking if options.get("require_clean_jobs") else warnings).append(issue)

        return {
            "ready": not blocking,
            "blocking_issues": blocking,
            "warnings": warnings,
            "task": {
                "task_id": task_id,
                "name": (task or {}).get("name") or (task or {}).get("payload", {}).get("name") or task_id,
                "status": (task or {}).get("status"),
                "updated_at": (task or {}).get("updated_at"),
                "last_execution": (task or {}).get("postprocess"),
            },
            "target_count": len(targets),
            "asset_group_count": len(asset_groups),
            "conflicting_operations": conflicts,
        }

    def start_scan(
        self, *, task_id: str, options: dict[str, Any], actor: str | None, idempotency_key: str | None,
    ) -> tuple[dict[str, Any], bool]:
        if idempotency_key and hasattr(self.repository, "by_idempotency_key"):
            existing = self.repository.by_idempotency_key(idempotency_key)
            if existing:
                if existing.get("kind") != "scan":
                    raise ValueError("Idempotency key belongs to another workflow kind.")
                if existing.get("retry_of") is not None:
                    raise ValueError("Idempotency key belongs to another workflow operation.")
                if not self._identical_scan_request(existing, task_id=task_id, options=options):
                    raise ValueError(
                        "Idempotency key was already used with a different scan request.",
                    )
                return existing, True
        preflight = self.scan_preflight(task_id=task_id, options=options)
        if not preflight["ready"]:
            raise VmPreflightBlocked(preflight)
        request = {"task_id": task_id, "options": options}
        if forward():
            request["deferred_config"] = configuration_stamp(task_id)
        workflow, replay = self.repository.create(
            kind="scan", request=request, requested_by=actor,
            idempotency_key=idempotency_key,
        )
        if not replay:
            self._schedule(workflow["workflow_id"])
        return workflow, replay

    @staticmethod
    def _identical_scan_request(
        replay: dict[str, Any], *, task_id: str, options: dict[str, Any],
    ) -> bool:
        request = replay.get("request") or {}
        if str(request.get("task_id") or "") != str(task_id):
            return False
        return (request.get("options") or {}) == (options or {})

    def track_scan(
        self, *, task_id: str, operation_id: str, options: dict[str, Any], actor: str | None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        existing = self.repository.by_operation(operation_id)
        if existing:
            return existing
        workflow, _ = self.repository.create(
            kind="scan", request={"task_id": task_id, "options": options, "existing_operation": operation_id},
            requested_by=actor, idempotency_key=(f"workflow:{idempotency_key}" if idempotency_key else None),
        )
        self.repository.update_step(workflow["workflow_id"], "validation", status="completed", progress_percent=100)
        self.repository.update_step(workflow["workflow_id"], "scan", status="completed", progress_percent=100)
        self.repository.update_run(
            workflow["workflow_id"], status="running", stage="postprocess", progress_percent=35,
            task_id=task_id, operation_id=operation_id,
        )
        self.repository.update_step(
            workflow["workflow_id"], "postprocess", status="running", operation_id=operation_id,
            message="Сканирование запущено; ожидается постобработка.",
        )
        self._schedule(workflow["workflow_id"], monitor_only=True)
        return self.repository.get(workflow["workflow_id"]) or workflow

    def start_verification(
        self, *, campaign_id: str, options: dict[str, Any], actor: str | None, idempotency_key: str | None,
    ) -> tuple[dict[str, Any] | None, bool, builtins.list[str]]:
        targets = self.repository.campaign_targets(campaign_id)
        if targets is None:
            return None, False, []
        active = self.repository.active_for_campaign(campaign_id)
        if active:
            return active, True, targets
        workflow, replay = self.repository.create(
            kind="verification", request={"campaign_id": campaign_id, "asset_ids": targets, "options": options},
            requested_by=actor, idempotency_key=idempotency_key,
        )
        if not replay:
            self.repository.update_run(workflow["workflow_id"], campaign_id=campaign_id)
            if not targets:
                self.repository.update_step(workflow["workflow_id"], "targets", status="completed", progress_percent=100,
                                            message="В кампании нет кейсов, ожидающих проверки.")
                self.repository.update_step(workflow["workflow_id"], "scan", status="skipped")
                self.repository.update_step(workflow["workflow_id"], "postprocess", status="skipped")
                self.repository.update_step(workflow["workflow_id"], "reconcile", status="completed", progress_percent=100)
                self.repository.update_run(workflow["workflow_id"], status="completed", stage="completed", progress_percent=100,
                                           result={"asset_ids": [], "message": "Nothing to verify."})
                return self.repository.get(workflow["workflow_id"]), False, targets
            self.repository.set_campaign_verification(campaign_id, workflow["workflow_id"], "queued")
            self._schedule(workflow["workflow_id"])
        return self.repository.get(workflow["workflow_id"]), replay, targets

    def start_asset_group_scan(
        self, *, asset_group_id: str, asset_ids: builtins.list[str], options: dict[str, Any],
        actor: str | None, idempotency_key: str | None,
    ) -> tuple[dict[str, Any], bool]:
        return self._start_asset_group_workflow(
            asset_group_id=asset_group_id,
            asset_ids=asset_ids,
            options={**options, "reconcile": False, "mode": "group_scan"},
            actor=actor,
            idempotency_key=idempotency_key,
        )

    def start_asset_group_verification(
        self, *, asset_group_id: str, asset_ids: builtins.list[str], options: dict[str, Any],
        actor: str | None, idempotency_key: str | None,
    ) -> tuple[dict[str, Any], bool]:
        return self._start_asset_group_workflow(
            asset_group_id=asset_group_id,
            asset_ids=asset_ids,
            options={**options, "reconcile": True, "mode": "group_verification"},
            actor=actor,
            idempotency_key=idempotency_key,
        )

    def _start_asset_group_workflow(
        self, *, asset_group_id: str, asset_ids: builtins.list[str], options: dict[str, Any],
        actor: str | None, idempotency_key: str | None,
    ) -> tuple[dict[str, Any], bool]:
        targets = builtins.list(dict.fromkeys(str(value) for value in asset_ids if value))
        workflow, replay = self.repository.create(
            kind="verification",
            request={"asset_group_id": asset_group_id, "asset_ids": targets, "options": options},
            requested_by=actor,
            idempotency_key=idempotency_key,
        )
        if not replay:
            if not targets:
                self.repository.update_step(
                    workflow["workflow_id"], "targets", status="completed", progress_percent=100,
                    message="В группе нет активов для запуска.",
                )
                self.repository.update_step(workflow["workflow_id"], "scan", status="skipped")
                self.repository.update_step(workflow["workflow_id"], "postprocess", status="skipped")
                self.repository.update_step(workflow["workflow_id"], "reconcile", status="skipped")
                self.repository.update_run(
                    workflow["workflow_id"], status="completed", stage="completed", progress_percent=100,
                    result={"asset_ids": [], "message": "Nothing to scan."},
                )
                return self.repository.get(workflow["workflow_id"]) or workflow, False
            self._schedule(workflow["workflow_id"])
        return self.repository.get(workflow["workflow_id"]) or workflow, replay

    def cancel(self, workflow_id: str) -> dict[str, Any] | None:
        workflow = self.repository.request_cancel(workflow_id)
        if not workflow:
            return None
        self.runner.cancellations.cancel("vm-workflow", workflow_id)
        if self.operation_canceller:
            for operation_id in self._operation_ids(workflow):
                try:
                    self.operation_canceller(operation_id)
                except Exception:
                    pass
        return self.repository.get(workflow_id)

    def retry(self, workflow_id: str, actor: str | None, idempotency_key: str | None) -> tuple[dict[str, Any] | None, bool]:
        source = self.repository.get(workflow_id)
        if not source or not source.get("can_retry"):
            return None, False
        request = source.get("request") or {}
        workflow, replay = self.repository.create(
            kind=source["kind"], request=request, requested_by=actor, idempotency_key=idempotency_key,
            retry_of=workflow_id,
        )
        if not replay:
            if source["kind"] == "verification":
                campaign_id = request.get("campaign_id")
                if campaign_id:
                    self.repository.update_run(workflow["workflow_id"], campaign_id=campaign_id)
                    self.repository.set_campaign_verification(campaign_id, workflow["workflow_id"], "queued")
            failed_step = next(
                (step for step in source.get("steps") or [] if step.get("status") == "failed"), None,
            )
            operation_ids = self._operation_ids(source)
            if failed_step and failed_step.get("step_key") == "reconcile" and operation_ids:
                self._resume_reconciliation(workflow["workflow_id"], source, operation_ids)
            else:
                self._schedule(workflow["workflow_id"])
        return self.repository.get(workflow["workflow_id"]), replay

    def _resume_reconciliation(
        self, workflow_id: str, source: dict[str, Any], operation_ids: builtins.list[str],
    ) -> None:
        """Reuse persisted child results when only the final reconciliation failed."""
        steps = source.get("steps") or []
        for step in steps:
            step_key = str(step["step_key"])
            if step_key == "reconcile":
                continue
            status = "skipped" if step.get("status") == "skipped" else "completed"
            self.repository.update_step(
                workflow_id, step_key, status=status, progress_percent=100,
                operation_id=step.get("operation_id"), result=step.get("result") or {},
                message="Результат переиспользован из предыдущей попытки.",
            )
        self.repository.update_step(
            workflow_id, "reconcile", status="pending", progress_percent=0,
            message="Повтор сверки с сохранёнными результатами.",
        )
        self.repository.update_run(
            workflow_id, status="running", stage="reconcile", progress_percent=90,
            task_id=source.get("task_id"), campaign_id=source.get("campaign_id"),
            operation_id=operation_ids[0] if len(operation_ids) == 1 else None,
            result={"operation_ids": operation_ids, "resumed_from": source["workflow_id"]},
        )
        self._schedule(workflow_id, monitor_only=True)

    def resume(self) -> None:
        from .execution_mode import external

        if external():
            with self._lock:
                exclude = tuple(self._scheduled)
            pending = self.repository.active(limit=self.runner.available("vm-workflow"), exclude=exclude)
        else:
            pending = self.repository.active()
        for workflow in pending:
            self._schedule(str(workflow["workflow_id"]), monitor_only=bool(self._operation_ids(workflow)))

    def _schedule(self, workflow_id: str, monitor_only: bool = False) -> None:
        from .execution_mode import external, owns

        if not owns("remote"):
            return
        with self._lock:
            if workflow_id in self._scheduled:
                return
            self._scheduled.add(workflow_id)
        try:
            submit = self.runner.try_submit if external() else self.runner.submit
            future = submit("vm-workflow", self._run, workflow_id, monitor_only)
        except QueueFull:
            self._forget(workflow_id)
            return
        except BaseException:
            self._forget(workflow_id)
            raise
        if future is None:
            self._forget(workflow_id)
            return
        future.add_done_callback(lambda _: self._forget(workflow_id))

    def _forget(self, workflow_id: str) -> None:
        with self._lock:
            self._scheduled.discard(workflow_id)

    def _run(self, workflow_id: str, monitor_only: bool) -> None:
        with diagnostic_context(workflow_id=workflow_id):
            self._drive(workflow_id, monitor_only)

    def _drive(self, workflow_id: str, monitor_only: bool) -> None:
        token = self.runner.cancellations.register("vm-workflow", workflow_id)
        try:
            workflow = self.repository.get(workflow_id)
            if not workflow:
                return
            operation_ids = self._operation_ids(workflow)
            action = recovery(
                workflow["status"], cancelled=bool(workflow.get("cancel_requested")),
                checkpoint=bool(operation_ids) or monitor_only,
            )
            if action == Resume.IGNORE:
                return
            if action == Resume.CANCEL:
                self._finish_cancelled(workflow)
                return
            started = self.repository.update_run(workflow_id, status="running", stage=workflow.get("stage") or "starting")
            if started is None:
                return
            if started["status"] != "running":
                if started["status"] == "cancelling":
                    self._finish_cancelled(started)
                return
            if action == Resume.RUN:
                with diagnostic_context(step_id="scan"):
                    operation_ids = self._start(workflow_id, workflow)
            if not operation_ids:
                no_operation_workflow = self.repository.get(workflow_id) or workflow
                start_errors = (no_operation_workflow.get("result") or {}).get("start_errors") or []
                if no_operation_workflow.get("kind") == "verification" and start_errors:
                    self._complete_without_operations(workflow_id, no_operation_workflow, start_errors)
                    return
            with diagnostic_context(step_id="postprocess", operation_id=operation_ids[0] if len(operation_ids) == 1 else None):
                self._monitor(workflow_id, operation_ids, token)
        except ReconnectRequired:
            self.repository.update_run(workflow_id, stage="awaiting_auth")
        except Exception as exc:
            current = self.repository.get(workflow_id)
            if current and current["status"] not in TERMINAL:
                steps = current.get("steps") or []
                active_step = next((step for step in steps if step.get("status") == "running"), None)
                active_step = active_step or next((step for step in steps if step.get("status") == "pending"), None)
                self.repository.update_step(
                    workflow_id, active_step["step_key"] if active_step else "scan",
                    status="failed", error={"message": str(exc)},
                )
                self.repository.update_run(
                    workflow_id, status="failed", stage="failed", error={"message": str(exc)}, progress_percent=current.get("progress_percent", 0),
                )
                if current.get("campaign_id"):
                    self.repository.set_campaign_verification(current["campaign_id"], workflow_id, "failed", str(exc))
        finally:
            self.runner.cancellations.remove("vm-workflow", workflow_id)

    def _start(self, workflow_id: str, workflow: dict[str, Any]) -> builtins.list[str]:
        request = workflow.get("request") or {}
        if workflow["kind"] == "scan":
            if not self.scan_starter:
                raise RuntimeError("VM scan starter is not configured.")
            if "deferred_config" in request:
                validate_deferred(request)
            self.repository.update_step(workflow_id, "validation", status="running", message="Проверка задачи MP VM.")
            result = self.scan_starter(str(request["task_id"]), request.get("options") or {}, workflow_id)
            if result.get("status") != "started":
                raise RuntimeError(str(result.get("error") or f"Scan was not started: {result.get('status')}"))
            identifier = result.get("operation_id") or result.get("postprocess_run_id")
            if not identifier:
                raise RuntimeError("MP VM did not confirm an operation ID. Check the remote result before retrying.")
            operation_id = str(identifier)
            self.repository.update_step(workflow_id, "validation", status="completed", progress_percent=100)
            self.repository.update_step(workflow_id, "scan", status="completed", progress_percent=100, result={"task_id": request["task_id"]})
            self.repository.update_step(workflow_id, "postprocess", status="running", operation_id=operation_id)
            self.repository.update_run(
                workflow_id, stage="postprocess", progress_percent=35, task_id=request["task_id"], operation_id=operation_id,
            )
            return [operation_id]
        if not self.verification_starter:
            raise RuntimeError("VM verification starter is not configured.")
        assets = builtins.list(dict.fromkeys(request.get("asset_ids") or []))
        self.repository.update_step(workflow_id, "targets", status="completed", progress_percent=100, result={"asset_ids": assets})
        self.repository.update_step(workflow_id, "scan", status="running", message=f"Запуск проверок для {len(assets)} активов.")
        if workflow.get("campaign_id"):
            self.repository.set_campaign_verification(workflow["campaign_id"], workflow_id, "running")
        result = self.verification_starter(workflow_id, assets, request.get("options") or {})
        operation_ids = [str(value) for value in result.get("operation_ids") or [] if value]
        errors = result.get("errors") or []
        self.repository.update_step(
            workflow_id, "scan", status="completed" if operation_ids else "failed", progress_percent=100,
            result=result, error={"start_errors": errors} if errors else {},
        )
        self.repository.update_step(
            workflow_id, "postprocess", status="running" if operation_ids else "pending",
            message="Ожидание обновления карточек." if operation_ids else "Дочерние операции не были запущены.",
        )
        self.repository.update_run(
            workflow_id, stage="postprocess", progress_percent=35,
            operation_id=operation_ids[0] if len(operation_ids) == 1 else None,
            result={"operation_ids": operation_ids, "start_errors": errors},
        )
        return operation_ids

    def _complete_without_operations(
        self, workflow_id: str, workflow: dict[str, Any], start_errors: builtins.list[dict[str, Any]],
    ) -> None:
        failed_assets = [str(item.get("asset_id") or "") for item in start_errors]
        self.repository.update_step(
            workflow_id, "postprocess", status="skipped", progress_percent=100,
            message="Нет запущенных дочерних операций; ошибки сохранены в результате.",
        )
        self.repository.update_step(
            workflow_id, "reconcile", status="skipped", progress_percent=100,
            message="Сверка пропущена: свежие карточки не получены.",
        )
        if workflow.get("campaign_id"):
            self.repository.finalize_campaign_verification(
                workflow["campaign_id"], workflow_id, [value for value in failed_assets if value],
            )
        self.repository.update_run(
            workflow_id, status="completed_with_errors", stage="completed", progress_percent=100,
            result={"operation_ids": [], "start_errors": start_errors, "failed_assets": failed_assets},
        )

    def _monitor(self, workflow_id: str, operation_ids: builtins.list[str], token: threading.Event) -> None:
        if not operation_ids:
            raise RuntimeError("Workflow has no child operations.")
        missing_since: float | None = None
        while True:
            current = self.repository.get(workflow_id)
            if not current or current.get("status") in TERMINAL:
                return
            if token.is_set() or current.get("cancel_requested"):
                self._finish_cancelled(current)
                return
            known = self.read_children(operation_ids)
            if len(known) < len(operation_ids):
                now = self.clock()
                if missing_since is None:
                    missing_since = now
                elif now - missing_since >= TIMING.recovery:
                    raise RuntimeError("Дочерняя операция не найдена. Проверьте результат запуска в MP VM.")
            else:
                missing_since = None
            if not known:
                if token.wait(1):
                    continue
                continue
            average = sum(int(item.get("progress_percent") or 0) for item in known) / len(operation_ids)
            progress = round(average)
            postprocess_step: dict[str, Any] = next(
                (step for step in current.get("steps") or [] if step.get("step_key") == "postprocess"),
                {},
            )
            if int(postprocess_step.get("progress_percent") or 0) != progress:
                self.repository.update_step(
                    workflow_id, "postprocess", progress_percent=progress, message=self._progress_message(known),
                )
                self.repository.update_run(workflow_id, progress_percent=min(90, 35 + round(average * 0.55)))
            if all(item.get("status") in OPERATION_TERMINAL for item in known) and len(known) == len(operation_ids):
                failed = [item for item in known if item.get("status") != "completed"]
                with diagnostic_context(step_id="reconcile"):
                    self._reconcile(workflow_id, current, known, failed)
                return
            token.wait(1)

    def _reconcile(
        self, workflow_id: str, workflow: dict[str, Any], operations: builtins.list[dict[str, Any]],
        failed: builtins.list[dict[str, Any]],
    ) -> None:
        self.repository.update_step(workflow_id, "postprocess", status="completed" if not failed else "failed", progress_percent=100,
                                    result={"operations": operations}, error={"failed_operation_ids": [item["operation_id"] for item in failed]})
        self.repository.update_step(workflow_id, "reconcile", status="running", message="Сверка находок и пересчёт состояния.")
        request = workflow.get("request") or {}
        assets = builtins.list(dict.fromkeys(request.get("asset_ids") or []))
        should_reconcile = (request.get("options") or {}).get("reconcile", True) is not False
        reconciliation_errors: builtins.list[ReconciliationError] = []
        if not should_reconcile:
            totals = {"created": 0, "reopened": 0, "resolved": 0}
        elif assets:
            totals = {"created": 0, "reopened": 0, "resolved": 0}
            worker_count = min(self.reconciliation_workers, len(assets))
            pending: dict[Future[ReconciliationResult], str] = {}
            asset_iterator = iter(assets)

            def submit_next(executor: ThreadPoolExecutor) -> bool:
                try:
                    asset_id = next(asset_iterator)
                except StopIteration:
                    return False
                pending[executor.submit(self.remediation.reconcile_asset, asset_id)] = asset_id
                return True

            with ThreadPoolExecutor(max_workers=worker_count, thread_name_prefix="vm-reconcile") as executor:
                for _ in range(worker_count):
                    submit_next(executor)
                while pending:
                    completed, _ = wait(tuple(pending), return_when=FIRST_COMPLETED)
                    for future in completed:
                        asset_id = pending.pop(future)
                        try:
                            result = future.result()
                        except Exception:
                            reconciliation_errors.append(reconciliation_error(asset_id))
                        else:
                            reconciliation_errors.extend(result.get("errors", []))
                            totals["created"] += result["created"]
                            totals["reopened"] += result["reopened"]
                            totals["resolved"] += result["resolved"]
                        submit_next(executor)
            reconciliation_errors.sort(key=lambda item: item["asset_id"])
        else:
            aggregate = self.remediation.reconcile_all(include_errors=True)
            reconciliation_errors.extend(aggregate.get("errors", []))
            totals = {key: aggregate[key] for key in ("created", "reopened", "resolved")}
        reconcile_update = {
            "status": "skipped" if not should_reconcile else "failed" if reconciliation_errors else "completed",
            "progress_percent": 100,
            "result": {**totals, "errors": reconciliation_errors},
            "error": {"assets": reconciliation_errors} if reconciliation_errors else {},
        }
        if not should_reconcile:
            reconcile_update["message"] = "Сверка отключена для группового сканирования."
        self.repository.update_step(workflow_id, "reconcile", **reconcile_update)
        start_errors = (workflow.get("result") or {}).get("start_errors") or []
        failed_assets = [str(item.get("subject", {}).get("id") or "") for item in failed]
        failed_assets.extend(str(item.get("asset_id") or "") for item in start_errors)
        failed_assets.extend(item["asset_id"] for item in reconciliation_errors)
        if workflow.get("campaign_id"):
            self.repository.finalize_campaign_verification(workflow["campaign_id"], workflow_id, [value for value in failed_assets if value])
        status = "completed_with_errors" if failed or start_errors or reconciliation_errors else "completed"
        self.repository.update_run(
            workflow_id, status=status, stage="completed", progress_percent=100,
            result={"operation_ids": [item["operation_id"] for item in operations], "reconciliation": totals,
                    "failed_operation_ids": [item["operation_id"] for item in failed], "start_errors": start_errors,
                    "reconciliation_errors": reconciliation_errors},
        )

    def _finish_cancelled(self, workflow: dict[str, Any]) -> None:
        workflow_id = workflow["workflow_id"]
        for step in workflow.get("steps") or []:
            if step["status"] in {"pending", "running"}:
                self.repository.update_step(workflow_id, step["step_key"], status="cancelled")
        self.repository.update_run(workflow_id, status="cancelled", stage="cancelled")
        if workflow.get("campaign_id"):
            self.repository.set_campaign_verification(workflow["campaign_id"], workflow_id, "failed", "Проверка отменена.")

    @staticmethod
    def _operation_ids(workflow: dict[str, Any]) -> builtins.list[str]:
        result = workflow.get("result") or {}
        values = result.get("operation_ids") or []
        operation = workflow.get("operation_id")
        if not operation and not workflow.get("retry_of"):
            operation = (workflow.get("request") or {}).get("existing_operation")
        if operation and operation not in values:
            values = [operation, *values]
        return [str(value) for value in dict.fromkeys(values) if value]

    @staticmethod
    def _progress_message(operations: builtins.list[dict[str, Any]]) -> str:
        completed = sum(item.get("status") in OPERATION_TERMINAL for item in operations)
        return f"Обработано операций: {completed} из {len(operations)}."
