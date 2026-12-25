from __future__ import annotations

import builtins
from datetime import UTC, datetime
from typing import Any

from ..diagnostics import log_exception
from ..modules.remediation.domain import ReconciliationResult, empty_result, reconciliation_error
from ..repositories.remediation import STATUSES, CoverageRepository, RemediationRepository
from .snapshot_cache import SnapshotCache


class RemediationService:
    def __init__(self, repository: RemediationRepository, *, stale_days: int, webhook_enabled: bool = False) -> None:
        self.repository = repository
        self.stale_days = stale_days
        self.webhook_enabled = webhook_enabled
        self._snapshots = SnapshotCache(name="remediation-summary", ttl_seconds=30)

    def list(self, **filters: Any) -> dict[str, Any]:
        return self.repository.list(**filters)

    def get(self, case_id: str) -> dict[str, Any] | None:
        return self.repository.get(case_id)

    def update(self, case_id: str, payload: dict[str, Any]) -> dict[str, Any] | None:
        status = payload.get("status")
        if status == "resolved":
            raise ValueError("Resolved status is assigned only after a complete refresh confirms absence.")
        if status and status not in STATUSES:
            raise ValueError("Unsupported remediation status.")
        if status in {"risk_accepted", "false_positive"}:
            reason = payload.get("exception_reason", payload.get("risk_reason"))
            expiration = payload.get("exception_expires_at", payload.get("risk_expires_at"))
            if not str(reason or "").strip() or not expiration:
                raise ValueError("Each risk acceptance or false-positive exception requires a reason and expiration date.")
            expires = datetime.fromisoformat(str(expiration).replace("Z", "+00:00"))
            if expires.astimezone(UTC) <= datetime.now(UTC):
                raise ValueError("Exception expiration must be in the future.")
            payload = {
                **payload,
                "exception_reason": reason,
                "exception_expires_at": expiration,
                "risk_reason": reason if status == "risk_accepted" else None,
                "risk_expires_at": expiration if status == "risk_accepted" else None,
            }
        elif status:
            payload = {**payload, "risk_reason": None, "risk_expires_at": None,
                       "exception_reason": None, "exception_expires_at": None}
        changes = {key: payload.get(key) for key in (
            "status", "assignee", "due_at", "risk_reason", "risk_expires_at",
            "exception_reason", "exception_expires_at",
        ) if key in payload}
        result = self.repository.update(
            case_id, changes, expected_version=int(payload["expected_version"]), comment=payload.get("comment")
        )
        self._snapshots.invalidate()
        return result

    def bulk_update(self, case_ids: builtins.list[str], payload: dict[str, Any]) -> dict[str, Any]:
        updated: builtins.list[dict[str, Any]] = []
        conflicts: builtins.list[str] = []
        for case_id in dict.fromkeys(case_ids):
            current = self.repository.get(case_id)
            if not current:
                continue
            try:
                item = self.update(case_id, {**payload, "expected_version": current["version"]})
                if item:
                    updated.append(item)
            except RuntimeError:
                conflicts.append(case_id)
        return {"updated": updated, "updated_count": len(updated), "conflicts": conflicts}

    def summary(self) -> dict[str, Any]:
        return self._snapshots.get(self.repository.snapshot_revision(), self._load_summary)

    def _load_summary(self) -> dict[str, Any]:
        result = self.repository.summary()
        self.repository.ensure_daily_digest(webhook_enabled=self.webhook_enabled, summary=result)
        return result

    def resolution_stats(self, *, days: int, recent_limit: int = 10) -> dict[str, Any]:
        return self.repository.resolution_stats(days=days, recent_limit=recent_limit)

    def start_for_finding(
        self,
        *,
        asset_id: str,
        vulnerability_selector: str,
        assignee: str | None = None,
        due_at: datetime | None = None,
        comment: str | None = None,
        resume_exception: bool = False,
    ) -> dict[str, Any]:
        clean_asset_id = asset_id.strip()
        clean_selector = vulnerability_selector.strip()
        if not clean_asset_id or not clean_selector:
            raise ValueError("Asset and vulnerability selector are required.")

        result = self.repository.start_for_finding(
            asset_id=clean_asset_id,
            vulnerability_key=clean_selector,
            assignee=assignee,
            due_at=due_at,
            comment=comment or "Задача запущена из вкладки «Уязвимости».",
            resume_exception=resume_exception,
        )
        self._snapshots.invalidate()
        return result

    def policy(self) -> dict[str, Any]:
        return self.repository.policy()

    def update_policy(self, values: dict[str, int], *, apply_to_open: bool) -> dict[str, Any]:
        result = self.repository.update_policy(values, apply_to_open=apply_to_open)
        self._snapshots.invalidate()
        return result

    def reconcile_asset(self, asset_id: str) -> ReconciliationResult:
        try:
            result = self.repository.reconcile_asset(asset_id, stale_days=self.stale_days)
            if any(result.values()):
                self._snapshots.invalidate()
            return {"created": result["created"], "reopened": result["reopened"], "resolved": result["resolved"]}
        except Exception:
            log_exception("remediation", "case.reconcile.failed", asset_id=asset_id)
            return {**empty_result(), "errors": [reconciliation_error(asset_id)]}

    def reconcile_all(self, *, include_errors: bool = False) -> ReconciliationResult:
        totals = empty_result()
        for asset_id in self.repository.iter_asset_ids():
            result = self.reconcile_asset(asset_id)
            totals["created"] += result["created"]
            totals["reopened"] += result["reopened"]
            totals["resolved"] += result["resolved"]
            if include_errors and result.get("errors"):
                totals.setdefault("errors", []).extend(result["errors"])
        return totals

    def ensure_daily_digest(self, *, webhook_enabled: bool) -> bool:
        return self.repository.ensure_daily_digest(webhook_enabled=webhook_enabled)


class CoverageService:
    def __init__(self, repository: CoverageRepository, *, stale_days: int) -> None:
        self.repository = repository
        self.stale_days = stale_days
        self._snapshots = SnapshotCache(name="coverage-summary", ttl_seconds=30)

    def summary(self) -> dict[str, Any]:
        return self._snapshots.get(self.repository.snapshot_revision(), lambda: self.repository.summary(stale_days=self.stale_days))

    def list_assets(self, **filters: Any) -> dict[str, Any]:
        return self.repository.list_assets(stale_days=self.stale_days, **filters)
