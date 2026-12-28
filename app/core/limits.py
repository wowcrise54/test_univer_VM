"""One source of truth for admission, semaphores and diagnostic limits."""
from __future__ import annotations

from dataclasses import dataclass

from .config import Settings


@dataclass(frozen=True, slots=True)
class ExecutionLimits:
    requests: int
    card_requests: int
    scans: int
    card_refresh: int
    scan_assets: int
    scan_targets: int
    reconciliation: int
    passport_details: int
    card_builds: int = 2

    @classmethod
    def from_settings(cls, settings: Settings) -> ExecutionLimits:
        requests = min(32, settings.background_request_limit)
        scans = min(10, settings.scan_postprocess_workers)
        return cls(
            requests=requests,
            card_requests=min(requests, 20, settings.asset_card_request_workers),
            scans=scans,
            card_refresh=min(scans, settings.asset_card_refresh_workers),
            scan_assets=min(4, settings.scan_asset_process_workers),
            scan_targets=min(4, settings.scan_target_resolution_workers),
            reconciliation=min(4, settings.reconciliation_workers),
            passport_details=min(requests, settings.passport_detail_workers),
        )

    def queues(self) -> dict[str, int]:
        return {
            "scan-postprocess": self.scans,
            "docker-group-cleanup": 4,
            "vm-workflow": 4,
            "automation-run": 2,
            "automation-scheduler": 1,
            "passport-sync-scheduler": 1,
            "passport-refresh": 1,
            "asset-card-bulk-refresh": 1,
            "asset-card": self.card_builds,
        }
