from __future__ import annotations

import builtins
from typing import Any

from .asset_cards.cards import get_asset_card, get_asset_card_section, list_asset_cards
from .asset_cards.queries import query_asset_cards_by_fields
from .asset_cards.search_index import list_asset_card_search_fields
from .asset_groups import AssetGroupRepository
from .assets import get_summary, list_asset_findings
from .attention import AttentionRepository
from .compliance import ComplianceRepository
from .imports.csv_import import import_csv_text
from .operations import OperationsRepository
from .passports.catalog import get_vulnerability_passport, list_vulnerability_passports
from .remediation import CoverageRepository, RemediationRepository
from .risk import RiskRepository
from .runtime_metrics import collect as runtime_metrics
from .runtime_metrics import series as runtime_series
from .scan_tasks.tasks import get_scan_task, list_scan_tasks
from .scanner_task_folders import ScannerTaskFolderRepository
from .task_presets import TaskPresetRepository
from .vm_workflows import VmWorkflowRepository
from .vulnerabilities import VulnerabilityAnalyticsRepository


class TasksRepository:
    def list(self) -> builtins.list[dict[str, Any]]:
        return list_scan_tasks()

    def get(self, task_id: str) -> dict[str, Any] | None:
        return get_scan_task(task_id)


class AssetsRepository:
    def summary(self) -> dict[str, Any]:
        return get_summary()

    def list_findings(self, **filters: Any) -> dict[str, Any]:
        return list_asset_findings(**filters)


class AssetCardsRepository:
    def get(self, asset_id: str, *, section: str = "full") -> dict[str, Any] | None:
        if section == "full":
            return get_asset_card(asset_id)
        return get_asset_card_section(asset_id, section)

    def list(self, **filters: Any) -> dict[str, Any]:
        return list_asset_cards(**filters)


class PassportsRepository:
    def get(self, passport_id: str) -> dict[str, Any] | None:
        return get_vulnerability_passport(passport_id)

    def list(self, **filters: Any) -> dict[str, Any]:
        return list_vulnerability_passports(**filters)


class ImportsRepository:
    def import_csv(self, csv_text: str, **metadata: Any) -> dict[str, Any]:
        return import_csv_text(csv_text, **metadata)


class AssetQueryRepository:
    def fields(self, **filters: Any) -> dict[str, Any]:
        return list_asset_card_search_fields(**filters)

    def query(self, query: dict[str, Any], **options: Any) -> dict[str, Any]:
        return query_asset_cards_by_fields(query, **options)


class RepositoryBundle:
    def __init__(self, *, coverage_stale_days: int = 14) -> None:
        self.operations = OperationsRepository()
        self.runtime_metrics = runtime_metrics
        self.runtime_series = runtime_series
        self.tasks = TasksRepository()
        self.scanner_task_folders = ScannerTaskFolderRepository()
        self.task_presets = TaskPresetRepository()
        self.assets = AssetsRepository()
        self.asset_cards = AssetCardsRepository()
        self.passports = PassportsRepository()
        self.imports = ImportsRepository()
        self.asset_query = AssetQueryRepository()
        self.asset_groups = AssetGroupRepository()
        self.vulnerabilities = VulnerabilityAnalyticsRepository()
        self.compliance = ComplianceRepository()
        self.remediation = RemediationRepository()
        self.coverage = CoverageRepository()
        self.risk = RiskRepository()
        self.vm_workflows = VmWorkflowRepository()
        self.attention = AttentionRepository(stale_days=coverage_stale_days)
