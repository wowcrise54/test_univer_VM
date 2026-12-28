from __future__ import annotations

import threading
import uuid
from collections.abc import Callable
from datetime import UTC, datetime

import psycopg

from ..diagnostics import log_exception
from ..repositories import operations as operations_repo
from ..repositories.asset_cards import cache as cache_repo
from ..repositories.jobs import submit_singleton


def start_asset_search_backfill(*, strict: bool = False) -> None:
    try:
        coverage = cache_repo.asset_card_search_index_coverage()
        if (
            coverage["indexed_cards"] < coverage["total_cards"]
            or coverage["software_inventory_indexed_cards"] < coverage["software_inventory_total_cards"]
        ):
            submit_singleton("backfill", {})
    except psycopg.Error:
        if strict:
            raise
        log_exception("app", "asset_search.enqueue.failed")


def run_asset_search_backfill(
    *, operation_id: str | None = None, stop: threading.Event | None = None,
    on_batch: Callable[[], None] | None = None,
) -> None:
    operation_id = operation_id or str(uuid.uuid4())
    try:
        coverage = cache_repo.asset_card_search_index_coverage()
        total = max(coverage["total_cards"], coverage["software_inventory_total_cards"], 1)
        indexed = min(
            coverage["indexed_cards"],
            coverage["software_inventory_indexed_cards"],
        )
        operations_repo.register_operation(
            operation_id,
            kind="asset_search_reindex",
            source_id=operation_id,
            status="running",
            stage="indexing",
            progress_percent=round(indexed * 100 / total),
            subject_type="asset_cards",
            subject_label="Индексы карточек активов",
            message="Индексы полей и ПО существующих карточек активов.",
        )
        while True:
            if stop is not None and stop.is_set():
                return
            search_done = coverage["indexed_cards"] >= coverage["total_cards"]
            software_done = (
                coverage["software_inventory_indexed_cards"]
                >= coverage["software_inventory_total_cards"]
            )
            if search_done and software_done:
                break
            if not search_done:
                batch = cache_repo.backfill_asset_card_search_index_batch(limit=20)
            else:
                batch = cache_repo.backfill_asset_card_software_inventory_batch(limit=20)
            if not batch["processed"]:
                break
            if on_batch:
                on_batch()
            coverage = cache_repo.asset_card_search_index_coverage()
            indexed = min(
                coverage["indexed_cards"],
                coverage["software_inventory_indexed_cards"],
            )
            operations_repo.register_operation(
                operation_id,
                kind="asset_search_reindex",
                source_id=operation_id,
                status="running",
                stage="indexing",
                progress_percent=round(indexed * 100 / total),
                subject_type="asset_cards",
                subject_label="Индексы карточек активов",
                message=(
                    "Индексы: "
                    f"поля {coverage['indexed_cards']}/{coverage['total_cards']}, "
                    "ПО "
                    f"{coverage['software_inventory_indexed_cards']}/"
                    f"{coverage['software_inventory_total_cards']}."
                ),
                result=coverage,
            )
        final_status = (
            "completed"
            if coverage["indexed_cards"] >= coverage["total_cards"]
            and coverage["software_inventory_indexed_cards"]
            >= coverage["software_inventory_total_cards"]
            else "completed_with_errors"
        )
        operations_repo.register_operation(
            operation_id,
            kind="asset_search_reindex",
            source_id=operation_id,
            status=final_status,
            stage=final_status,
            progress_percent=100,
            subject_type="asset_cards",
            subject_label="Индексы карточек активов",
            message=(
                "Индексация завершена: "
                f"поля {coverage['indexed_cards']}/{coverage['total_cards']}, "
                "ПО "
                f"{coverage['software_inventory_indexed_cards']}/"
                f"{coverage['software_inventory_total_cards']}."
            ),
            result=coverage,
            finished_at=datetime.now(UTC).isoformat(timespec="seconds"),
        )
    except Exception as exc:
        log_exception("app", "asset_search.backfill.failed", operation_id=operation_id)
        try:
            operations_repo.register_operation(
                operation_id,
                kind="asset_search_reindex",
                source_id=operation_id,
                status="failed",
                stage="failed",
                subject_type="asset_cards",
                subject_label="Индекс полей карточек активов",
                message="Не удалось завершить индексацию карточек.",
                error={"message": str(exc)[:1000]},
                finished_at=datetime.now(UTC).isoformat(timespec="seconds"),
            )
        except Exception:
            pass
        if stop is not None:
            raise
