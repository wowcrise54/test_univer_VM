"""Periodic local repair of missing links and validation of existing ones."""

from collections import Counter
from concurrent.futures import Future
from threading import Event, Lock

from ..core.runtime import OperationRunner
from ..diagnostics import log_event, log_exception
from ..repositories.asset_cards.passport_links import repair_missing_links, review_existing_links


class PassportLinkRepairScheduler:
    def __init__(self, runner: OperationRunner, *, replace_existing: bool = False) -> None:
        self._runner = runner
        self._replace_existing = replace_existing
        self._stop = Event()
        self._lock = Lock()
        self._future: Future[None] | None = None

    def start(self) -> None:
        with self._lock:
            if self._future and not self._future.done():
                return
            self._stop.clear()
            self._future = self._runner.submit("passport-link-repair", self._loop)

    def stop(self) -> None:
        self._stop.set()

    def _review(self) -> None:
        cursor = 0
        totals: Counter[str] = Counter()
        while not self._stop.is_set():
            try:
                batch = review_existing_links(cursor, replace=self._replace_existing)
            except Exception:
                log_exception("passport-link", "review.failed", after_id=cursor)
                self._stop.wait(60)
                continue
            if batch is None:
                self._stop.wait(30)
                continue
            if batch["after_id"] == cursor:
                log_event("passport-link", "review.completed", apply=self._replace_existing, **totals)
                return
            cursor = batch["after_id"]
            totals.update({k: v for k, v in batch.items() if k != "after_id"})
            log_event("passport-link", "review.progress", after_id=cursor, **totals)
            self._stop.wait(0.1)

    def _loop(self) -> None:
        cursor = gaps = restored = 0
        while not self._stop.is_set():
            try:
                batch = repair_missing_links(cursor)
            except Exception:
                log_exception("passport-link", "repair.failed", after_id=cursor)
                self._stop.wait(60)
                continue
            if batch is None:
                self._stop.wait(30)
                continue
            cursor, checked, inserted = batch
            gaps += checked
            restored += inserted
            if checked:
                log_event("passport-link", "repair.progress", after_id=cursor, gaps=gaps, restored=restored)
                self._stop.wait(0.1)
            else:
                log_event("passport-link", "repair.completed", gaps=gaps, restored=restored)
                self._review()
                cursor = gaps = restored = 0
                self._stop.wait(3600)
