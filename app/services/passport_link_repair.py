"""Periodic local repair of missing links and validation of existing ones."""

from collections import Counter
from concurrent.futures import Future
from threading import Event, Lock

from ..core.runtime import OperationRunner
from ..diagnostics import log_event, log_exception
from ..repositories.asset_cards import link_progress
from ..repositories.asset_cards.passport_links import repair_missing_links, review_existing_links


class PassportLinkRepairScheduler:
    def __init__(self, runner: OperationRunner, *, replace_existing: bool = False, pause: float = 1.0) -> None:
        self._runner = runner
        self._replace_existing = replace_existing
        self._pause = max(0.1, pause)
        self._version = 0
        self._review_cursor = 0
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
        cursor = self._review_cursor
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
                self._version = link_progress.save(self._version, "repair", 0, 3600)
                log_event("passport-link", "review.completed", apply=self._replace_existing, **totals)
                return
            cursor = batch["after_id"]
            self._version = link_progress.save(self._version, "review", cursor, self._pause)
            totals.update({k: v for k, v in batch.items() if k != "after_id"})
            log_event("passport-link", "review.progress", after_id=cursor, **totals)
            self._stop.wait(self._pause)

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                phase, cursor, self._version, delay = link_progress.load()
                if delay > 0 and self._stop.wait(delay):
                    return
                if phase == "repair":
                    self._repair(cursor)
                    cursor = 0
                if self._stop.is_set():
                    return
                self._review_cursor = cursor
                self._review()
                self._stop.wait(3600)
            except link_progress.ConcurrentProgress:
                # A peer already committed this page. Reload its cursor.
                self._stop.wait(self._pause)
            except Exception:
                log_exception("passport-link", "checkpoint.failed")
                self._stop.wait(60)

    def _repair(self, cursor: int) -> None:
        gaps = restored = 0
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
                self._version = link_progress.save(self._version, "repair", cursor, self._pause)
                log_event("passport-link", "repair.progress", after_id=cursor, gaps=gaps, restored=restored)
                self._stop.wait(self._pause)
            else:
                log_event("passport-link", "repair.completed", gaps=gaps, restored=restored)
                self._version = link_progress.save(self._version, "review", 0, 0)
                return
