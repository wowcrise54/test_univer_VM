from __future__ import annotations

import logging
import re
import threading
import time
from array import array
from collections.abc import Callable, Iterator
from concurrent.futures import FIRST_COMPLETED, Future, wait
from contextvars import copy_context
from datetime import UTC, datetime
from math import ceil
from queue import SimpleQueue
from typing import Any

from ..core.ports import provider
from ..diagnostics import log_event
from ..modules.assets.resources import AssetResources
from ..modules.assets.source import AssetTreeSource
from ..modules.assets.tree import traverse_tree
from ..mpvm.asset_metadata import (
    is_windows_asset_card_root,
)
from ..mpvm.client import MpVmClient
from ..mpvm.client_base import AuthConfig
from ..mpvm.collection_limits import collection_maximum
from ..mpvm.common import (
    clean_text,
    first_present,
)
from ..mpvm.endpoints import DOCKER_VULNERABILITY_PDQL
from ..mpvm.transport import LimitedSession
from ..mpvm_lanes import WorkloadExecutor as ThreadPoolExecutor
from .asset_vulnerability_snapshot import AssetCardBuildCancelled as AssetCardBuildCancelled
from .asset_vulnerability_snapshot import build_asset_vulnerability_snapshot as build_asset_vulnerability_snapshot

resources = provider(AssetResources, fallback=AssetResources)


class AssetCardRequestExecutor:
    def __init__(
        self,
        *,
        auth: AuthConfig,
        token: str,
        workers: int,
        cancel_event: threading.Event | None = None,
        on_progress: Callable[[int, int], None] | None = None,
    ) -> None:
        self.resources = resources()
        self.auth = auth
        self.token = token
        self.cancel_event = cancel_event or threading.Event()
        self.on_progress = on_progress
        self.worker_count = max(1, workers)
        self._executor = ThreadPoolExecutor(max_workers=self.worker_count, thread_name_prefix="asset-card-request")
        self._worker_state = threading.local()
        self._clients: list[MpVmClient] = []
        self._clients_lock = threading.Lock()
        self._progress_lock = threading.Lock()
        self._telemetry_lock = threading.Lock()
        self.discovered = 0
        self.completed = 0
        self.active = 0
        self.peak_active = 0
        self.queue_wait_ms = 0.0
        self.request_duration_ms: dict[str, float] = {}
        self.request_counts: dict[str, int] = {}

    def _client(self) -> MpVmClient:
        client = getattr(self._worker_state, "client", None)
        if client is None:
            client = (self.resources.client_factory or MpVmClient)(self.auth)
            if isinstance(client.session, LimitedSession):
                client.session.http_samples_us = array("Q")
            self._worker_state.client = client
            with self._clients_lock:
                self._clients.append(client)
        return client

    def _run(self, operation: Callable[..., Any], queued_at: float, label: str) -> Any:
        if self.cancel_event.is_set():
            raise AssetCardBuildCancelled("Asset card build was cancelled.")
        with self.resources.semaphore:
            if self.cancel_event.is_set():
                raise AssetCardBuildCancelled("Asset card build was cancelled.")
            with self._progress_lock:
                self.active += 1
                active = self.active
                self.peak_active = max(self.peak_active, active)
            started = time.perf_counter()
            queue_wait_ms = (started - queued_at) * 1000
            with self._telemetry_lock:
                self.queue_wait_ms += queue_wait_ms
            log_event(
                "asset-card-build",
                "request.worker.started",
                level=logging.DEBUG,
                worker=threading.current_thread().name,
                active_workers=active,
                worker_limit=self.worker_count,
            )
            try:
                return operation(self._client())
            finally:
                duration_ms = (time.perf_counter() - started) * 1000
                with self._telemetry_lock:
                    self.request_counts[label] = self.request_counts.get(label, 0) + 1
                    self.request_duration_ms[label] = self.request_duration_ms.get(label, 0.0) + duration_ms
                with self._progress_lock:
                    self.active = max(0, self.active - 1)
                    active = self.active
                log_event(
                    "asset-card-build",
                    "request.worker.completed",
                    level=logging.DEBUG,
                    worker=threading.current_thread().name,
                    active_workers=active,
                    worker_limit=self.worker_count,
                )

    def record_request_started(self) -> None:
        with self._progress_lock:
            self.discovered += 1
            discovered = self.discovered
            completed = self.completed
        if self.on_progress:
            self.on_progress(discovered, completed)

    def record_request_completed(self) -> None:
        with self._progress_lock:
            self.completed += 1
            discovered = self.discovered
            completed = self.completed
        if self.on_progress:
            self.on_progress(discovered, completed)

    def submit(
        self,
        operation: Callable[..., Any],
        *,
        count_progress: bool = True,
        label: str = "request",
    ) -> Future[Any]:
        if count_progress:
            self.record_request_started()
        context = copy_context()
        log_event(
            "asset-card-build",
            "request.scheduled",
            level=logging.DEBUG,
            discovered_requests=self.discovered,
            completed_requests=self.completed,
            queued_requests=max(0, self.discovered - self.completed - self.active),
            active_workers=self.active,
            worker_limit=self.worker_count,
        )
        future = self._executor.submit(context.run, self._run, operation, time.perf_counter(), label)

        def mark_completed(_future: Future[Any]) -> None:
            if count_progress:
                self.record_request_completed()

        future.add_done_callback(mark_completed)
        return future

    def call(self, operation: Callable[..., Any], *, label: str = "request") -> Any:
        return self.submit(operation, label=label).result()

    def map(self, operations: list[Callable[..., Any]]) -> list[Any]:
        settled = self.map_settled(operations)
        values: list[Any] = []
        for value, error in settled:
            if error is not None:
                raise error
            values.append(value)
        return values

    def map_settled(
        self,
        operations: list[Callable[..., Any]],
        *,
        count_progress: bool = True,
        label: str = "request",
    ) -> list[tuple[Any | None, Exception | None]]:
        return self.map_labeled_settled(
            [(label, operation) for operation in operations], count_progress=count_progress,
        )

    def map_labeled_settled(
        self,
        operations: list[tuple[str, Callable[..., Any]]],
        *,
        count_progress: bool = True,
    ) -> list[tuple[Any | None, Exception | None]]:
        results: list[tuple[Any | None, Exception | None]] = [(None, None)] * len(operations)
        for index, value, error in self.iter_labeled_settled(operations, count_progress=count_progress):
            results[index] = (value, error)
        return results

    def iter_labeled_settled(
        self,
        operations: list[tuple[str, Callable[..., Any]]],
        *,
        count_progress: bool = True,
    ) -> Iterator[tuple[int, Any, Exception | None]]:
        """Yield completions so the caller can append pages and children before refill."""
        if not operations:
            return
        if self.cancel_event.is_set():
            raise AssetCardBuildCancelled("Asset card build was cancelled.")

        completed: SimpleQueue[Future[Any]] = SimpleQueue()
        pending: dict[Future[Any], int] = {}

        def schedule(index: int) -> None:
            label, operation = operations[index]
            future = self.submit(operation, count_progress=count_progress, label=label)
            pending[future] = index
            future.add_done_callback(completed.put)

        next_index = min(self.worker_count, len(operations))
        for index in range(next_index):
            schedule(index)
        while pending:
            future = completed.get()
            index = pending.pop(future)
            try:
                value = future.result()
            except AssetCardBuildCancelled:
                raise
            except Exception as exc:
                yield index, None, exc
            else:
                yield index, value, None
            while next_index < len(operations) and len(pending) < self.worker_count:
                if self.cancel_event.is_set():
                    raise AssetCardBuildCancelled("Asset card build was cancelled.")
                schedule(next_index)
                next_index += 1

    def telemetry(self) -> dict[str, Any]:
        with self._progress_lock, self._telemetry_lock:
            http: dict[str, Any] = {
                "requests": 0, "retries": 0, "errors": 0, "rate_limited": 0, "permit_wait_us": 0, "http_us": 0,
                "timeouts": 0, "permit_timeouts": 0, "responses_429": 0,
            }
            samples: list[int] = []
            for client in self._clients:
                if isinstance(client.session, LimitedSession) and client.session.http_samples_us is not None:
                    samples.extend(client.session.http_samples_us)
                telemetry = getattr(client.session, "telemetry", None)
                snapshot = telemetry() if callable(telemetry) else {}
                for key in http:
                    http[key] += int(snapshot.get(key) or 0)
            if samples:
                samples.sort()
                http["timed_calls"] = len(samples)
                http["mean_ms"] = round(sum(samples) / len(samples) / 1000, 2)
                http["p95_ms"] = round(samples[ceil(0.95 * len(samples)) - 1] / 1000, 2)
            return {
                "peak_active_requests": self.peak_active,
                "queue_wait_ms": round(self.queue_wait_ms, 2),
                "request_counts": dict(sorted(self.request_counts.items())),
                "request_duration_ms": {
                    key: round(value, 2) for key, value in sorted(self.request_duration_ms.items())
                },
                "permit_wait_ms": round(http.pop("permit_wait_us") / 1000, 2),
                "http_duration_ms": round(http.pop("http_us") / 1000, 2),
                "http": http,
            }

    def close(self) -> None:
        self._executor.shutdown(wait=True, cancel_futures=False)
        for client in self._clients:
            client.session.close()




def build_asset_card(
    *,
    client: MpVmClient | None,
    token: str,
    asset_id: str,
    timeline_timestamp: int | None,
    limit_per_collection: int,
    max_items_per_collection: int,
    max_depth: int,
    docker_vulnerability_pdql: str = DOCKER_VULNERABILITY_PDQL,
    request_executor: AssetCardRequestExecutor | None = None,
    stage_callback: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    build_started = time.perf_counter()
    timestamp = timeline_timestamp or int(datetime.now(UTC).timestamp())
    log_event(
        "asset-card-build",
        "build.snapshot.started",
        asset_id=asset_id,
        timeline_timestamp=timestamp,
        limit_per_collection=limit_per_collection,
        max_items_per_collection=max_items_per_collection,
        max_depth=max_depth,
    )

    def remote_call(operation: Callable[..., Any], *, label: str = "request") -> Any:
        if request_executor:
            return request_executor.call(operation, label=label)
        if client is None:
            raise RuntimeError("A direct MP VM client is required for synchronous asset card builds.")
        return operation(client)

    api_url = request_executor.auth.api_url if request_executor else client.auth.api_url if client else ""

    if stage_callback:
        stage_callback("timeline")
    timeline_token = remote_call(
        lambda remote: remote.create_asset_timeline_token(token, asset_id, timestamp),
        label="timeline",
    )
    if stage_callback:
        stage_callback("root")
    root = remote_call(lambda remote: remote.get_asset_tree_root(token, timeline_token), label="tree_root")
    root_asset_id = str(first_present(root.get("objectId"), asset_id))
    maximum = collection_maximum(max_items_per_collection)
    windows_asset = is_windows_asset_card_root(root)

    nodes: list[dict[str, Any]] = []
    collections: list[dict[str, Any]] = []
    table_rows: list[dict[str, Any]] = []
    stats: dict[str, Any] = {
        "metadata_requests": 0,
        "node_requests": 0,
        "collection_requests": 0,
        "vulnerability_header_requests": 0,
        "vulnerability_group_requests": 0,
        "vulnerability_collection_requests": 0,
        "nodes": 0,
        "collections": 0,
        "table_rows": 0,
        "warnings": [],
    }

    def warn(message: str) -> None:
        stats["warnings"].append(message)
        lowered = message.casefold()
        if "connection pool" in lowered:
            warning_code = "mpvm_connection_pool_exhausted"
        elif "timed out" in lowered or "timeout" in lowered:
            warning_code = "mpvm_request_timeout"
        elif "http 4" in lowered or "http 5" in lowered:
            warning_code = "mpvm_http_error"
        elif "certificate_verify_failed" in lowered or "ssl" in lowered:
            warning_code = "mpvm_tls_error"
        else:
            warning_code = "asset_card_collection_warning"
        endpoint_match = re.search(r"(?:GET|POST|PUT|DELETE|PATCH)\s+(\/api\/[^\s:]+)", message)
        log_event(
            "asset-card-build",
            "build.warning",
            level=logging.WARNING,
            warning=message,
            warning_code=warning_code,
            endpoint=endpoint_match.group(1) if endpoint_match else None,
        )

    source = AssetTreeSource(
        request_executor.resources if request_executor else resources(), client, request_executor,
        token, api_url, timeline_token, windows_asset, limit_per_collection, maximum, stats, warn,
    )
    vulnerability_args = {
        "client": client,
        "token": token,
        "timeline_token": timeline_token,
        "limit_per_collection": min(limit_per_collection, 1000),
        "max_items_per_collection": max_items_per_collection,
        "stats": stats,
        "request_executor": request_executor,
        "asset_id": root_asset_id,
        "asset_type": clean_text(root.get("type")),
        "docker_vulnerability_pdql": docker_vulnerability_pdql,
    }
    phase_duration_ms = {"preparation": round((time.perf_counter() - build_started) * 1000, 2)}

    def timed_tree() -> None:
        started = time.perf_counter()
        try:
            traverse_tree(source, root, root_asset_id, max_depth, nodes, collections, table_rows)
        finally:
            phase_duration_ms["tree"] = round((time.perf_counter() - started) * 1000, 2)

    def timed_vulnerabilities() -> dict[str, Any]:
        started = time.perf_counter()
        try:
            return build_asset_vulnerability_snapshot(**vulnerability_args)
        finally:
            phase_duration_ms["vulnerabilities"] = round((time.perf_counter() - started) * 1000, 2)

    if stage_callback:
        stage_callback("tree_and_vulnerabilities")
    if request_executor:
        with ThreadPoolExecutor(max_workers=2, thread_name_prefix="asset-card-coordinator") as coordinators:
            tree_future: Future[Any] = coordinators.submit(timed_tree)
            vulnerability_future: Future[Any] = coordinators.submit(timed_vulnerabilities)
            first_done, _ = wait((tree_future, vulnerability_future), return_when=FIRST_COMPLETED)
            if vulnerability_future in first_done and tree_future not in first_done:
                vulnerabilities = vulnerability_future.result()
                if stage_callback:
                    stage_callback("vulnerabilities_ready")
                tree_future.result()
            else:
                tree_future.result()
                if stage_callback:
                    stage_callback("tree_ready")
                vulnerabilities = vulnerability_future.result()
    else:
        timed_tree()
        vulnerabilities = timed_vulnerabilities()
    stats["table_rows"] = len(table_rows)
    stats["elapsed_ms"] = round((time.perf_counter() - build_started) * 1000)
    stats["network_requests"] = sum(
        int(stats.get(key) or 0)
        for key in (
            "metadata_requests",
            "node_requests",
            "collection_requests",
            "vulnerability_header_requests",
            "vulnerability_group_requests",
            "vulnerability_collection_requests",
        )
    ) + 2
    stats["stage_duration_ms"] = dict(sorted(phase_duration_ms.items()))
    if request_executor:
        stats.update(request_executor.telemetry())
    if root_asset_id != asset_id or not root.get("objectId") or not root.get("type") or not isinstance(root.get("data"), dict):
        warn("Missing or mismatched asset root")
    if (stats.get("http") or {}).get("errors"):
        warn("HTTP errors occurred during asset collection")
    stats["warnings"].sort()
    stats["complete"] = not stats["warnings"]
    stats["remote_asset_id"] = asset_id
    if stage_callback:
        stage_callback("assembling")

    result = {
        "asset_id": root_asset_id,
        "requested_asset_id": asset_id,
        "display_name": root.get("displayName"),
        "asset_type": root.get("type"),
        "vulnerability_level": root.get("vulnerabilityLevel"),
        "timeline_timestamp": timestamp,
        "timeline_token": timeline_token,
        "root": root,
        "metadata": source.metadata_cache,
        "nodes": nodes,
        "collections": collections,
        "table_rows": table_rows,
        "vulnerabilities": vulnerabilities,
        "stats": stats,
    }
    log_event(
        "asset-card-build",
        "build.snapshot.completed",
        duration_ms=stats["elapsed_ms"],
        stats=stats,
    )
    return result
