"""MP VM read adapter for one card, with application-owned shared metadata."""
from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from ...mpvm.asset_metadata import (
    filter_windows_asset_metadata,
)
from ...mpvm.client import MpVmClient
from ...mpvm.collection_limits import collection_total, valid_collection_response
from ...mpvm.collection_pages import CollectionPages
from ...mpvm.common import (
    extract_collection_items,
)
from ...mpvm_identity import binding
from .resources import AssetResources

if TYPE_CHECKING:
    from ...services.asset_card_builder import AssetCardRequestExecutor


@dataclass(slots=True)
class AssetTreeSource:
    resources: AssetResources
    client: MpVmClient | None
    request_executor: AssetCardRequestExecutor | None
    token: str
    api_url: str
    timeline_token: str
    windows_asset: bool
    limit_per_collection: int
    maximum: int | None
    stats: dict[str, Any]
    warn: Callable[[str], None]
    metadata_cache: dict[str, dict[str, Any]] = field(default_factory=dict)
    node_cache: dict[str, dict[str, Any]] = field(default_factory=dict)

    def metadata_for_types(self, asset_types: list[str]) -> None:
        ordered_types = list(dict.fromkeys(item for item in asset_types if item and item not in self.metadata_cache))
        owned: list[tuple[str, tuple[str, str], threading.Event]] = []
        waiting: list[tuple[str, tuple[str, str], threading.Event]] = []
        now = time.monotonic()
        with self.resources.lock:
            for asset_type in ordered_types:
                cache_key = (f"{binding()}:{self.api_url}", asset_type)
                cached = self.resources.cache.get(cache_key)
                if self.resources.ttl and cached and now - cached[0] <= self.resources.ttl:
                    self.metadata_cache[asset_type] = cached[1]
                    continue
                event = self.resources.inflight.get(cache_key)
                if event is None:
                    event = threading.Event()
                    self.resources.inflight[cache_key] = event
                    owned.append((asset_type, cache_key, event))
                else:
                    waiting.append((asset_type, cache_key, event))

        operations = [
            (
                "metadata",
                lambda remote, asset_type=asset_type: remote.get_asset_metadata(self.token, asset_type),
            )
            for asset_type, _cache_key, _event in owned
        ]
        try:
            if self.request_executor and operations:
                settled = self.request_executor.map_labeled_settled(operations)
            else:
                settled = []
                for _label, operation in operations:
                    try:
                        if self.client is None:
                            raise RuntimeError("A direct MP VM client is required for metadata loading.")
                        settled.append((operation(self.client), None))
                    except Exception as exc:
                        settled.append((None, exc))
        except BaseException:
            with self.resources.lock:
                for _asset_type, cache_key, event in owned:
                    self.resources.inflight.pop(cache_key, None)
                    event.set()
            raise

        for (asset_type, cache_key, event), (value, error) in zip(owned, settled, strict=False):
            metadata = value if isinstance(value, dict) else {}
            if self.windows_asset:
                metadata = filter_windows_asset_metadata(metadata)
            if error is not None or not isinstance(value, dict) or not value:
                self.warn(f"metadata {asset_type}: {error or 'invalid response'}")
            else:
                self.stats["metadata_requests"] += 1
            self.metadata_cache[asset_type] = metadata
            with self.resources.lock:
                if metadata and self.resources.ttl:
                    self.resources.cache[cache_key] = (time.monotonic(), metadata)
                    if len(self.resources.cache) > 128:
                        oldest_key = min(self.resources.cache, key=lambda key: self.resources.cache[key][0])
                        self.resources.cache.pop(oldest_key, None)
                self.resources.inflight.pop(cache_key, None)
                event.set()

        for asset_type, cache_key, event in waiting:
            event.wait()
            with self.resources.lock:
                cached = self.resources.cache.get(cache_key)
            self.metadata_cache[asset_type] = cached[1] if cached else {}
            if not cached:
                self.warn(f"metadata {asset_type}: unavailable after concurrent load")

    def run_operations(
        self,
        operations: list[tuple[str, Callable[..., Any]]],
    ) -> list[tuple[Any | None, Exception | None]]:
        if self.request_executor:
            return self.request_executor.map_labeled_settled(operations)
        settled: list[tuple[Any | None, Exception | None]] = []
        for _label, operation in operations:
            try:
                if self.client is None:
                    raise RuntimeError("A direct MP VM client is required for asset tree loading.")
                settled.append((operation(self.client), None))
            except Exception as exc:
                settled.append((None, exc))
        return settled

    def fetch_node_specs(self, specs: list[dict[str, Any]]) -> None:
        unique: list[dict[str, Any]] = []
        scheduled: set[str] = set()
        for spec in specs:
            key = f"{spec['type']}|{spec['id']}"
            if key in self.node_cache or key in scheduled:
                continue
            scheduled.add(key)
            unique.append(spec)
        operations = [
            (
                "tree_node",
                lambda remote, spec=spec: remote.get_asset_tree_node(
                    self.token, spec["type"], spec["id"], self.timeline_token
                ),
            )
            for spec in unique
        ]
        for spec, (value, error) in zip(unique, self.run_operations(operations), strict=False):
            key = f"{spec['type']}|{spec['id']}"
            if error is not None:
                self.warn(f"node {spec['path']} ({spec['type']}/{spec['id']}): {error}")
                continue
            if isinstance(value, dict):
                self.node_cache[key] = value
                self.stats["node_requests"] += 1
                if value.get("objectId") != spec["id"] or not isinstance(value.get("data"), dict):
                    self.warn(f"node {spec['path']}: incomplete or mismatched response")
            else:
                self.warn(f"node {spec['path']}: invalid response")

    def fetch_collection_specs(self, specs: list[dict[str, Any]]) -> None:
        pending = []
        for spec in specs:
            spec["items"] = []
            pending.append((spec, CollectionPages(self.limit_per_collection, self.maximum)))

        # One outstanding page per collection. Independent collections still
        # share the bounded executor, without guessing offsets of later pages.
        while pending:
            operations = [
                (
                    "tree_collection",
                    lambda remote, spec=spec, page=page: remote.get_asset_tree_collection(
                        self.token, spec["parent_type"], spec["object_id"], spec["name"],
                        self.timeline_token, full=True, limit=page.limit, offset=page.offset,
                    ),
                )
                for spec, page in pending
            ]
            current, pending = pending, []
            for (spec, page), (response, error) in zip(current, self.run_operations(operations), strict=True):
                if error is not None:
                    page.error = str(error) or type(error).__name__
                elif not valid_collection_response(response):
                    page.error = "invalid collection response"
                else:
                    self.stats["collection_requests"] += 1
                    batch = extract_collection_items(response)
                    if page.accept(batch, collection_total(response)):
                        spec["items"].extend(batch)
                    if page.done and isinstance(response, dict) and (response.get("hasMore") or response.get("truncated")):
                        page.error = "server reports incomplete collection"
                    if page.done and not page.offset and spec.get("has_items"):
                        page.error = "empty collection marked as nonempty"
                if page.error:
                    self.warn(f"collection {spec['path']} offset {page.offset}: {page.error}")
                elif not page.done:
                    pending.append((spec, page))
                    continue
                spec["reported_count"] = page.total
                spec["truncated"] = bool(page.error)
