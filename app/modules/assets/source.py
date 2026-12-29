"""MP VM read adapter for one card, with application-owned shared metadata."""
from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from zlib import crc32

from ...mpvm.asset_metadata import (
    filter_windows_asset_metadata,
    is_object_ref,
    metadata_collection_name,
    metadata_collection_properties,
    metadata_properties_by_name,
)
from ...mpvm.client import MpVmClient
from ...mpvm.collection_limits import collection_total, valid_collection_response
from ...mpvm.collection_pages import CollectionPages
from ...mpvm.common import (
    as_dict,
    clean_text,
    extract_collection_items,
)
from ...mpvm_identity import binding
from .resources import AssetResources

if TYPE_CHECKING:
    from ...services.asset_card_builder import AssetCardRequestExecutor


def _same_node(item: dict[str, Any], node: dict[str, Any]) -> bool:
    # Python equality treats true, 1 and 1.0 as interchangeable.
    return json.dumps(item, sort_keys=True) == json.dumps(node, sort_keys=True)


def _same_shape(item: Any, sample: Any) -> bool:
    if type(item) is not type(sample) or isinstance(item, list):
        return False
    if not isinstance(item, dict):
        return True
    if item.keys() != sample.keys() or item.get("truncated") or item.get("hasMore"):
        return False
    if sample.get("truncated") or sample.get("hasMore"):
        return False
    if "hasItems" in item and not isinstance(item["hasItems"], bool):
        return False
    if "objectId" in item and (not is_object_ref(item) or item["type"] != sample["type"]):
        return False
    return all(_same_shape(value, sample[name]) for name, value in item.items())


@dataclass(slots=True)
class _PageChecks:
    sample: dict[str, Any]
    waiting: list[dict[str, Any]] = field(default_factory=list)
    remaining: int = 0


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
    inline: set[str] = field(default_factory=set)
    rejected_types: set[str] = field(default_factory=set)
    scheduled: set[str] = field(default_factory=set)
    fetched: dict[tuple[str, str, str], dict[str, Any]] = field(default_factory=dict)

    def _sample(self, key: str) -> bool:
        return crc32(f"{self.timeline_token}|{key}".encode()) % 100 < self.resources.verify_percent

    def _metadata(self, value: dict[str, Any]) -> dict[str, Any]:
        return filter_windows_asset_metadata(value) if self.windows_asset else value

    def metadata_for_types(self, asset_types: list[str]) -> None:
        ordered_types = list(dict.fromkeys(item for item in asset_types if item and item not in self.metadata_cache))
        owned: list[tuple[str, tuple[str, str], threading.Event]] = []
        waiting: list[tuple[str, tuple[str, str], threading.Event]] = []
        now = time.monotonic()
        namespace = f"{binding()}:{self.api_url}"
        with self.resources.lock:
            for asset_type in ordered_types:
                cache_key = (namespace, asset_type)
                cached = self.resources.cache.get(cache_key)
                if self.resources.ttl and cached and now - cached[0] <= self.resources.ttl:
                    self.metadata_cache[asset_type] = self._metadata(cached[1])
                    continue
                self.resources.cache.pop(cache_key, None)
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
            if error is not None or not isinstance(value, dict) or not value:
                self.warn(f"metadata {asset_type}: {error or 'invalid response'}")
            else:
                self.stats["metadata_requests"] += 1
            self.metadata_cache[asset_type] = self._metadata(metadata)
            with self.resources.lock:
                if error is None and metadata and self.resources.ttl:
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
            self.metadata_cache[asset_type] = self._metadata(cached[1]) if cached else {}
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

    def _completions(
        self, operations: list[tuple[str, Callable[..., Any]]],
    ) -> Iterator[tuple[int, Any, Exception | None]]:
        if self.request_executor:
            yield from self.request_executor.iter_labeled_settled(operations)
        else:
            for index, operation in enumerate(operations):
                value, error = self.run_operations([operation])[0]
                yield index, value, error

    def _node_result(self, spec: dict[str, Any], value: Any, error: Exception | None) -> None:
        key = f"{spec['type']}|{spec['id']}"
        if error is not None:
            self.warn(f"node {spec['path']} ({spec['type']}/{spec['id']}): {error}")
        elif isinstance(value, dict):
            self.node_cache[key] = value
            self.stats["node_requests"] += 1
            if (value.get("objectId") != spec["id"] or value.get("type") != spec["type"]
                    or not isinstance(value.get("data"), dict) or value.get("truncated") or value.get("hasMore")):
                self.warn(f"node {spec['path']}: incomplete or mismatched response")
        else:
            self.warn(f"node {spec['path']}: invalid response")

    def _checks(self, kind: str) -> dict[str, int]:
        return self.stats.setdefault("full_node_checks", {}).setdefault(
            kind, {"compared": 0, "different": 0, "reused": 0},
        )

    def compare_item(self, ref: dict[str, Any], node: dict[str, Any]) -> None:
        kind, item = ref["type"], ref["item"]
        checks = self._checks(kind)
        reused = f"{kind}|{ref['id']}" in self.inline
        if reused:
            if item is not node and not _same_node(item, node):
                checks["conflicts"] = checks.get("conflicts", 0) + 1
                self.warn(f"node {ref['path']}: conflicting full collection items")
            return
        checks["compared"] += 1
        if not _same_node(item, node):
            checks["different"] += 1
            data = as_dict(item.get("data"))
            for name, value in as_dict(node.get("data")).items():
                if name not in data:
                    checks["missing_properties"] = checks.get("missing_properties", 0) + 1
                if value != data.get(name) and is_object_ref(value):
                    checks["different_links"] = checks.get("different_links", 0) + 1
                if isinstance(value, dict) and "hasItems" in value and value != data.get(name):
                    checks["different_collections"] = checks.get("different_collections", 0) + 1
            if kind not in {"auto", "off"} and kind in self.resources.full_node_types and data:
                self.warn(f"node {ref['path']}: full collection item differs from node")

    def _covers_metadata(self, kind: str, data: dict[str, Any]) -> bool:
        self.metadata_for_types([kind])
        metadata = self.metadata_cache[kind]
        fields = set(metadata_properties_by_name(metadata))
        groups = {metadata_collection_name(prop) for prop in metadata_collection_properties(metadata)}
        return data.keys() == fields | groups and all(
            isinstance(as_dict(data[name]).get("hasItems"), bool) for name in groups
        )

    def fetch_ready(
        self, direct: list[dict[str, Any]], collections: list[dict[str, Any]], *, skip_empty: bool, max_depth: int,
        expand: Callable[[dict[str, Any], dict[str, Any]], tuple[list[dict[str, Any]], list[dict[str, Any]]]],
    ) -> None:
        operations: list[tuple[str, Callable[..., Any]]] = []
        tasks: list[tuple[dict[str, Any], CollectionPages | None]] = []
        probes: dict[int, _PageChecks] = {}
        allowed = self.resources.full_node_types
        automatic = allowed == {"auto"}

        def request_node(ref: dict[str, Any]) -> None:
            tasks.append((ref, None))
            operations.append(("tree_node", lambda remote: remote.get_asset_tree_node(
                self.token, ref["type"], ref["id"], self.timeline_token,
            )))

        def queue_node(ref: dict[str, Any], batch_checks: dict[str, _PageChecks] | None = None) -> None:
            kind = ref["type"]
            key = f"{kind}|{ref['id']}"
            if key in self.node_cache or key in self.scheduled:
                return
            self.scheduled.add(key)
            item = ref.get("item")
            if (batch_checks is not None and (automatic or (kind in allowed and kind not in {"auto", "off"}))
                    and kind not in self.rejected_types
                    and item and as_dict(item.get("data"))
                    and not item.get("truncated") and not item.get("hasMore")
                    and item.get("type") == kind and item.get("objectId") == ref["id"]):
                group = batch_checks.get(kind)
                if group is None:
                    group = batch_checks[kind] = _PageChecks(item)
                elif not self._sample(key):
                    group.waiting.append(ref)
                    return
                group.remaining += 1
                probes[len(tasks)] = group
            request_node(ref)

        def queue_page(spec: dict[str, Any], page: CollectionPages) -> None:
            tasks.append((spec, page))
            operations.append(("tree_collection", lambda remote: remote.get_asset_tree_collection(
                self.token, spec["parent_type"], spec["object_id"], spec["name"],
                self.timeline_token, full=True, limit=page.limit, offset=page.offset,
            )))

        def queue_collection(spec: dict[str, Any]) -> None:
            key = (spec["parent_type"], spec["object_id"], spec["name"])
            if not key[0] or not key[1]:
                return
            previous = self.fetched.get(key)
            if previous is not None:
                if previous is not spec and "truncated" in previous:
                    for field_name in ("items", "reported_count", "truncated"):
                        spec[field_name] = previous[field_name]
                return
            self.fetched[key] = spec
            spec["items"] = []
            if spec.get("has_items") is False:
                if skip_empty and not spec["conflict"] and not self._sample("|".join(key)):
                    spec.update(reported_count=0, truncated=False)
                    self.stats["empty_collections_skipped"] = self.stats.get("empty_collections_skipped", 0) + 1
                    return
                self.stats["empty_collections_checked"] = self.stats.get("empty_collections_checked", 0) + 1
            queue_page(spec, CollectionPages(self.limit_per_collection, self.maximum))

        def expand_ready(ref: dict[str, Any], node: dict[str, Any]) -> None:
            if self.request_executor and ref["depth"] < max_depth:
                children, groups = expand(node, ref)
                for child in children:
                    queue_node(child)
                for child_group in groups:
                    queue_collection(child_group)

        def check_probe(group: _PageChecks, ref: dict[str, Any], node: Any) -> None:
            # A page may finish its controls out of order. Never release candidates on a partial verdict.
            kind = ref["type"]
            if not isinstance(node, dict) or not _same_node(ref["item"], node):
                if automatic and kind not in self.rejected_types and self._checks(kind)["reused"]:
                    self.warn(f"node {ref['path']}: full collection item differs after reuse")
                self.rejected_types.add(kind)
            group.remaining -= 1
            if group.remaining or not group.waiting:
                return
            verified = kind not in self.rejected_types and (
                not automatic or self._covers_metadata(kind, group.sample["data"])
            )
            for candidate in group.waiting:
                item = candidate["item"]
                if not verified or not _same_shape(item, group.sample):
                    request_node(candidate)
                    continue
                key = f"{kind}|{candidate['id']}"
                self.inline.add(key)
                self.node_cache[key] = item
                self._checks(kind)["reused"] += 1
                expand_ready(candidate, item)

        for ref in direct:
            queue_node(ref)
        for spec in collections:
            queue_collection(spec)

        # One outstanding page per collection. A completed page immediately
        # makes its children and next offset eligible for the same worker pool.
        for index, response, error in self._completions(operations):
            spec, page = tasks[index]
            if page is None:
                self._node_result(spec, response, error)
                if index in probes:
                    check_probe(probes.pop(index), spec, response)
                if (error is None and isinstance(response, dict) and response.get("objectId") == spec["id"]
                        and response.get("type") == spec["type"] and isinstance(response.get("data"), dict)):
                    expand_ready(spec, response)
                continue
            if error is not None:
                page.error = str(error) or type(error).__name__
            elif not valid_collection_response(response):
                page.error = "invalid collection response"
            else:
                self.stats["collection_requests"] += 1
                batch = extract_collection_items(response)
                if page.accept(batch, collection_total(response)):
                    batch_checks: dict[str, _PageChecks] = {}
                    for pos, item in enumerate(batch, start=len(spec["items"])):
                        if is_object_ref(item):
                            kind, obj = clean_text(item["type"]), clean_text(item["objectId"])
                            if kind and obj:
                                queue_node({"type": kind, "id": obj, "item": item, "depth": spec["depth"],
                                            "path": f"{spec['path']}[{pos}]"}, batch_checks)
                    spec["items"].extend(batch)
                if page.done and isinstance(response, dict) and (response.get("hasMore") or response.get("truncated")):
                    page.error = "server reports incomplete collection"
                if page.done and not page.offset and spec.get("has_items") is True:
                    page.error = "empty collection marked as nonempty"
            if page.error:
                self.warn(f"collection {spec['path']} offset {page.offset}: {page.error}")
            elif not page.done:
                queue_page(spec, page)
                continue
            if spec.get("has_items") is False and page.offset:
                self.stats["empty_collection_mismatches"] = self.stats.get("empty_collection_mismatches", 0) + 1
                if skip_empty:
                    self.warn(f"collection {spec['path']}: nonempty despite hasItems=false")
            spec["reported_count"] = page.total
            spec["truncated"] = bool(page.error)
