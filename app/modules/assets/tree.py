"""Breadth-first traversal and ordering. The source owns pagination and caching."""
from __future__ import annotations

from typing import Any

from ...mpvm.asset_metadata import (
    is_excluded_windows_asset_card_branch,
    is_linux_asset_card_root,
    is_object_ref,
    metadata_collection_name,
    metadata_collection_properties,
    metadata_data_has_property,
    metadata_properties_by_name,
    metadata_property_for_name,
    should_fetch_collection,
)
from ...mpvm.common import (
    clean_text,
    first_present,
)
from .rows import CardRows
from .source import AssetTreeSource


def traverse_tree(
    source: AssetTreeSource, root: dict[str, Any], root_asset_id: str, max_depth: int,
    nodes: list[dict[str, Any]], collections: list[dict[str, Any]], table_rows: list[dict[str, Any]],
) -> None:
    seen_nodes: set[str] = set()
    seen_collections: set[str] = set()
    node_cache, metadata_cache = source.node_cache, source.metadata_cache
    stats, warn = source.stats, source.warn
    windows_asset = source.windows_asset
    mode = source.resources.empty_collections
    skip_empty = mode == "all" or (mode == "linux" and not windows_asset and is_linux_asset_card_root(root))
    properties_by_type: dict[str, dict[str, dict[str, Any]]] = {}
    collections_by_type: dict[str, list[dict[str, Any]]] = {}
    metadata_for_types = source.metadata_for_types
    rows = CardRows(table_rows)
    add_table_row = rows.add_table_row
    add_embedded_data_rows = rows.add_embedded_data_rows
    prepared: dict[tuple[str, str, str, int], tuple[list[dict[str, Any]], list[dict[str, Any]], CardRows]] = {}

    def expand(node: dict[str, Any], entry: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        key = (entry["type"], entry["id"], entry["path"], entry["depth"])
        if key in prepared:
            return prepared[key][:2]
        direct_refs: list[dict[str, Any]] = []
        collection_specs: list[dict[str, Any]] = []
        staged = CardRows([])
        add_table_row = staged.add_table_row
        add_value_rows = staged.add_value_rows
        node_type = entry["type"]
        object_id = entry["id"]
        depth = int(entry["depth"])
        path = entry["path"]
        if node_type and node_type not in metadata_cache:
            metadata_for_types([node_type])
        metadata = metadata_cache.get(node_type) or {}
        if node_type not in properties_by_type:
            properties_by_type[node_type] = metadata_properties_by_name(metadata)
            collections_by_type[node_type] = metadata_collection_properties(metadata)
        properties = properties_by_type[node_type]
        data = node.get("data")
        if not isinstance(data, dict):
            data = {}
        for name, value in data.items():
            prop = metadata_property_for_name(properties, name)
            title = clean_text(first_present(prop.get("title"), name))
            value_type = clean_text(
                first_present(prop.get("type"), value.get("type") if isinstance(value, dict) else None)
            )
            kind = clean_text(prop.get("kind"))
            current_path = f"{path}.{name}"
            if windows_asset and is_excluded_windows_asset_card_branch(
                name, prop.get("collectionName"), prop.get("collection_name"), title,
            ):
                continue
            if should_fetch_collection(prop, value):
                add_table_row(
                    path=current_path, name=name, title=title, value=value,
                    value_type=value_type, kind=kind or "collection",
                    parent_type=node_type, parent_object_id=object_id,
                )
                if depth >= max_depth:
                    warn(f"max depth reached before collection {current_path}")
                else:
                    collection_specs.append(
                        {
                            "parent_type": node_type,
                            "object_id": object_id or root_asset_id,
                            "name": metadata_collection_name(prop, name),
                            "has_items": value.get("hasItems") if isinstance(value, dict) else None,
                            "conflict": isinstance(value, dict) and any(value.get(k) for k in (
                                "count", "total", "totalCount", "totalItems", "items", "data", "hasMore", "truncated",
                            )),
                            "prop": prop,
                            "path": current_path,
                            "depth": depth + 1,
                        }
                    )
                continue
            if is_object_ref(value):
                add_table_row(
                    path=current_path, name=name, title=title, value=value,
                    value_type=value_type, kind=kind or "node",
                    parent_type=node_type, parent_object_id=object_id,
                )
                if depth >= max_depth:
                    warn(f"max depth reached before node {current_path}")
                else:
                    child_type = clean_text(value.get("type"))
                    child_id = clean_text(value.get("objectId"))
                    if child_type and child_id:
                        direct_refs.append(
                            {"type": child_type, "id": child_id, "path": current_path,
                             "depth": depth + 1, "title": title}
                        )
                continue
            add_value_rows(
                path=current_path, name=name, title=title, value=value,
                value_type=value_type, kind=kind,
                parent_type=node_type, parent_object_id=object_id,
            )

        for prop in collections_by_type[node_type]:
            name = metadata_collection_name(prop)
            if not name or metadata_data_has_property(data, name):
                continue
            current_path = f"{path}.{name}"
            if windows_asset and is_excluded_windows_asset_card_branch(
                name, prop.get("collectionName"), prop.get("collection_name"), prop.get("title"),
            ):
                continue
            if depth >= max_depth:
                warn(f"max depth reached before collection {current_path}")
            else:
                collection_specs.append(
                    {"parent_type": node_type, "object_id": object_id or root_asset_id,
                     "name": name, "prop": prop, "path": current_path, "depth": depth + 1}
                )
        # An alias may also appear as a metadata-only collection or disagree about emptiness.
        by_name: dict[str, dict[str, Any]] = {}
        for spec in sorted(collection_specs, key=lambda group: group["path"]):
            first = by_name.setdefault(spec["name"], spec)
            if first is not spec:
                first["conflict"] = True
                if spec.get("has_items") is True:
                    first["has_items"] = True
        collection_specs = list(by_name.values())
        prepared[key] = (direct_refs, collection_specs, staged)
        return direct_refs, collection_specs

    pending_nodes: list[dict[str, Any]] = [
        {"node": root, "path": "asset", "depth": 0, "title": root.get("displayName")}
    ]
    while pending_nodes:
        current_nodes: list[dict[str, Any]] = []
        for entry in sorted(pending_nodes, key=lambda item: item["path"]):
            node = entry["node"]
            node_type = clean_text(first_present(node.get("type"), ""))
            object_id = clean_text(first_present(node.get("objectId"), ""))
            key = f"{node_type}|{object_id}"
            if object_id and key in seen_nodes:
                continue
            if object_id:
                seen_nodes.add(key)
                node_cache[key] = node
            entry["type"] = node_type
            entry["id"] = object_id
            current_nodes.append(entry)
            if entry["path"] != "asset":
                nodes.append(
                    {
                        "path": entry["path"],
                        "title": entry.get("title") or node.get("displayName") or entry["path"],
                        "display_name": node.get("displayName"),
                        "object_id": object_id,
                        "type": node_type,
                        "vulnerability_level": node.get("vulnerabilityLevel"),
                        "data": node.get("data") if isinstance(node.get("data"), dict) else {},
                    }
                )
                stats["nodes"] += 1
        if not current_nodes:
            break

        metadata_for_types([entry["type"] for entry in current_nodes])
        collection_specs: list[dict[str, Any]] = []
        direct_refs: list[dict[str, Any]] = []
        for entry in current_nodes:
            expand(entry["node"], entry)
            direct, groups, staged = prepared.pop((entry["type"], entry["id"], entry["path"], entry["depth"]))
            table_rows.extend(staged.rows)
            direct_refs.extend(direct)
            collection_specs.extend(groups)

        unique_collections: list[dict[str, Any]] = []
        for spec in sorted(collection_specs, key=lambda item: item["path"]):
            key = f"{spec['parent_type']}|{spec['object_id']}|{spec['name']}"
            if not spec["parent_type"] or not spec["object_id"]:
                warn(f"collection {spec['path']}: parent type or object id is empty")
            elif key not in seen_collections:
                seen_collections.add(key)
                unique_collections.append(spec)

        source.fetch_ready(direct_refs, unique_collections, skip_empty=skip_empty, expand=expand, max_depth=max_depth)
        child_refs = list(direct_refs)
        for spec in unique_collections:
            items = spec.get("items") or []
            prop = spec["prop"]
            collection_doc: dict[str, Any] = {
                "path": spec["path"], "name": spec["name"],
                "title": clean_text(first_present(prop.get("title"), spec["name"])),
                "type": prop.get("type"), "kind": prop.get("kind"),
                "parent_type": spec["parent_type"], "parent_object_id": spec["object_id"],
                "count": spec.get("reported_count") if spec.get("reported_count") is not None else len(items),
                "fetched_count": len(items), "truncated": bool(spec.get("truncated")), "items": [],
            }
            collections.append(collection_doc)
            stats["collections"] += 1
            for index, item in enumerate(items):
                item_path = f"{spec['path']}[{index}]"
                if not isinstance(item, dict):
                    collection_doc["items"].append({"path": item_path, "value": item})
                    add_table_row(
                        path=item_path, name=spec["name"], title=collection_doc["title"], value=item,
                        value_type=prop.get("type"), kind=prop.get("kind"),
                        parent_type=spec["parent_type"], parent_object_id=spec["object_id"],
                    )
                    continue
                item_doc = {
                    "path": item_path, "display_name": item.get("displayName"),
                    "object_id": item.get("objectId"), "type": item.get("type"),
                    "vulnerability_level": item.get("vulnerabilityLevel"),
                    "data": item.get("data") if isinstance(item.get("data"), dict) else {},
                }
                collection_doc["items"].append(item_doc)
                add_table_row(
                    path=item_path, name=spec["name"], title=collection_doc["title"], value=item,
                    value_type=item.get("type") or prop.get("type"), kind=prop.get("kind"),
                    parent_type=spec["parent_type"], parent_object_id=spec["object_id"],
                )
                if int(spec["depth"]) <= max_depth and is_object_ref(item):
                    child_type = clean_text(item.get("type"))
                    child_id = clean_text(item.get("objectId"))
                    if child_type and child_id:
                        child_refs.append(
                            {"type": child_type, "id": child_id, "path": item_path,
                             "depth": spec["depth"], "title": item_doc.get("display_name"),
                             "item": item, "item_doc": item_doc,
                             "parent_type": spec["parent_type"], "parent_object_id": spec["object_id"]}
                        )
                        continue
                if int(spec["depth"]) > max_depth:
                    warn(f"max depth reached inside collection {item_path}")
                add_embedded_data_rows(item, item_path, spec["parent_type"], spec["object_id"])

        pending_nodes = []
        for ref in sorted(child_refs, key=lambda item: item["path"]):
            child = node_cache.get(f"{ref['type']}|{ref['id']}")
            if child:
                if ref.get("item_doc") is not None:
                    source.compare_item(ref, child)
                    ref["item_doc"]["node"] = child
                pending_nodes.append(
                    {"node": child, "path": ref["path"], "depth": ref["depth"], "title": ref.get("title")}
                )
            elif ref.get("item") is not None:
                add_embedded_data_rows(
                    ref["item"], ref["path"], ref["parent_type"], ref["parent_object_id"]
                )

    nodes.sort(key=lambda item: item.get("path") or "")
    collections.sort(key=lambda item: item.get("path") or "")
    table_rows.sort(key=lambda item: item.get("path") or "")
