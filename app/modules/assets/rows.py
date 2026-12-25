"""Flatten the evidence tree without performing remote reads."""
from dataclasses import dataclass
from typing import Any

from ...mpvm.asset_metadata import asset_value_to_text, is_hidden_asset_technical_field, labelize_asset_key
from ...mpvm.common import as_dict


@dataclass(slots=True)
class CardRows:
    rows: list[dict[str, Any]]

    def add_table_row(
        self,
        *,
        path: str,
        name: str,
        title: str | None,
        value: Any,
        value_type: str | None = None,
        kind: str | None = None,
        parent_type: str | None = None,
        parent_object_id: str | None = None,
    ) -> None:
        self.rows.append(
            {
                "path": path,
                "name": name,
                "title": title or name,
                "type": value_type,
                "kind": kind,
                "value": asset_value_to_text(value),
                "parent_type": parent_type,
                "parent_object_id": parent_object_id,
            }
        )

    def add_value_rows(
        self,
        *,
        path: str,
        name: str,
        title: str | None,
        value: Any,
        value_type: str | None = None,
        kind: str | None = None,
        parent_type: str | None = None,
        parent_object_id: str | None = None,
    ) -> None:
        self.add_table_row(
            path=path,
            name=name,
            title=title,
            value=value,
            value_type=value_type,
            kind=kind,
            parent_type=parent_type,
            parent_object_id=parent_object_id,
        )
        self.add_embedded_value_rows(
            value=value,
            path=path,
            name=name,
            title=title or name,
            parent_type=parent_type,
            parent_object_id=parent_object_id,
        )

    def add_embedded_value_rows(
        self,
        *,
        value: Any,
        path: str,
        name: str,
        title: str,
        parent_type: str | None,
        parent_object_id: str | None,
        depth: int = 1,
    ) -> None:
        if depth > 4 or value is None:
            return
        if isinstance(value, list):
            for index, item in enumerate(value):
                child_path = f"{path}[{index}]"
                child_name = f"{name}[{index}]"
                child_title = f"{title} {index + 1}"
                self.add_table_row(
                    path=child_path,
                    name=child_name,
                    title=child_title,
                    value=item,
                    kind="item",
                    parent_type=parent_type,
                    parent_object_id=parent_object_id,
                )
                self.add_embedded_value_rows(
                    value=item,
                    path=child_path,
                    name=child_name,
                    title=child_title,
                    parent_type=parent_type,
                    parent_object_id=parent_object_id,
                    depth=depth + 1,
                )
            return
        if not isinstance(value, dict) or "hasItems" in value:
            return

        nested_data = value.get("data")
        nested: dict[str, Any] = nested_data if isinstance(nested_data, dict) else value
        for key, item in nested.items():
            if is_hidden_asset_technical_field(key):
                continue
            child_path = f"{path}.{key}"
            child_name = f"{name}.{key}"
            child_title = labelize_asset_key(key)
            self.add_table_row(
                path=child_path,
                name=child_name,
                title=child_title,
                value=item,
                parent_type=parent_type,
                parent_object_id=parent_object_id,
            )
            self.add_embedded_value_rows(
                value=item,
                path=child_path,
                name=child_name,
                title=child_title,
                parent_type=parent_type,
                parent_object_id=parent_object_id,
                depth=depth + 1,
            )

    def add_embedded_data_rows(self, item: dict[str, Any], path: str, parent_type: str, parent_object_id: str) -> None:
        data = as_dict(item.get("data"))
        for key, embedded_value in data.items():
            if is_hidden_asset_technical_field(key):
                continue
            self.add_value_rows(
                path=f"{path}.{key}",
                name=key,
                title=labelize_asset_key(key),
                value=embedded_value,
                value_type=None,
                kind=None,
                parent_type=parent_type,
                parent_object_id=parent_object_id,
            )
