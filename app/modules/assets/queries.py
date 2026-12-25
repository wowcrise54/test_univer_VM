from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ...contracts import AssetCardFieldQueryRequest
from ...core.ports import ApiAssetQueryPorts
from ...domain.errors import ServiceError


@dataclass(frozen=True, slots=True)
class QueryAssets:
    deps: ApiAssetQueryPorts

    def asset_card_query(self, payload: AssetCardFieldQueryRequest) -> dict[str, Any]:
        deps = self.deps
        deps.start_asset_search_backfill()
        try:
            return deps.CONTAINER.services.asset_query.query(
                payload.query,
                sort_by=payload.sort_by,
                sort_dir=payload.sort_dir,
                limit=payload.limit,
                offset=payload.offset,
            )
        except ValueError as exc:
            raise ServiceError(
                status_code=422,
                detail={"code": "INVALID_ASSET_QUERY", "message": str(exc), "component": "asset_cards"},
            ) from exc
