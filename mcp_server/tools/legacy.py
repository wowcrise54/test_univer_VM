from __future__ import annotations

from typing import Annotated, Any, Literal

from pydantic import Field

from ..client import gather_reads
from ..shaping import render
from .common import Limit, Offset, Severity


def register(read_only_tool: Any, client: Any, cap: int) -> None:
    async def read_data(path: str, **params: Any) -> dict[str, Any]:
        data = await client.get(path, **params)
        # Several list endpoints omit the requested page bounds.
        if "offset" in params and "rows" in data:
            return {"offset": params["offset"], "limit": params["limit"], **data}
        return data

    @read_only_tool
    async def list_remediation_cases(
        q: Annotated[str | None, Field(max_length=500, description="Text filter.")] = None,
        status: Annotated[
            Literal["open", "in_progress", "risk_accepted", "false_positive", "resolved"] | None,
            Field(description="Case status."),
        ] = None,
        severity: Annotated[Severity | None, Field(description="Severity filter.")] = None,
        assignee: Annotated[str | None, Field(max_length=200, description="Assignee user name.")] = None,
        overdue: Annotated[bool, Field(description="Only cases past their SLA due date.")] = False,
        limit: Limit = 25,
        offset: Offset = 0,
    ) -> str:
        """List remediation cases (tracking of fixes: status, assignee, SLA). Read-only."""
        return render(
            await read_data(
                "/api/remediation/cases",
                q=q,
                status=status,
                severity=severity,
                assignee=assignee,
                overdue=overdue,
                limit=limit,
                offset=offset,
            ),
            cap,
        )

    async def paired_read(
        summary_path: str, key: str, path: str, *, include_summary: bool = True, summary_only: bool = False, **params: Any,
    ) -> str:
        if summary_only:
            return render({"summary": await client.get(summary_path)}, cap)
        if not include_summary:
            return render({key: await read_data(path, **params)}, cap)
        summary, data = await gather_reads(client.get(summary_path), read_data(path, **params))
        return render({"summary": summary, key: data}, cap)

    @read_only_tool
    async def remediation_summary(
        include_resolution_stats: bool = True,
        days: Annotated[int, Field(ge=1, le=3650, description="Resolution statistics window in days.")] = 30,
        recent_limit: Annotated[int, Field(ge=1, le=100, description="Recent confirmed resolutions.")] = 10,
    ) -> str:
        """Case counts, overdue cases and SLA policy. Skip resolution stats for a cheaper summary."""
        return await paired_read(
            "/api/remediation/summary", "resolution_stats", "/api/remediation/resolution-stats",
            summary_only=not include_resolution_stats, days=days, recent_limit=recent_limit,
        )

    @read_only_tool
    async def data_freshness(
        issue: Annotated[
            Literal["missing", "stale", "truncated", "failed"] | None,
            Field(description="List hosts with this coverage problem."),
        ] = None,
        q: Annotated[str | None, Field(max_length=500, description="Host text filter.")] = None,
        limit: Limit = 25,
        offset: Offset = 0,
        include_summary: bool = True,
    ) -> str:
        """Global coverage and filtered hosts. Skip the global summary on subsequent pages."""
        return await paired_read(
            "/api/coverage/summary", "assets", "/api/coverage/assets",
            include_summary=include_summary, issue=issue, q=q, limit=limit, offset=offset,
        )

    @read_only_tool
    async def list_scan_tasks() -> str:
        """Saved scanner tasks."""
        return render(await client.get("/api/scanner-tasks"), cap)

    @read_only_tool
    async def list_operations(
        status: Annotated[str | None, Field(max_length=100, description="Operation status, e.g. running or failed.")] = None,
        kind: Annotated[str | None, Field(max_length=100, description="Operation kind.")] = None,
        q: Annotated[str | None, Field(max_length=500, description="Text filter.")] = None,
        limit: Limit = 25,
        offset: Offset = 0,
        include_summary: bool = True,
        sort_by: Literal["created_at", "updated_at", "status", "kind", "subject", "progress"] | None = None,
        sort_dir: Literal["asc", "desc"] | None = None,
    ) -> str:
        """Background operations and progress. Skip the global summary on subsequent pages."""
        return await paired_read(
            "/api/operations/summary", "operations", "/api/operations", include_summary=include_summary,
            status=status, kind=kind, q=q, limit=limit, offset=offset,
            sort_by=sort_by or ("created_at" if sort_dir else None), sort_dir=sort_dir,
        )

    @read_only_tool
    async def risk_queue(
        level: Annotated[Literal["urgent", "high", "medium", "low"] | None, Field(description="Risk level.")] = None,
        owner: Annotated[str | None, Field(max_length=200, description="Owner.")] = None,
        environment: Annotated[Literal["production", "test", "development"] | None, Field(description="Environment.")] = None,
        criticality: Annotated[Literal["critical", "high", "medium", "low"] | None, Field(description="Asset criticality.")] = None,
        exposure: Annotated[Literal["external", "internal", "isolated"] | None, Field(description="Exposure.")] = None,
        tag: Annotated[str | None, Field(max_length=100, description="Tag.")] = None,
        limit: Limit = 25,
        offset: Offset = 0,
    ) -> str:
        """Hosts ranked by remediation risk."""
        return render(
            await read_data(
                "/api/risk/queue",
                level=level,
                owner=owner,
                environment=environment,
                criticality=criticality,
                exposure=exposure,
                tag=tag,
                limit=limit,
                offset=offset,
            ),
            cap,
        )
