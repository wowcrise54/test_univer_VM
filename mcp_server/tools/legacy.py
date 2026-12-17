from __future__ import annotations

from typing import Annotated, Any, Literal

from pydantic import Field

from ..shaping import render
from .common import Limit, Offset, Severity


def register(read_only_tool: Any, client: Any, cap: int) -> None:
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
            await client.get(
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

    @read_only_tool
    async def remediation_summary() -> str:
        """Counts of remediation cases by status, overdue cases and SLA policy."""
        return render(
            {
                "summary": await client.get("/api/remediation/summary"),
                "resolution_stats": await client.get("/api/remediation/resolution-stats"),
            },
            cap,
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
    ) -> str:
        """Coverage of the local data: how many hosts are missing, stale, truncated or failed to scan."""
        return render(
            {
                "summary": await client.get("/api/coverage/summary"),
                "assets": await client.get("/api/coverage/assets", issue=issue, q=q, limit=limit, offset=offset),
            },
            cap,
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
    ) -> str:
        """Background operations (scans, refreshes) and their progress, plus a summary."""
        return render(
            {
                "summary": await client.get("/api/operations/summary"),
                "operations": await client.get(
                    "/api/operations", status=status, kind=kind, q=q, limit=limit, offset=offset
                ),
            },
            cap,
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
            await client.get(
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
