from __future__ import annotations

import functools
import logging
import time
from datetime import datetime
from typing import Annotated, Any, Literal
from urllib.parse import quote

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp_types import ToolAnnotations
from pydantic import Field

from . import __version__
from . import vulnerabilities as vuln
from .client import AppClient, gather_reads
from .config import McpSettings
from .principal import TokenAuthenticator, current_principal
from .shaping import render

logger = logging.getLogger("mpvm_mcp")

INSTRUCTIONS = (
    "Read-only access to vulnerability data of MP VM Client. "
    "For a CVSS score by CVE, call get_vulnerability_cvss directly. "
    "For up to 100 CVEs use get_vulnerability_cvss_batch. For CVSS version or vector use search_cvss_metrics. "
    "For hosts with any score in a range use find_hosts_by_cvss. "
    "With a selector from search_vulnerabilities, use list_vulnerability_hosts for one sorted page. "
    "For historical changes use vulnerability_trends. "
    "To answer 'which hosts have vulnerability X' call find_hosts_by_vulnerability with the CVE, vulnerability id "
    "or name; the answer lists hosts and says whether MP VM describes a fix. "
    "Data is read from locally saved asset cards, so check last_seen / stale before trusting "
    "that a host is still affected (include_coverage adds the global completeness, but is slow). When you show hosts to a person, keep the stale flag (or age) and last_seen, show the component that is vulnerable, and state fix.status; do not present stale hosts as certainly affected. Nothing here can change data or start a fix or a scan."
)

READ_ONLY = ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False)

Severity = Literal["critical", "high", "medium", "low", "unknown"]
FindingSeverity = Literal["critical", "high", "medium", "low", "unknown", "none", "empty", "unrated"]
Source = Literal["os", "software", "docker", "wazuh", "circl"]
VulnerabilitySort = Literal[
    "cvss_score", "max_cvss", "affected_hosts", "findings", "severity", "name", "cve",
    "last_seen", "how_to_fix", "has_fix",
]
TextFilter = Annotated[str | None, Field(max_length=500)]
Detail = Literal["brief", "full"]
Limit = Annotated[int, Field(ge=1, le=200, description="Maximum number of rows to return.")]
Offset = Annotated[int, Field(ge=0, description="Rows to skip, for paging.")]
CveId = Annotated[str, Field(max_length=64, pattern=r"^[Cc][Vv][Ee]-[0-9]{4}-[0-9]{4,}$")]


def _audited(fn: Any, authenticator: TokenAuthenticator) -> Any:
    """Record every tool call of a token principal in the application audit log."""

    @functools.wraps(fn)
    async def wrapper(*args: Any, **kwargs: Any) -> Any:
        principal = current_principal.get()
        if principal is None:
            return await fn(*args, **kwargs)
        started = time.monotonic()
        error: str | None = None
        try:
            return await fn(*args, **kwargs)
        except Exception as exc:
            error = str(getattr(exc, "code", "") or type(exc).__name__)
            raise
        finally:
            try:
                await authenticator.record_tool_call(
                    principal, fn.__name__, ok=error is None, error=error, duration_ms=int((time.monotonic() - started) * 1000)
                )
            except Exception:  # an audit failure must not turn a read into an error
                logger.warning("MCP tool call %s was not audited", fn.__name__, exc_info=True)

    return wrapper


def build_server(
    settings: McpSettings, client: AppClient | Any, *, authenticator: TokenAuthenticator | None = None
) -> MCPServer:
    server = MCPServer("mpvm-vulnerabilities", instructions=INSTRUCTIONS, version=__version__)
    coverage = vuln.CoverageProbe(client)
    searches = vuln.SearchCache()
    cap = settings.max_response_chars

    def read_only_tool(fn: Any) -> Any:
        return server.tool(annotations=READ_ONLY)(_audited(fn, authenticator) if authenticator else fn)

    @read_only_tool
    async def get_vulnerability_cvss(
        cve: Annotated[str, Field(min_length=13, max_length=64, description="Exact CVE ID, e.g. CVE-2024-3094.")],
    ) -> str:
        """Return maximum local CVSS for one CVE from saved findings, then passports if missing. Null means unknown."""
        return render(await client.get("/api/vulnerabilities/cvss", cve=cve.strip().upper()), cap)

    @read_only_tool
    async def get_vulnerability_cvss_batch(
        cves: Annotated[list[CveId], Field(min_length=1, max_length=100)],
    ) -> str:
        """Return local CVSS for up to 100 exact CVEs in input order, including duplicates. Null is unknown, zero is a score."""
        return render(await client.get("/api/vulnerabilities/cvss/batch", cves=[c.upper() for c in cves]), cap)

    @read_only_tool
    async def search_cvss_metrics(
        version: Literal["2.0", "3.0", "3.1", "4.0"] | None = None,
        vector: Annotated[str | None, Field(min_length=1, max_length=500)] = None,
        cve: CveId | None = None,
        limit: Limit = 25,
        offset: Offset = 0,
    ) -> str:
        """Search local passport metrics by version, CVE or vector (CVSS:3.1/AV:N/AC:L or AV:N). All tokens must match one metric. Missing metadata is unavailable."""
        return render(await client.get(
            "/api/vulnerabilities/cvss/metrics", version=version, vector=vector, cve=cve, limit=limit, offset=offset,
        ), cap)

    @read_only_tool
    async def find_hosts_by_cvss(
        cvss_min: Annotated[float, Field(ge=0, le=10)] = 0,
        cvss_max: Annotated[float, Field(ge=0, le=10)] = 10,
        host_q: TextFilter = None,
        os: TextFilter = None,
        asset_type: Annotated[str | None, Field(max_length=200)] = None,
        source: Source | None = None,
        limit: Limit = 50,
        offset: Offset = 0,
    ) -> str:
        """Hosts with at least one finding in the inclusive CVSS range. Scores and counts cover only matching findings. Unknown scores are excluded."""
        data = await client.get(
            "/api/vulnerabilities/cvss/hosts", cvss_min=cvss_min, cvss_max=cvss_max, host_q=host_q,
            os=os, asset_type=asset_type, source=source, limit=limit, offset=offset,
        )
        hosts = [
            {**vuln.slim_host(row, stale_days=settings.stale_days), "unique_vulnerabilities": row["unique_vulnerabilities"]}
            for row in data["rows"]
        ]
        return render({
            "hosts": hosts, "total_hosts": data["total"], "limit": limit, "offset": offset,
            "cvss_min": cvss_min, "cvss_max": cvss_max, "stale_after_days": settings.stale_days,
        }, cap)

    @read_only_tool
    async def find_hosts_by_vulnerability(
        query: Annotated[str, Field(min_length=2, max_length=500, description="CVE id (CVE-2024-3094), vulnerability id or name.")],
        severity: FindingSeverity | None = None,
        source: Source | None = None,
        host_q: Annotated[str | None, Field(max_length=500, description="Only hosts whose name, FQDN or IP contains this text.")] = None,
        limit: Limit = 50,
        offset: Offset = 0,
        include_coverage: Annotated[
            bool,
            Field(description="Also add the global completeness of the local data. Slow on large databases; off by default."),
        ] = False,
        detail: Annotated[
            Literal["brief", "full"],
            Field(
                description=(
                    "brief (default): hosts as compact rows in the order of host_columns. "
                    "full: one object per host with all fields; several times larger."
                )
            ),
        ] = "brief",
        os: TextFilter = None,
        asset_type: Annotated[str | None, Field(max_length=200)] = None,
        asset_id: TextFilter = None,
    ) -> str:
        """Find affected hosts across matching selectors with passport fix availability. Use list_vulnerability_hosts when a selector is known."""
        result = await vuln.find_hosts_by_vulnerability(
            client,
            coverage,
            query=query,
            stale_days=settings.stale_days,
            severity=severity,
            source=source,
            host_q=host_q,
            os=os,
            asset_type=asset_type,
            asset_id=asset_id,
            limit=limit,
            offset=offset,
            include_coverage=include_coverage,
            detail=detail,
            cache=searches,
        )
        return render(result, cap)

    @read_only_tool
    async def get_vulnerability_fix_info(
        query: Annotated[str, Field(min_length=2, max_length=500, description="CVE id, vulnerability id or name.")],
        severity: FindingSeverity | None = None,
        source: Source | None = None,
    ) -> str:
        """Tell whether a vulnerability can be fixed according to its MP VM passport (information only, nothing is applied)."""
        return render(await vuln.get_fix_info(client, query=query, severity=severity, source=source), cap)

    async def vulnerability_page(*, detail: Detail, limit: int, offset: int, **filters: Any) -> str:
        result = await client.get("/api/vulnerabilities", limit=limit, offset=offset, **filters)
        page = {
            "total": result.get("total"),
            "offset": offset,
            "limit": limit,
            "rows": [vuln.slim_vulnerability(row, brief=detail == "brief") for row in result.get("rows", [])],
        }
        if filters.get("asset_id"):
            page["asset_id"] = filters["asset_id"]
        return render(page, cap)

    @read_only_tool
    async def search_vulnerabilities(
        q: Annotated[str | None, Field(max_length=500, description="Substring of CVE, id, name or affected object.")] = None,
        severity: FindingSeverity | None = None,
        source: Source | None = None,
        has_fix: Annotated[Literal["yes", "no", "any"] | None, Field(description="Filter by fix described in the passport.")] = None,
        fix_q: Annotated[str | None, Field(max_length=500, description="Text to find inside the fix description.")] = None,
        host_q: Annotated[str | None, Field(max_length=500, description="Limit to hosts matching this text.")] = None,
        os: Annotated[str | None, Field(max_length=500, description="Limit to hosts of this OS.")] = None,
        asset_type: Annotated[str | None, Field(max_length=200, description="Limit to this asset type.")] = None,
        cvss_min: Annotated[float | None, Field(ge=0, le=10, description="Inclusive minimum CVSS.")] = None,
        cvss_max: Annotated[float | None, Field(ge=0, le=10, description="Inclusive maximum CVSS.")] = None,
        sort_by: VulnerabilitySort | None = None,
        sort_dir: Literal["asc", "desc"] | None = None,
        limit: Limit = 25,
        offset: Offset = 0,
        asset_id: Annotated[str | None, Field(min_length=1, max_length=500)] = None,
        detail: Detail = "full",
    ) -> str:
        """Search saved vulnerabilities by text or maximum CVSS. Sort by cvss_score desc for highest first. Reuse selector in list_vulnerability_hosts."""
        return await vulnerability_page(
            detail=detail,
            asset_id=asset_id,
            q=q,
            severity=severity,
            source=source,
            has_fix=has_fix,
            fix_q=fix_q,
            host_q=host_q,
            os=os,
            asset_type=asset_type,
            cvss_min=cvss_min,
            cvss_max=cvss_max,
            sort_by=sort_by,
            sort_dir=sort_dir,
            limit=limit,
            offset=offset,
        )

    @read_only_tool
    async def list_host_vulnerabilities(
        asset_id: Annotated[str, Field(min_length=1, max_length=500, description="MP VM asset id of the host.")],
        severity: FindingSeverity | None = None,
        source: Source | None = None,
        limit: Limit = 50,
        offset: Offset = 0,
        q: TextFilter = None,
        has_fix: Literal["yes", "no", "any"] | None = None,
        fix_q: TextFilter = None,
        cvss_min: Annotated[float | None, Field(ge=0, le=10)] = None,
        cvss_max: Annotated[float | None, Field(ge=0, le=10)] = None,
        sort_by: VulnerabilitySort | None = None,
        sort_dir: Literal["asc", "desc"] | None = None,
        detail: Detail = "full",
    ) -> str:
        """List one host's vulnerabilities with fix info. Filter before paging, use brief for compact results."""
        return await vulnerability_page(
            asset_id=asset_id, severity=severity, source=source, limit=limit, offset=offset,
            q=q, has_fix=has_fix, fix_q=fix_q, cvss_min=cvss_min, cvss_max=cvss_max,
            sort_by=sort_by, sort_dir=sort_dir, detail=detail,
        )

    @read_only_tool
    async def list_vulnerability_hosts(
        selector: Annotated[str, Field(min_length=1, max_length=2000, pattern=r"\S")],
        host_q: TextFilter = None,
        os: TextFilter = None,
        asset_type: Annotated[str | None, Field(max_length=200)] = None,
        asset_id: TextFilter = None,
        severity: FindingSeverity | None = None,
        source: Source | None = None,
        sort_by: Literal["severity", "findings", "display_name", "ip_address", "os_name", "cvss_score", "last_seen"] | None = None,
        sort_dir: Literal["asc", "desc"] | None = None,
        limit: Limit = 50,
        offset: Offset = 0,
        detail: Detail = "brief",
    ) -> str:
        """Fetch one host page directly for an exact selector from search_vulnerabilities. Repeat applicable filters."""
        result = await client.get(
            "/api/vulnerabilities/hosts", selector=selector, host_q=host_q, os=os, asset_type=asset_type,
            asset_id=asset_id, severity=severity, source=source, sort_by=sort_by, sort_dir=sort_dir,
            limit=limit, offset=offset,
        )
        return render(vuln.selector_page(result, selector, settings.stale_days, detail, offset, limit), cap)

    @read_only_tool
    async def find_hosts(
        q: Annotated[str | None, Field(max_length=500, description="Name, FQDN, IP or asset id fragment.")] = None,
        limit: Limit = 25,
        offset: Offset = 0,
        sort_by: Literal["display_name", "ip_address", "fqdn", "os_name", "asset_type", "vulnerability_level", "last_seen"] | None = None,
        sort_dir: Literal["asc", "desc"] | None = None,
        detail: Detail = "full",
    ) -> str:
        """Find saved hosts by name, address, ID, asset type or OS. Sort by last_seen asc for oldest first."""
        result = await client.get(
            "/api/asset-cards/local", q=q, limit=limit, offset=offset,
            sort_by=sort_by or ("last_seen" if sort_dir else None), sort_dir=sort_dir,
        )
        if detail == "brief":
            result = {**result, "rows": [vuln.slim_host(row, stale_days=settings.stale_days) for row in result["rows"]]}
        return render(result, cap)

    @read_only_tool
    async def get_host(
        asset_id: Annotated[str, Field(min_length=1, max_length=500, description="MP VM asset id of the host.")],
        section: Annotated[
            Literal["summary", "configuration", "vulnerabilities", "history"], Field(description="Which part of the card.")
        ] = "summary",
        history_limit: Annotated[int, Field(ge=1, le=100)] = 20,
    ) -> str:
        """Get a saved card or its recent change history. For large configurations use get_host_configuration."""
        base = f"/api/asset-cards/{quote(asset_id, safe='')}"
        if section == "history":
            return render(await client.get(f"{base}/history", limit=history_limit), cap)
        return render(await client.get(base, section=section), cap)

    @read_only_tool
    async def get_host_configuration(
        asset_id: Annotated[str, Field(min_length=1, max_length=500)],
        kind: Literal["tree", "root", "node", "collection"] = "tree",
        path: Annotated[str | None, Field(min_length=1, max_length=2000, pattern=r"\S")] = None,
        limit: Annotated[int, Field(ge=1, le=500)] = 50,
        offset: Offset = 0,
    ) -> str:
        """Browse a saved configuration. Tree lists children of path (increase limit for more). Pass a returned kind and path for paged details."""
        base = f"/api/asset-cards/{quote(asset_id, safe='')}/configuration"
        if kind == "tree":
            if offset:
                raise ToolError("Tree does not support offset. Increase limit or specify a child path.")
            tree = await client.get(f"{base}/tree", parent_path=path, limit=limit)
            # The tree API always starts at zero and cannot resume by offset.
            return render({key: value for key, value in tree.items() if key != "offset"}, cap)
        if kind != "root" and path is None:
            raise ToolError("Choose a path from the tree for a node or collection.")
        return render(await client.get(
            f"{base}/detail", path=path or "asset", kind=kind, limit=limit, offset=offset,
        ), cap)

    @read_only_tool
    async def vulnerability_summary(
        q: TextFilter = None,
        host_q: TextFilter = None,
        asset_id: TextFilter = None,
        os: TextFilter = None,
        asset_type: Annotated[str | None, Field(max_length=200)] = None,
        severity: FindingSeverity | None = None,
        source: Source | None = None,
        has_fix: Literal["yes", "no", "any"] | None = None,
        fix_q: TextFilter = None,
        initial: bool = False,
    ) -> str:
        """Filtered totals, severity, top lists and global coverage. With no filters initial=true allows a stale preview. Repeat with initial=false for full data."""
        result = await client.get(
            "/api/vulnerabilities/summary", q=q, host_q=host_q, asset_id=asset_id, os=os, asset_type=asset_type,
            severity=severity, source=source, has_fix=has_fix, fix_q=fix_q, initial=initial or None,
        )
        if result.get("details_pending"):
            return render(result, cap)
        return render(
            {
                **{key: result[key] for key in ("snapshot", "filters") if key in result},
                "source": result.get("source"),
                "totals": result.get("totals"),
                "by_severity": result.get("by_severity"),
                "coverage": result.get("coverage"),
                "top_vulnerabilities": [vuln.slim_vulnerability(row) for row in (result.get("top_vulnerabilities") or [])[:10]],
                "top_hosts": [
                    vuln.slim_host(row, stale_days=settings.stale_days) for row in (result.get("top_hosts") or [])[:10]
                ],
            },
            cap,
        )

    @read_only_tool
    async def vulnerability_trends(
        from_at: datetime | None = None,
        to_at: datetime | None = None,
        bucket: Literal["day", "week"] = "day",
        detail: Detail = "brief",
    ) -> str:
        """Historical local snapshot totals and coverage (ISO dates, default last 30 days). Full adds severity. carried_forward means no new sample."""
        result = await client.get("/api/vulnerabilities/trends", **{
            "from": from_at.isoformat() if from_at else None,
            "to": to_at.isoformat() if to_at else None,
            "bucket": bucket,
        })
        if detail == "brief":
            result = {**result, "rows": [
                {key: value for key, value in row.items() if key != "by_severity"} for row in result["rows"]
            ]}
        return render(result, cap)

    @read_only_tool
    async def trending_vulnerabilities(
        limit: Annotated[int, Field(ge=1, le=100, description="Maximum number of rows.")] = 20,
        context: Annotated[Literal["all", "docker", "host"], Field(description="Scope of the ranking.")] = "all",
    ) -> str:
        """Trending vulnerabilities known to MP VM, ranked by affected hosts."""
        return render(await client.get("/api/vulnerabilities/trending", limit=limit, context=context), cap)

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

    return server
