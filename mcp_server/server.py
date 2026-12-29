from __future__ import annotations

import functools
import logging
import time
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp_types import ToolAnnotations

from . import __version__
from .client import AppClient
from .config import McpSettings
from .principal import TokenAuthenticator, current_principal
from .tools import analytics, assets, intelligence, inventory, legacy, reports, vulnerability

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
    cap = settings.max_response_chars

    def read_only_tool(fn: Any) -> Any:
        return server.tool(annotations=READ_ONLY)(_audited(fn, authenticator) if authenticator else fn)

    vulnerability.register(read_only_tool, client, settings, cap)
    assets.register(read_only_tool, client, settings, cap)
    legacy.register(read_only_tool, client, cap)
    analytics.register(read_only_tool, client, cap)
    reports.register(read_only_tool, client, cap)
    inventory.register(read_only_tool, client, cap)
    intelligence.register(read_only_tool, client, cap)
    return server
