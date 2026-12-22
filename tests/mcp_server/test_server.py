from __future__ import annotations

import asyncio
from typing import Any

import httpx2
from mcp import Client

from mcp_server.server import build_server
from tests.mcp_server.fakes import FakeApi, body, host_row, make_client, make_settings, vuln_row

EXPECTED_TOOLS = {
    "get_vulnerability_cvss_batch",
    "search_cvss_metrics",
    "find_hosts_by_cvss",
    "get_host_configuration",
    "list_vulnerability_hosts",
    "vulnerability_trends",
    "get_vulnerability_cvss",
    "find_hosts_by_vulnerability",
    "get_vulnerability_fix_info",
    "search_vulnerabilities",
    "list_host_vulnerabilities",
    "find_hosts",
    "get_host",
    "vulnerability_summary",
    "trending_vulnerabilities",
    "list_remediation_cases",
    "remediation_summary",
    "data_freshness",
    "list_scan_tasks",
    "list_operations",
    "risk_queue",
    "list_host_configuration_tree",
    "get_host_configuration_detail",
    "get_host_history",
    "list_host_vulnerability_groups",
    "list_host_vulnerability_findings",
    "get_vulnerability_trends",
    "search_software",
    "find_hosts_by_software",
    "list_host_packages",
    "list_host_software",
    "aggregate_inventory",
    "software_inventory_summary",
    "list_asset_query_fields",
    "query_assets",
    "list_assets",
    "asset_summary",
    "search_vulnerability_passports",
    "get_vulnerability_passport",
    "get_vulnerability_advisories",
    "get_passport_asset_links",
    "get_host_wazuh_findings",
    "get_host_circl_findings",
    "generate_vulnerability_report",
    "generate_asset_inventory_report",
    "generate_remediation_report",
    "compare_host_snapshots",
    "compare_vulnerability_snapshots",
    "get_remediation_case",
    "get_remediation_policy",
    "get_remediation_efficiency",
    "get_container_vulnerabilities",
    "get_asset_containers",
    "find_affected_containers",
    "get_container_vulnerability_summary",
    "generate_docker_vulnerability_report",
}


def _with_client(api: FakeApi, scenario: Any, **settings: Any):
    async def run():
        app_client = make_client(api.transport(), **settings)
        server = build_server(make_settings(**settings), app_client)
        try:
            async with Client(server) as mcp_client:
                return await scenario(mcp_client)
        finally:
            await app_client.aclose()

    return asyncio.run(run())


def _api() -> FakeApi:
    api = FakeApi()
    api.json(
        "/api/vulnerabilities",
        {
            "total": 1,
            "rows": [
                vuln_row(
                    "id:7",
                    vulnerability_id="V-7",
                    cve="CVE-2024-0001",
                    has_fix=True,
                    how_to_fix="Install KB500",
                    passports=[{"external_id": "PT-7", "has_detail": True}],
                )
            ],
        },
    )
    api.json(
        "/api/vulnerabilities/hosts",
        {"total": 1, "rows": [host_row("a", remediation={"case_id": "c", "status": "open", "overdue": False})]},
    )
    api.json("/api/vulnerabilities/summary", {"coverage": {"complete": False, "truncated_groups": 3}})
    return api


def test_server_lists_only_read_only_tools_with_valid_schemas():
    async def scenario(client: Client):
        return (await client.list_tools()).tools

    tools = _with_client(_api(), scenario)
    assert {tool.name for tool in tools} == EXPECTED_TOOLS
    for tool in tools:
        assert tool.annotations is not None
        assert tool.annotations.read_only_hint is True, tool.name
        assert tool.annotations.destructive_hint is False, tool.name
        assert tool.description, tool.name
        assert tool.input_schema["type"] == "object"
    find = next(tool for tool in tools if tool.name == "find_hosts_by_vulnerability")
    assert find.input_schema["required"] == ["query"]
    assert set(find.input_schema["properties"]) >= {"query", "severity", "source", "host_q", "limit", "offset"}


def test_batch_uses_one_read_and_validates_ids():
    api = FakeApi()
    api.json("/api/vulnerabilities/cvss/batch", {"rows": [], "total": 0})
    ids = [f"cve-2025-{n:04d}" for n in range(100)]

    async def scenario(client: Client):
        for invalid in ([], ids + [ids[0]], ["bad"]):
            assert (await client.call_tool("get_vulnerability_cvss_batch", {"cves": invalid})).is_error
        assert not (await client.call_tool("get_vulnerability_cvss_batch", {"cves": ids})).is_error

    _with_client(api, scenario)
    request, = api.data_requests()
    assert request.method == "GET"
    assert request.url.params.get_list("cves") == [c.upper() for c in ids]


def test_find_hosts_tool_end_to_end_over_mcp():
    api = _api()

    async def scenario(client: Client):
        return await client.call_tool("find_hosts_by_vulnerability", {"query": "CVE-2024-0001", "include_coverage": True})

    result = _with_client(api, scenario)
    assert not result.is_error
    payload = body(result)
    assert payload["match"] == "exact" and payload["total_hosts"] == 1
    row = dict(zip(payload["host_columns"], payload["hosts"][0], strict=True))  # brief rows are the default
    assert row["asset_id"] == "a" and row["case"] == "open"
    assert payload["vulnerabilities"][0]["fix"]["status"] == "available"
    assert payload["vulnerabilities"][0]["fix"]["how_to_fix"] == "Install KB500"
    assert payload["data_source"]["coverage"]["complete"] is False
    assert {request.method for request in api.data_requests()} == {"GET"}


def test_fix_info_tool():
    async def scenario(client: Client):
        return await client.call_tool("get_vulnerability_fix_info", {"query": "V-7"})

    payload = body(_with_client(_api(), scenario))
    assert payload["vulnerabilities"][0]["fix"]["status"] == "available"


def test_tool_rejects_invalid_arguments():
    async def scenario(client: Client):
        return [
            await client.call_tool("find_hosts_by_vulnerability", {"query": "x"}),
            await client.call_tool("search_vulnerabilities", {"limit": 5000}),
            await client.call_tool("search_vulnerabilities", {"severity": "catastrophic"}),
        ]

    for result in _with_client(_api(), scenario):
        assert result.is_error


def test_api_errors_become_tool_errors():
    api = FakeApi()
    api.json(
        "/api/vulnerabilities", {"detail": {"code": "PERMISSION_DENIED", "message": "assets.read required"}}, status=403
    )

    async def scenario(client: Client):
        return await client.call_tool("search_vulnerabilities", {"q": "openssl"})

    result = _with_client(api, scenario)
    assert result.is_error
    assert "PERMISSION_DENIED" in result.content[0].text


def test_search_and_host_vulnerabilities_pass_filters_to_the_api():
    api = _api()

    async def scenario(client: Client):
        await client.call_tool("search_vulnerabilities", {"q": "ssl", "has_fix": "yes", "severity": "high", "limit": 7})
        await client.call_tool("list_host_vulnerabilities", {"asset_id": "asset/1", "source": "docker"})

    _with_client(api, scenario)
    search, host = api.data_requests()
    assert api.params(search) == {"q": "ssl", "has_fix": "yes", "severity": "high", "limit": "7", "offset": "0"}
    assert api.params(host)["asset_id"] == "asset/1" and api.params(host)["source"] == "docker"


def test_passthrough_tools_call_the_expected_endpoints():
    api = FakeApi()
    for path in (
        "/api/asset-cards/local",
        "/api/asset-cards/win%2F1",
        "/api/vulnerabilities/trending",
        "/api/remediation/cases",
        "/api/remediation/summary",
        "/api/remediation/resolution-stats",
        "/api/coverage/summary",
        "/api/coverage/assets",
        "/api/scanner-tasks",
        "/api/operations",
        "/api/operations/summary",
        "/api/risk/queue",
    ):
        api.json(path.replace("%2F", "/") if "%2F" in path else path, {"rows": []})
    api.routes["/api/scanner-tasks"] = lambda _r: httpx2.Response(200, json=[{"id": 1}])
    api.json("/api/vulnerabilities/summary", {"totals": {"findings": 1}, "top_vulnerabilities": [vuln_row("id:1")], "top_hosts": [host_row("a")]})

    calls = [
        ("find_hosts", {"q": "web"}),
        ("trending_vulnerabilities", {"context": "docker"}),
        ("list_remediation_cases", {"overdue": True, "status": "open"}),
        ("remediation_summary", {}),
        ("data_freshness", {"issue": "stale"}),
        ("list_scan_tasks", {}),
        ("list_operations", {"status": "running"}),
        ("risk_queue", {"level": "urgent"}),
        ("vulnerability_summary", {}),
    ]

    async def scenario(client: Client):
        return [(name, await client.call_tool(name, args)) for name, args in calls]

    for name, result in _with_client(api, scenario):
        assert not result.is_error, (name, result.content)
    paths = {request.url.path for request in api.data_requests()}
    assert {"/api/asset-cards/local", "/api/risk/queue", "/api/coverage/summary", "/api/operations/summary"} <= paths
    assert {request.method for request in api.data_requests()} == {"GET"}
    cases = next(r for r in api.data_requests() if r.url.path == "/api/remediation/cases")
    assert api.params(cases)["overdue"] == "true"


def test_host_filters_scope_both_steps_and_cached_pages():
    api = _api()

    async def scenario(client: Client):
        args = {"query": "V-7", "os": "Linux", "asset_type": "Server", "asset_id": "a"}
        for filters in (args, {**args, "offset": 1}, {**args, "asset_id": "b"}):
            assert not (await client.call_tool("find_hosts_by_vulnerability", filters)).is_error

    _with_client(api, scenario)
    params = [api.params(request) for request in api.data_requests()]
    assert [entry["asset_id"] for entry in params] == ["a", "a", "b", "b"]
    assert all(entry["os"] == "Linux" and entry["asset_type"] == "Server" for entry in params)


def test_selector_reads_only_one_requested_page_and_rejects_blank():
    api = _api()

    async def scenario(client: Client):
        assert (await client.call_tool("list_vulnerability_hosts", {"selector": " "})).is_error
        return await client.call_tool("list_vulnerability_hosts", {
            "selector": "id:7", "offset": 500, "limit": 4, "sort_by": "last_seen",
            "sort_dir": "desc", "source": "wazuh", "host_q": "web",
        })

    payload = body(_with_client(api, scenario))
    request, = api.data_requests()
    assert request.url.path == "/api/vulnerabilities/hosts"
    assert api.params(request) == {
        "selector": "id:7", "offset": "500", "limit": "4", "sort_by": "last_seen",
        "sort_dir": "desc", "source": "wazuh", "host_q": "web",
    }
    assert dict(zip(payload["host_columns"], payload["hosts"][0], strict=True))["case"] == "open"


def test_filtered_summary_and_stale_preview_preserve_metadata():
    api = FakeApi()
    preview = {"details_pending": True, "snapshot": {"stale": True}, "totals": {"findings": 42}}
    api.json("/api/vulnerabilities/summary", preview)

    async def scenario(client: Client):
        assert body(await client.call_tool("vulnerability_summary", {"initial": True})) == preview
        await client.call_tool("vulnerability_summary", {"source": "circl", "severity": "unrated", "os": "Linux"})
        assert (await client.call_tool("list_remediation_cases", {"severity": "unrated"})).is_error

    _with_client(api, scenario)
    first, second = api.data_requests()
    assert api.params(first) == {"initial": "true"}
    assert api.params(second) == {"source": "circl", "severity": "unrated", "os": "Linux"}


def test_trends_keep_carry_forward_and_coverage():
    api = FakeApi()
    row = {"carried_forward": True, "coverage": {"complete": False}, "by_severity": {"high": {}}}
    api.json("/api/vulnerabilities/trends", {"rows": [row]})

    async def scenario(client: Client):
        args = {"from_at": "2026-01-01T00:00:00Z", "to_at": "2026-02-01T00:00:00Z", "bucket": "week"}
        brief = body(await client.call_tool("vulnerability_trends", args))
        assert brief["rows"] == [{"carried_forward": True, "coverage": {"complete": False}}]
        assert body(await client.call_tool("vulnerability_trends", {**args, "detail": "full"}))["rows"] == [row]

    _with_client(api, scenario)
    assert api.params(api.data_requests()[0]) == {
        "from": "2026-01-01T00:00:00+00:00", "to": "2026-02-01T00:00:00+00:00", "bucket": "week",
    }


def test_bounds_for_cases_risk_and_coverage_and_custom_resolution_period():
    api = FakeApi()
    for path in ("/api/coverage/assets", "/api/remediation/cases", "/api/risk/queue"):
        api.json(path, {"total": 12, "rows": [{"id": 6}]})
    api.json("/api/remediation/summary", {})
    api.json("/api/remediation/resolution-stats", {})

    async def scenario(client: Client):
        for name in ("data_freshness", "list_remediation_cases", "risk_queue"):
            args = {"limit": 1, "offset": 5}
            if name == "data_freshness":
                args["include_summary"] = False
            data = body(await client.call_tool(name, args))
            page = data.get("assets", data)
            assert page["returned"] == 1 and page["next_offset"] == 6
        assert not (await client.call_tool("remediation_summary", {"days": 7, "recent_limit": 3})).is_error

    _with_client(api, scenario)
    stats = next(r for r in api.data_requests() if r.url.path.endswith("resolution-stats"))
    assert api.params(stats) == {"days": "7", "recent_limit": "3"}


def test_optional_reads_are_skipped():
    api = FakeApi()
    paths = ["/api/coverage/assets", "/api/operations", "/api/remediation/summary"]
    for path in paths:
        api.json(path, {"total": 0})

    async def scenario(client: Client):
        for name, flag, key in [
            ("data_freshness", "include_summary", "assets"),
            ("list_operations", "include_summary", "operations"),
            ("remediation_summary", "include_resolution_stats", "summary"),
        ]:
            assert body(await client.call_tool(name, {flag: False})) == {key: {"total": 0}}

    _with_client(api, scenario)
    assert [r.url.path for r in api.data_requests()] == paths


def test_independent_reads_overlap():
    async def run():
        started = set()
        ready = asyncio.Event()

        class Rendezvous:
            async def get(self, path, **params):
                started.add(path)
                if len(started) == 2:
                    ready.set()
                await asyncio.wait_for(ready.wait(), timeout=2)
                return {"path": path}

        async with Client(build_server(make_settings(), Rendezvous())) as client:
            result = body(await client.call_tool("list_operations", {}))
            assert result["operations"]["path"] == "/api/operations"
            assert result["summary"]["path"] == "/api/operations/summary"

    asyncio.run(run())


def test_targeted_configuration_reads_and_invalid_combinations():
    api = FakeApi()
    api.json("/api/asset-cards/a/configuration/detail", {
        "columns": [{"key": "version"}], "rows": [{"version": "1.2"}], "offset": 1, "total": 3,
    })

    async def scenario(client: Client):
        for invalid in ({"offset": 1}, {"kind": "node"}, {"kind": "collection"}):
            assert (await client.call_tool("get_host_configuration", {"asset_id": "a", **invalid})).is_error
        return await client.call_tool("get_host_configuration", {
            "asset_id": "a", "path": "asset.packages", "kind": "collection", "limit": 1, "offset": 1,
        })

    page = body(_with_client(api, scenario))
    assert page["next_offset"] == 2 and page["rows"][0]["version"] == "1.2"
    request, = api.data_requests()
    assert api.params(request) == {"path": "asset.packages", "kind": "collection", "limit": "1", "offset": "1"}


def test_get_host_quotes_the_asset_id():
    api = FakeApi()
    api.routes["/api/asset-cards/win/1"] = lambda _r: httpx2.Response(200, json={"asset_id": "win/1"})
    api.routes["/api/asset-cards/win%2F1"] = lambda _r: httpx2.Response(200, json={"asset_id": "win/1"})

    async def scenario(client: Client):
        return await client.call_tool("get_host", {"asset_id": "win/1"})

    result = _with_client(api, scenario)
    request = api.data_requests()[-1]
    assert request.url.raw_path.split(b"?")[0] == b"/api/asset-cards/win%2F1"
    assert not result.is_error or "NOT_FOUND" in result.content[0].text


def test_new_inventory_and_history_tools_use_only_get():
    api = FakeApi()
    root = "/api/asset-cards/asset-1"
    for path in (
        root + "/configuration/tree",
        root + "/configuration/detail",
        root + "/history",
        root + "/vulnerabilities/groups",
        root + "/vulnerabilities/findings",
        "/api/vulnerabilities/trends",
    ):
        api.json(path, {"rows": []})
    calls = [
        ("list_host_configuration_tree", {"asset_id": "asset-1", "parent_path": "asset", "limit": 20}),
        ("get_host_configuration_detail", {"asset_id": "asset-1", "path": "asset.software", "kind": "collection", "limit": 10, "offset": 20}),
        ("get_host_history", {"asset_id": "asset-1", "limit": 7}),
        ("list_host_vulnerability_groups", {"asset_id": "asset-1"}),
        ("list_host_vulnerability_findings", {"asset_id": "asset-1", "source": "software", "collection_id": "c1", "offset": 5}),
        ("get_vulnerability_trends", {"from_at": "2026-01-01T00:00:00Z", "bucket": "week"}),
    ]

    async def scenario(client: Client):
        return [await client.call_tool(name, args) for name, args in calls]

    for result in _with_client(api, scenario):
        assert not result.is_error, result.content
    requests = api.data_requests()
    assert {request.method for request in requests} == {"GET"}
    assert [request.url.path for request in requests] == [
        root + "/configuration/tree", root + "/configuration/detail", root + "/history",
        root + "/vulnerabilities/groups", root + "/vulnerabilities/findings", "/api/vulnerabilities/trends",
    ]
    assert api.params(requests[1]) == {"path": "asset.software", "kind": "collection", "limit": "10", "offset": "20"}
    assert api.params(requests[4])["collection_id"] == "c1"
    assert api.params(requests[4])["offset"] == "5"
    assert api.params(requests[5]) == {"from": "2026-01-01T00:00:00+00:00", "bucket": "week"}


def test_external_vulnerability_sources_are_accepted():
    api = _api()

    async def scenario(client: Client):
        return [
            await client.call_tool("search_vulnerabilities", {"source": "wazuh"}),
            await client.call_tool("list_host_vulnerabilities", {"asset_id": "a", "source": "circl"}),
        ]

    assert all(not result.is_error for result in _with_client(api, scenario))
    assert [api.params(request)["source"] for request in api.data_requests()] == ["wazuh", "circl"]


def test_inventory_and_passport_tools_use_local_read_paths():
    api = FakeApi()
    api.json("/api/mcp-read/inventory", {"rows": [{"name": "curl"}], "total": 1, "offset": 0, "limit": 50})
    api.json("/api/mcp-read/passports/p1", {"source": "local_saved_data", "passport": {"internal_id": "p1", "has_detail": False}})
    api.json("/api/mcp-read/assets/query", {"rows": [], "total": 0, "offset": 0, "limit": 50})

    async def scenario(client: Client):
        return [
            await client.call_tool("list_host_packages", {"asset_id": "a"}),
            await client.call_tool("find_hosts_by_software", {"name": "curl"}),
            await client.call_tool("get_vulnerability_passport", {"passport_id": "p1"}),
            await client.call_tool("query_assets", {"query": {"field_path": "asset.ipAddress", "operator": "in_cidr", "value": "10.0.0.0/24"}}),
        ]

    results = _with_client(api, scenario)
    assert all(not result.is_error for result in results)
    assert body(results[2])["has_detail"] is False
    assert {request.method for request in api.data_requests()} == {"GET"}
    assert api.params(api.data_requests()[0])["kind"] == "package"
    assert api.params(api.data_requests()[1])["distinct_hosts"] == "true"


def test_report_csv_and_snapshot_comparison():
    api = FakeApi()
    api.json("/api/mcp-read/report/vulnerabilities", {"rows": [{"name": "=test"}], "total": 2, "offset": 0, "limit": 1})
    api.json("/api/asset-cards/a/history", {"items": [
        {"captured_at": "2026-01-02", "summary": {"os_version": "2"}},
        {"captured_at": "2026-01-01", "summary": {"os_version": "1"}},
    ]})

    async def scenario(client: Client):
        return [
            await client.call_tool("generate_vulnerability_report", {"format": "csv", "limit": 1}),
            await client.call_tool("compare_host_snapshots", {"asset_id": "a"}),
        ]

    results = _with_client(api, scenario)
    assert all(not result.is_error for result in results)
    report = body(results[0])
    assert "'=test" in report["csv"]
    assert report["next_offset"] == 1
    assert body(results[1])["changes"] == [{"field": "os_version", "before": "1", "after": "2"}]
    assert {request.method for request in api.data_requests()} == {"GET"}
