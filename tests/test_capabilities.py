"""Representative capabilities and shared failures through HTTP, adapters and MCP."""

from typing import cast

import httpx2
import pytest
from mcp import Client
from mcp.types import TextContent
from pydantic import JsonValue

from action1_mcp.action1_api.transport import Action1Transport
from action1_mcp.server import create_server
from tests.support.api_version import versioned_api
from tests.support.http import mock_mcp, readiness_response, use_api
from tests.support.public_contracts import assert_evidence, settings


@pytest.mark.anyio
async def test_invalid_source_evidence_fails_closed_without_value_echo(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    configuration = settings()
    endpoint_requests = 0

    def respond(request: httpx2.Request) -> httpx2.Response:
        nonlocal endpoint_requests
        if request.url.path.endswith("/oauth2/token"):
            return httpx2.Response(200, json={"access_token": "token", "expires_in": 3600})
        readiness = readiness_response(request)
        if readiness is not None:
            return readiness
        endpoint_requests += 1
        return httpx2.Response(
            200, json={"items": [{"id": True, "name": "rejected-sensitive-value"}]}
        )

    async with httpx2.AsyncClient(
        base_url=str(configuration.url), transport=versioned_api(respond)
    ) as http:
        api = Action1Transport(configuration, http)
        use_api(monkeypatch, api)
        async with Client(create_server(configuration)) as client:
            result = await client.call_tool("action1_list_endpoints", {})
    assert result.is_error
    assert endpoint_requests == 1
    assert "rejected-sensitive-value" not in str(result)
    assert result.structured_content == {
        "error": {
            "operation": "action1_list_endpoints",
            "code": "upstream_contract",
            "terminal": True,
        }
    }


@pytest.mark.anyio
@pytest.mark.parametrize("length", [4096, 4097])
async def test_automation_settings_are_preserved_or_rejected_whole(length: int) -> None:
    source_settings = "private-setting-" + "x" * (length - len("private-setting-"))
    async with mock_mcp(
        "/automations/schedules/org-1/schedule-1",
        {"id": "schedule-1", "name": "Schedule", "settings": source_settings},
    ) as client:
        result = await client.call_tool(
            "action1_get_automation_definition", {"automation_id": "schedule-1"}
        )
    if length == 4096:
        assert not result.is_error
        assert_evidence(
            {"data": {"settings": source_settings}, "completeness": "complete"},
            result.structured_content,
        )
    else:
        assert result.is_error
        assert_evidence({"error": {"code": "upstream_contract"}}, result.structured_content)
        assert "private-setting-" not in str(result)


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("status", "code", "disposition", "token_rejection"),
    [
        (401, "authentication", {"terminal": True}, False),
        (403, "authorization", {"terminal": True}, False),
        (404, "not_found", {"terminal": True}, False),
        (400, "upstream_request", {"terminal": True}, False),
        (400, "authentication", {"terminal": True}, True),
        (429, "rate_limited", {"retry_after": 0}, False),
        (503, "upstream_unavailable", {"retryable": True}, False),
        (200, "upstream_contract", {"terminal": True}, False),
    ],
)
async def test_upstream_failures_have_sanitized_public_dispositions(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    status: int,
    code: str,
    disposition: dict[str, object],
    token_rejection: bool,
) -> None:
    configuration = settings().model_copy(update={"get_max_attempts": 1})

    def respond(request: httpx2.Request) -> httpx2.Response:
        if request.url.path.endswith("/oauth2/token"):
            if token_rejection:
                return httpx2.Response(status, text="sensitive-upstream-body")
            return httpx2.Response(200, json={"access_token": "token", "expires_in": 3600})
        readiness = readiness_response(request)
        return (
            readiness
            if readiness is not None
            else httpx2.Response(
                status, text="sensitive-upstream-body", headers={"Retry-After": "0"}
            )
        )

    async with httpx2.AsyncClient(
        base_url=str(configuration.url), transport=versioned_api(respond)
    ) as http:
        use_api(monkeypatch, Action1Transport(configuration, http))
        async with Client(create_server(configuration)) as client:
            result = await client.call_tool("action1_list_endpoints", {})

    assert result.is_error
    assert result.structured_content is not None
    error = cast(dict[str, object], result.structured_content["error"]).copy()
    if code == "authentication":
        recovery = error.pop("recovery")
        assert isinstance(recovery, str) and recovery.strip()
    assert error == {"operation": "action1_list_endpoints", "code": code, **disposition}
    assert isinstance(result.content[0], TextContent) and result.content[0].text
    assert "sensitive-upstream-body" not in result.model_dump_json() + caplog.text


@pytest.mark.anyio
async def test_search_capability_reads_scoped_source_identities() -> None:
    async with mock_mcp(
        "/search/org-1",
        {"items": [{"id": "report-1", "name": "Risk", "type": "Report"}]},
        query={"query": "Risk", "limit": "10"},
    ) as client:
        result = await client.call_tool("action1_search", {"query": "Risk"})
    assert not result.is_error
    assert_evidence({"data": [{"id": "report-1", "org_id": "org-1"}]}, result.structured_content)


@pytest.mark.anyio
async def test_inventory_capability_returns_one_bounded_source_page() -> None:
    async with mock_mcp(
        "/endpoints/managed/org-1",
        {
            "items": [{"id": "endpoint-1", "name": "Mac", "platform": "Mac"}],
            "total_items": "2",
            "next_page": "https://outside.invalid/never-follow",
        },
        query={"from": "0", "limit": "1"},
    ) as client:
        result = await client.call_tool("action1_list_endpoints", {"limit": 1})
    assert not result.is_error
    assert_evidence(
        {"data": [{"id": "endpoint-1"}], "total_items": 2, "completeness": "partial"},
        result.structured_content,
    )
    assert "outside.invalid" not in str(result)


@pytest.mark.anyio
@pytest.mark.parametrize("malformed_reference", [False, True])
async def test_software_capability_preserves_aggregate_identity_and_unknown_population(
    malformed_reference: bool,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    reference = (
        "https://sensitive-upstream-host\uff0fexample.invalid/reference"
        if malformed_reference
        else "https://app.eu.action1.com/api/3.0/reportdata/org-1/installed-software/data/parent-1/drilldown"
    )
    async with mock_mcp(
        "/installed-software/org-1/data",
        {
            "items": [
                {
                    "id": "software-row",
                    "fields": {"Name": "Java", "Endpoints": "7"},
                    "drilldown": reference,
                    "response_type": "live",
                }
            ],
            "total_items": "7+",
        },
    ) as client:
        result = await client.call_tool("action1_list_installed_software", {"query": "Java"})
    if malformed_reference:
        assert result.is_error
        assert_evidence({"error": {"code": "upstream_contract"}}, result.structured_content)
        captured = capsys.readouterr()
        assert captured.out == ""
        assert (
            "sensitive-upstream-host" not in result.model_dump_json() + caplog.text + captured.err
        )
        return
    assert not result.is_error
    assert_evidence(
        {"data": [{"row_id": "software-row", "endpoint_count": 7}], "total_items": None},
        result.structured_content,
    )


@pytest.mark.anyio
@pytest.mark.parametrize("cve_count", [2, 1001])
async def test_update_capability_projects_version_evidence_and_cve_lists(cve_count: int) -> None:
    cves = [f"CVE-2026-{1000 + i}" for i in range(cve_count)]
    async with mock_mcp(
        "/updates/org-1",
        {
            "items": [
                {
                    "id": "package-1",
                    "name": "Browser",
                    "platform": "Linux",
                    "versions": [
                        {
                            "id": "version-1",
                            "version": "10.0",
                            "security_CVE": ", ".join(cves),
                            "additional_actions": [
                                {
                                    "name": "Legacy",
                                    "template_id": "run_powershell",
                                    "params": {},
                                    "priority": 1,
                                    "when": "before_install",
                                }
                            ],
                        }
                    ],
                }
            ],
            "total_items": "1",
        },
        query={"from": "0", "limit": "50", "only_latest": "yes"},
    ) as client:
        result = await client.call_tool(
            "action1_list_missing_updates",
            {"selection": {"scope": "organization", "only_latest": "Yes"}},
        )
    assert not result.is_error
    expected: JsonValue = {
        "completeness": "partial" if cve_count > 1000 else "complete",
        "data": [
            {
                "package_id": "package-1",
                "version_id": "version-1",
                "security_cves": cast(JsonValue, cves[:1000]),
                "security_cves_partial": cve_count > 1000,
            }
        ],
    }
    assert_evidence(expected, result.structured_content)


@pytest.mark.anyio
async def test_vulnerability_capability_derives_patch_availability_from_source_evidence() -> None:
    async with mock_mcp(
        "/vulnerabilities/org-1",
        {
            "items": [
                {
                    "cve_id": "CVE-2026-1234",
                    "cvss_score": "9.8",
                    "software": [
                        {
                            "product_name": "Browser",
                            "available_updates": [{"package_id": "p", "version_id": "v"}],
                        }
                    ],
                }
            ],
            "total_items": "1",
        },
        query={"from": "0", "limit": "50", "score": "Critical"},
    ) as client:
        result = await client.call_tool("action1_list_vulnerabilities", {"severity": "Critical"})
    assert not result.is_error
    assert_evidence(
        {"data": [{"cve_id": "CVE-2026-1234", "score": 9.8, "remediable": True}]},
        result.structured_content,
    )


@pytest.mark.anyio
async def test_report_capability_preserves_recorded_rows_and_counter_evidence() -> None:
    async with mock_mcp(
        "/reportdata/org-1/report-1/data",
        {
            "items": [{"id": "row-1", "fields": {"Name": "Host"}, "response_type": "cache"}],
            "total_items": "1",
            "total_sent_requests": "3",
            "total_live_responses": "1",
        },
    ) as client:
        result = await client.call_tool("action1_get_report_snapshot", {"report_id": "report-1"})
    assert not result.is_error
    assert_evidence(
        {
            "data": {
                "rows": [{"row_id": "row-1", "response_type": "cache"}],
                "total_sent_requests": 3,
                "returned_cached_rows": 1,
            }
        },
        result.structured_content,
    )


@pytest.mark.anyio
async def test_automation_capability_interprets_recorded_instance_state() -> None:
    async with mock_mcp(
        "/automations/instances/org-1/instance-1",
        {"id": "instance-1", "name": "Patch run", "status": "Success", "percent_completed": "100"},
    ) as client:
        result = await client.call_tool(
            "action1_get_automation_instance_status", {"instance_id": "instance-1"}
        )
    assert not result.is_error
    assert_evidence(
        {"data": {"operation_id": "instance-1", "state": "success", "percent_completed": 100}},
        result.structured_content,
    )


@pytest.mark.anyio
async def test_audit_capability_returns_scoped_administrative_evidence() -> None:
    async with mock_mcp(
        "/audit/events",
        {
            "items": [
                {
                    "id": "event-1",
                    "event": "PATCH",
                    "timestamp": "2026-08-15_10-00-00",
                    "org_id": "org-1",
                    "description": "discarded",
                }
            ]
        },
    ) as client:
        result = await client.call_tool(
            "action1_list_audit_events",
            {"time_from": "2026-08-01_00-00-00", "time_to": "2026-08-28_23-59-59"},
        )
    assert not result.is_error
    assert_evidence(
        {"data": [{"event_id": "event-1", "org_id": "org-1"}]}, result.structured_content
    )


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("status", "freshness"), [("SUCCESS", "fresh"), ("WARNING", "stale"), (None, "unknown")]
)
async def test_endpoint_capability_derives_posture_from_recorded_status(
    status: str | None, freshness: str
) -> None:
    async with mock_mcp(
        "/endpoints/managed/org-1/endpoint-1",
        {"id": "endpoint-1", "name": "Host", "online_status": status},
    ) as client:
        result = await client.call_tool(
            "action1_get_endpoint", {"selection": {"kind": "id", "endpoint_id": "endpoint-1"}}
        )
    assert not result.is_error
    assert_evidence(
        {"data": {"endpoint": {"id": "endpoint-1"}, "posture": {"freshness": freshness}}},
        result.structured_content,
    )


@pytest.mark.anyio
async def test_group_capability_reads_the_exact_membership() -> None:
    async with mock_mcp(
        "/endpoints/groups/org-1/group-1/contents",
        {
            "items": [{"id": "endpoint-1", "name": "Host", "added_via": "manual"}],
            "total_items": "1",
        },
        related={"/api/3.0/endpoints/groups/org-1/group-1": {"id": "group-1", "name": "Group"}},
    ) as client:
        result = await client.call_tool("action1_list_group_members", {"group_id": "group-1"})
    assert not result.is_error
    assert_evidence({"data": [{"id": "endpoint-1"}]}, result.structured_content)


@pytest.mark.anyio
async def test_compensating_control_capability_preserves_control_identity() -> None:
    async with mock_mcp(
        "/vulnerabilities/org-1/CVE-2026-1234/remediations",
        {
            "items": [
                {
                    "remediation_id": "control-1",
                    "product_name": "Browser",
                    "comment": "Network isolation",
                }
            ],
            "total_items": "1",
        },
    ) as client:
        result = await client.call_tool(
            "action1_list_vulnerability_remediations", {"cve_id": "CVE-2026-1234"}
        )
    assert not result.is_error
    assert_evidence({"data": [{"remediation_id": "control-1"}]}, result.structured_content)


@pytest.mark.anyio
@pytest.mark.parametrize("endpoint_count", [0, 3])
async def test_update_impact_continues_cves_and_endpoints_independently(
    monkeypatch: pytest.MonkeyPatch,
    endpoint_count: int,
) -> None:
    configuration = settings()
    cves = [f"CVE-2026-{1000 + i}" for i in range(1001)]
    endpoint_offsets: list[int] = []
    revision = "v"

    def respond(request: httpx2.Request) -> httpx2.Response:
        if request.url.path.endswith("/oauth2/token"):
            return httpx2.Response(200, json={"access_token": "token", "expires_in": 3600})
        ready = readiness_response(request)
        if ready is not None:
            return ready
        if request.url.path.endswith("/software-repository/org-1/package-1"):
            return httpx2.Response(
                200,
                json={
                    "id": "package-1",
                    "name": "Update",
                    "versions": [{"id": "v", "version": revision, "security_CVE": ",".join(cves)}],
                },
            )
        assert request.url.path.endswith("/versions/v/endpoints")
        offset = int(request.url.params["from"])
        endpoint_offsets.append(offset)
        return httpx2.Response(
            200,
            json={
                "items": [{"id": str(offset), "name": "Host"}] if offset < endpoint_count else [],
                "next_page": "/next" if offset + 1 < endpoint_count else "",
                "total_items": str(endpoint_count),
            },
        )

    collected_cves: list[str] = []
    collected_endpoints: list[str] = []
    arguments: dict[str, object] = {"package_id": "package-1", "version_id": "v", "limit": 1}
    async with httpx2.AsyncClient(
        base_url=str(configuration.url), transport=versioned_api(respond)
    ) as http:
        use_api(monkeypatch, Action1Transport(configuration, http))
        async with Client(create_server(configuration)) as client:
            first_cursor: str | None = None
            for _ in range(5):
                result = await client.call_tool("action1_get_update_impact", arguments)
                assert not result.is_error
                data = cast(dict[str, object], result.structured_content)
                body = cast(dict[str, object], data["data"])
                update = cast(dict[str, object], body["update"])
                assert update["security_cves_offset"] == len(collected_cves)
                collected_cves.extend(cast(list[str], update["security_cves"]))
                collected_endpoints.extend(
                    str(row["endpoint_id"])
                    for row in cast(list[dict[str, object]], body["affected_endpoints"])
                )
                assert data["total_items"] == endpoint_count
                cursor = data["next_cursor"]
                if cursor is None:
                    break
                assert isinstance(cursor, str)
                first_cursor = first_cursor or cursor
                arguments["cursor"] = cursor
            else:
                pytest.fail("Impact continuation did not terminate")
            assert first_cursor is not None
            revision = "changed"
            stale = await client.call_tool(
                "action1_get_update_impact", {**arguments, "cursor": first_cursor}
            )
            assert stale.is_error
            assert_evidence(
                {
                    "error": {
                        "code": "caller_input",
                        "issues": [
                            {
                                "field": "cursor",
                                "requirement": "Source changed; restart without cursor.",
                            }
                        ],
                    }
                },
                stale.structured_content,
            )
    assert collected_cves == cves
    assert collected_endpoints == [str(i) for i in range(endpoint_count)]
    assert endpoint_offsets == list(range(max(1, endpoint_count)))
