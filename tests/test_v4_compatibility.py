"""Version-specific wire forms preserve public read evidence and failure boundaries."""

from copy import deepcopy

import httpx2
import pytest
from pydantic import JsonValue

from action1_mcp.action1_api.generated import operations
from action1_mcp.action1_api.generated.models import ApiRepositoryPackage, ApiSearchQuery
from action1_mcp.action1_api.transport import Action1Transport
from action1_mcp.adapters.updates import UpdateAdapter
from tests.support.action1_client import make_settings
from tests.support.http import mock_api, mock_mcp
from tests.support.public_contracts import assert_evidence


def schedule() -> dict[str, JsonValue]:
    return {
        "id": "schedule-1",
        "type": "AutomationSchedule",
        "configuration": {
            "id": "schedule-1",
            "organization_id": "org-1",
            "type": "AutomationScheduleConfiguration",
            "name": "Patch ring",
            "retry_minutes": "60",
            "settings": "ENABLED DAILY AT:04-00-00",
            "settings_timezone": "LOCALTIME",
            "actions": [
                {"id": "action-1", "name": "Restart", "template_id": "reboot", "params": []}
            ],
        },
        "endpoints": [{"id": "group-1", "type": "EndpointGroup"}],
        "status": {"last_run": "2026-11-01_04-00-00", "next_run": None},
    }


@pytest.mark.anyio
async def test_v4_schedule_definition_retains_configuration_targets_and_runtime_evidence() -> None:
    async with mock_mcp(
        "/automations/schedules/org-1/schedule-1",
        schedule(),
        version="4.0",
        query={"fields": "configuration,endpoints,status"},
    ) as client:
        result = await client.call_tool(
            "action1_get_automation_definition", {"automation_id": "schedule-1"}
        )
    assert not result.is_error
    assert_evidence(
        {
            "data": {
                "name": "Patch ring",
                "retry_minutes": 60,
                "settings_timezone": "LOCALTIME",
                "settings": "ENABLED DAILY AT:04-00-00",
                "last_run": "2026-11-01_04-00-00",
                "actions": [{"action_id": "action-1", "name": "Restart", "template_id": "reboot"}],
                "targets": [{"target_id": "group-1", "target_type": "EndpointGroup"}],
            }
        },
        result.structured_content,
    )


@pytest.mark.anyio
async def test_v4_schedule_page_preserves_continuation_and_unknown_times() -> None:
    async with mock_mcp(
        "/automations/schedules/org-1",
        {
            "items": [schedule()],
            "from": "0",
            "limit": "1",
            "total_items": "2",
        },
        version="4.0",
        query={"from": "0", "limit": "1", "fields": "configuration,endpoints,status"},
    ) as client:
        result = await client.call_tool("action1_list_automation_schedules", {"limit": 1})
    assert not result.is_error
    assert result.structured_content and result.structured_content["next_cursor"]
    assert_evidence(
        {
            "data": [{"id": "schedule-1", "name": "Patch ring", "last_run": "2026-11-01_04-00-00"}],
            "completeness": "partial",
        },
        result.structured_content,
    )


@pytest.mark.anyio
@pytest.mark.parametrize("nested", [False, True])
async def test_v4_instance_supports_deployed_flat_and_documented_nested_forms(nested: bool) -> None:
    payload: dict[str, JsonValue] = {"id": "run-1", "status": "Running", "percent_completed": "75"}
    if nested:
        payload["configuration"] = {"id": "run-1", "name": "Patch run", "retry_minutes": "60"}
    else:
        payload["name"] = "Patch run"
    async with mock_mcp("/automations/instances/org-1/run-1", payload, version="4.0") as client:
        result = await client.call_tool(
            "action1_get_automation_instance_status", {"instance_id": "run-1"}
        )
    assert not result.is_error
    assert_evidence(
        {"data": {"name": "Patch run", "upstream_status": "Running", "percent_completed": 75}},
        result.structured_content,
    )


@pytest.mark.anyio
async def test_v4_package_version_preserves_exact_evidence_and_cve_continuation() -> None:
    payload = {
        "id": "package-1",
        "name": "Browser",
        "type": "SoftwareRepositoryPackage",
        "versions": [
            {
                "id": "version-1",
                "configuration": {
                    "id": "version-1",
                    "version": "10.2",
                    "release_date": "2026-11-01",
                    "minimum_required_agent_version": "6.0",
                    "allow_x86_x64_on_arm": True,
                    "os": ["Windows 11 (26H2)"],
                },
                "security_severity": "None",
                "security_CVE": ",".join(f"CVE-2026-{i}" for i in range(1000, 2001)),
                "scoped_approvals": [
                    {"type": "Organization", "status": "Approved", "organization_id": "org-1"}
                ],
            }
        ],
    }

    def respond(request: httpx2.Request) -> httpx2.Response:
        assert request.url.path == "/api/4.0/software-repository/org-1/package-1"
        assert dict(request.url.params) == {"fields": "versions"}
        return httpx2.Response(200, json=payload)

    async with httpx2.AsyncClient(transport=mock_api(respond, version="4.0")) as http:
        reader = UpdateAdapter(Action1Transport(make_settings(), http))
        first = await reader.get_update_version("org-1", "package-1", "version-1")
        assert first.next_offset is not None
        rest = await reader.get_update_version(
            "org-1",
            "package-1",
            "version-1",
            cve_offset=first.next_offset,
            fingerprint=first.fingerprint,
        )
    assert first.data.version == "10.2" and first.data.release_date == "2026-11-01"
    assert first.data.minimum_agent_version == "6.0"
    assert first.data.security_severity == "Unspecified"
    assert first.data.scoped_approvals[0].status == "Approved"
    assert first.data.cves.total == 1001
    assert rest.next_offset is None


@pytest.mark.anyio
@pytest.mark.parametrize("endpoint", [None, "endpoint-1"])
async def test_v4_missing_updates_accept_nested_app_and_flat_os_versions(
    endpoint: str | None,
) -> None:
    def respond(request: httpx2.Request) -> httpx2.Response:
        expected = (
            "/updates/org-1"
            if endpoint is None
            else "/endpoints/managed/org-1/endpoint-1/missing-updates"
        )
        assert request.url.path == "/api/4.0" + expected
        return httpx2.Response(
            200,
            json={
                "items": [
                    {
                        "id": "app-1",
                        "name": "Browser",
                        "versions": [
                            {
                                "id": "v1",
                                "configuration": {"version": "10.2", "release_date": "2026-11-01"},
                            }
                        ],
                    },
                    {
                        "id": "os-1",
                        "name": "OS update",
                        "versions": [
                            {"id": "v2", "version": "Latest", "release_date": "2026-10-01"}
                        ],
                    },
                ]
            },
        )

    async with httpx2.AsyncClient(transport=mock_api(respond, version="4.0")) as http:
        page = await UpdateAdapter(Action1Transport(make_settings(), http)).list_missing_updates(
            "org-1", endpoint_id=endpoint, released_since="2026-10-15"
        )
    assert [item.package_id for item in page.items] == ["app-1"]
    assert page.items[0].version == "10.2"


@pytest.mark.anyio
async def test_v4_search_translates_packages_without_rewriting_other_resource_evidence() -> None:
    def respond(_request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(
            200,
            json={
                "items": [
                    {
                        "id": "package-1",
                        "name": "Browser",
                        "type": "SoftwareRepositoryPackage",
                        "versions": [{"id": "v1", "configuration": {"version": "10.2"}}],
                    },
                    {
                        "id": "endpoint-1",
                        "name": "Host",
                        "type": "Endpoint",
                        "OS": "Windows 11 (26H2)",
                    },
                ]
            },
        )

    async with httpx2.AsyncClient(transport=mock_api(respond, version="4.0")) as http:
        results = await operations.search(
            Action1Transport(make_settings(), http),
            org_id="org-1",
            query=ApiSearchQuery(query="Browser"),
        )
    package = results.items[0]
    assert isinstance(package, ApiRepositoryPackage)
    assert package.versions is not None and package.versions[0].version == "10.2"
    assert results.items[1].name == "Host"


@pytest.mark.anyio
@pytest.mark.parametrize("invalid", ["shape", "conflict", "identity", "scope", "scalar", "status"])
async def test_v4_invalid_configuration_is_terminal_without_leaking_values(invalid: str) -> None:
    payload = deepcopy(schedule())
    config = payload["configuration"]
    assert isinstance(config, dict)
    if invalid == "shape":
        payload["configuration"] = "private-invalid"
    elif invalid == "conflict":
        payload["name"] = "private-conflict"
    elif invalid == "identity":
        config["id"] = "private-other-id"
    elif invalid == "scope":
        config["organization_id"] = "private-other-org"
    elif invalid == "scalar":
        config["name"] = 123
    else:
        payload["status"] = "private-invalid"
    async with mock_mcp(
        "/automations/schedules/org-1/schedule-1", payload, version="4.0"
    ) as client:
        result = await client.call_tool(
            "action1_get_automation_definition", {"automation_id": "schedule-1"}
        )
    assert result.is_error
    assert_evidence(
        {"error": {"code": "upstream_contract", "terminal": True}}, result.structured_content
    )
    assert "private-" not in str(result)


@pytest.mark.anyio
async def test_v4_report_cells_are_not_interpreted_as_versioned_envelopes() -> None:
    payload = {
        "items": [
            {
                "fields": {
                    "configuration": "ordinary report cell",
                    "status": {"name": "ordinary status"},
                }
            }
        ]
    }

    def respond(_request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(200, json=payload)

    async with httpx2.AsyncClient(transport=mock_api(respond, version="4.0")) as http:
        result = await Action1Transport(make_settings(), http).get_json_object(
            "/reportdata/org-1/report-1/data"
        )
    assert result == payload
