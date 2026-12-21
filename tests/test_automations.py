from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

import httpx2
import pytest

from action1_mcp.action1_api.transport import Action1Transport
from action1_mcp.adapters.automations import AutomationAdapter
from action1_mcp.exceptions import InvalidUpstreamResponse
from tests.support.action1_client import make_settings
from tests.support.http import mock_api


@asynccontextmanager
async def make_automation_client(
    transport: httpx2.AsyncBaseTransport,
) -> AsyncGenerator[AutomationAdapter]:
    settings = make_settings()
    async with httpx2.AsyncClient(
        base_url=str(settings.url),
        transport=transport,
    ) as http_client:
        yield AutomationAdapter(Action1Transport(settings, http_client))


@pytest.mark.anyio
async def test_automation_catalogs_preserve_supported_filters_and_evidence() -> None:
    observed: list[tuple[str, dict[str, str]]] = []

    def handle_request(request: httpx2.Request) -> httpx2.Response:
        observed.append(
            (
                request.url.raw_path.decode().split("?", maxsplit=1)[0],
                dict(request.url.params),
            )
        )
        if "/schedules/" in request.url.path:
            return httpx2.Response(
                200,
                json={
                    "items": [
                        {
                            "id": "automation-1",
                            "type": "AutomationSchedule",
                            "name": "Patch ring",
                            "retry_minutes": "60",
                            "actions": [{"name": "Reboot", "template_id": "reboot", "params": []}],
                            "last_run": "2026-08-27_08-00-00",
                        }
                    ],
                    "total_items": "8",
                    "next_page": "/next",
                },
            )
        return httpx2.Response(
            200,
            json={
                "items": [
                    {
                        "id": "instance-1",
                        "name": "Patch ring run",
                        "schedule": (
                            "https://app.eu.action1.com/api/3.0/API/automations/"
                            "schedules/org%2F1/automation-1"
                        ),
                        "status": "Running",
                        "percent_completed": "75",
                    }
                ],
                "next_page": "",
                "total_items": "1",
            },
        )

    async with make_automation_client(mock_api(handle_request)) as client:
        schedules = await client.list_schedules("org/1", query=" patch ", limit=1)
        instances = await client.list_instances("org/1", endpoint_id="endpoint/1", limit=1)

    assert observed == [
        (
            "/api/3.0/automations/schedules/org%2F1",
            {"from": "0", "limit": "1", "filter": "patch"},
        ),
        (
            "/api/3.0/automations/instances/org%2F1",
            {"from": "0", "limit": "1", "endpoint_id": "endpoint/1"},
        ),
    ]
    assert schedules.items[0].last_instance_id is None
    assert schedules.items[0].last_run == "2026-08-27_08-00-00"
    assert schedules.items[0].next_run is None
    assert schedules.total_items == 8
    assert schedules.next_offset is not None
    assert instances.items[0].definition_id == "automation-1"
    assert instances.items[0].percent_completed == 75
    assert instances.total_items == 1


@pytest.mark.anyio
async def test_exact_automation_reads_map_definition_details_and_deployments() -> None:
    observed_paths: list[str] = []

    def handle_request(request: httpx2.Request) -> httpx2.Response:
        path = request.url.raw_path.decode().split("?", maxsplit=1)[0]
        observed_paths.append(path)
        if path.endswith("/schedules/org%2F1/automation%2F1"):
            return httpx2.Response(
                200,
                json={
                    "id": "automation/1",
                    "type": "AutomationSchedule",
                    "name": "Browser patch",
                    "retry_minutes": "60",
                    "settings": "ENABLED WEEKLY:Mon AT:04-00-00",
                    "settings_timezone": "UTC",
                    "actions": [
                        {
                            "id": "action-1",
                            "name": "Legacy command",
                            "template_id": "run_command",
                            "params": {"command": "ignored"},
                        },
                        {
                            "name": "Reboot",
                            "template_id": "reboot",
                            "params": {"display_summary": "Incomplete stored parameters"},
                        },
                    ],
                    "endpoints": [{"id": "group-1", "type": "EndpointGroup"}],
                },
            )
        if path.endswith("/endpoint-results/endpoint%2F1/details"):
            return httpx2.Response(
                200,
                json={
                    "items": [
                        {
                            "id": "step-1",
                            "time": "2026-09-01_04-00-00",
                            "status": "Error",
                            "action_id": "action-1",
                            "action_name": "Deploy update",
                            "description": "MSI installation failed: secret details",
                        }
                    ]
                },
            )
        return httpx2.Response(
            200,
            json={
                "items": [
                    {
                        "id": "package-1",
                        "name": "Browser",
                        "version": "10",
                        "vendor": "Vendor",
                        "success_rate": 75,
                        "deployment_count": 3,
                        "failure_count": 1,
                        "excluded": "No",
                    }
                ],
                "total_items": "1",
            },
        )

    async with make_automation_client(mock_api(handle_request)) as client:
        definition = await client.get_automation_definition("org/1", "automation/1")
        details = await client.get_endpoint_details("org/1", "instance/1", "endpoint/1")
        deployments = await client.get_deployment_statuses("org/1", "automation/1")

    assert definition.last_instance_id is None
    assert definition.name == "Browser patch"
    assert definition.retry_minutes == 60
    assert definition.actions[0].template_id == "run_command"
    assert definition.actions[1].template_id == "reboot"
    assert definition.targets[0].target_id == "group-1"
    assert details.steps[0].failure_category == "install"
    assert details.steps[0].model_dump().get("description") is None
    assert deployments.data.statuses[0].success_rate == 75
    assert deployments.total_items == 1
    assert observed_paths == [
        "/api/3.0/automations/schedules/org%2F1/automation%2F1",
        "/api/3.0/automations/instances/org%2F1/instance%2F1/endpoint-results/endpoint%2F1/details",
        "/api/3.0/automations/schedules/org%2F1/automation%2F1/deployment-statuses",
    ]


@pytest.mark.anyio
async def test_schedule_definition_rejects_mismatched_identity() -> None:
    def handle_request(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(200, json={"id": "other", "name": "Schedule"})

    async with make_automation_client(mock_api(handle_request)) as client:
        with pytest.raises(InvalidUpstreamResponse):
            await client.get_automation_definition("org", "schedule")


@pytest.mark.anyio
@pytest.mark.parametrize("last_instance", ["/api/3.0/automations/instances/org-1/instance-2", None])
async def test_schedule_definition_preserves_the_recorded_instance(
    last_instance: str | None,
) -> None:
    def handle_request(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(
            200,
            json={
                "id": "automation-1",
                "name": "Schedule",
                **({"last_instance": last_instance} if last_instance else {}),
            },
        )

    async with make_automation_client(mock_api(handle_request)) as client:
        definition = await client.get_automation_definition("org-1", "automation-1")
    assert definition.last_instance_id == ("instance-2" if last_instance else None)


@pytest.mark.anyio
@pytest.mark.parametrize(
    "last_instance",
    ["/api/3.0/automations/instances/org-2/run", "/api/3.0/automations/schedules/org-1/run"],
)
async def test_schedule_definition_rejects_invalid_instance_references(last_instance: str) -> None:
    def handle_request(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(
            200, json={"id": "schedule", "name": "Schedule", "last_instance": last_instance}
        )

    async with make_automation_client(mock_api(handle_request)) as client:
        with pytest.raises(InvalidUpstreamResponse):
            await client.get_automation_definition("org-1", "schedule")


@pytest.mark.anyio
async def test_endpoint_results_separate_states_and_discard_descriptions() -> None:
    def handle_request(request: httpx2.Request) -> httpx2.Response:
        assert dict(request.url.params)["last_status"] == "Error"
        return httpx2.Response(
            200,
            json={
                "items": [
                    {
                        "id": "endpoint-1",
                        "endpoint_name": "Success",
                        "status": "Success",
                        "description": "Completed after waiting for maintenance window",
                    },
                    {
                        "id": "endpoint-2",
                        "endpoint_name": "Failure",
                        "status": "Error",
                        "description": "PowerShell script failed: secret body",
                    },
                    {
                        "id": "endpoint-3",
                        "endpoint_name": "Pending",
                        "status": "Running",
                        "percent_completed": "25",
                    },
                    {
                        "id": "endpoint-4",
                        "endpoint_name": "Offline",
                        "status": "Pending",
                        "description": "Endpoint has not responded in 24 hours",
                    },
                    {"id": "endpoint-5", "endpoint_name": "Unknown", "status": "Warning"},
                ],
                "next_page": "/next",
            },
        )

    async with make_automation_client(mock_api(handle_request)) as client:
        page = await client.list_endpoint_results("org-1", "instance/1", status="Error", limit=5)

    assert [item.state for item in page.items] == [
        "success",
        "failure",
        "pending",
        "offline_deferred",
        "unknown",
    ]
    assert page.items[1].failure_category == "script"
    assert page.items[3].failure_category == "offline"
    assert "description" not in page.items[1].model_dump()
    assert page.next_offset is not None
