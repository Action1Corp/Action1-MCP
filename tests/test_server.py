from collections.abc import Mapping
from typing import cast

import anyio
import pytest
from mcp import Client
from mcp.server.mcpserver.context import Context
from mcp.types import CallToolResult, TextContent

from action1_mcp.config import Settings
from action1_mcp.exceptions import (
    Action1MCPError,
    Action1ObjectAmbiguous,
    RateLimited,
    ReadinessValidationFailed,
    UpstreamUnavailable,
)
from action1_mcp.mcp_contract import Action1MCPServer
from action1_mcp.mcp_cursors import CursorCodec
from action1_mcp.mcp_models.selections import OrganizationUpdates
from action1_mcp.mcp_tools.validation import (
    CallerInputError,
)
from action1_mcp.server import create_server
from tests.support.public_contracts import settings as server_settings
from tests.support.server import (
    AutomationFixture,
    DelayedContextReader,
    EndpointFixture,
    OrganizationCatalog,
    ReportFixture,
    StubContextReader,
    UpdateFixture,
    VulnerabilityFixture,
    create_test_server,
    make_failing_endpoint_reader,
)


class TransientReadinessContextReader(StubContextReader):
    def __init__(self, initial_error: Action1MCPError) -> None:
        self.initial_error = initial_error
        self.calls = 0
        self.initial_started = anyio.Event()
        self.release_initial = anyio.Event()
        self.replacement_started = anyio.Event()
        self.release_replacement = anyio.Event()

    async def validate_readiness(self) -> tuple[str, ...]:
        self.calls += 1
        if self.calls == 1:
            self.initial_started.set()
            await self.release_initial.wait()
            raise self.initial_error
        self.replacement_started.set()
        await self.release_replacement.wait()
        return ("org-1",)


@pytest.mark.anyio
async def test_shutdown_cancels_readiness_before_closing_the_shared_client(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = server_settings()
    context_reader = DelayedContextReader()
    closed = False

    class CloseTrackingApiClient:
        def __init__(self, settings: Settings) -> None:
            del settings

        async def close(self) -> None:
            nonlocal closed
            assert context_reader.cancelled.is_set()
            closed = True

    monkeypatch.setattr("action1_mcp.server.Action1Transport", CloseTrackingApiClient)
    server = create_server(
        settings,
        endpoint_reader=EndpointFixture(),
        context_reader=context_reader,
        update_reader=UpdateFixture(),
        vulnerability_reader=VulnerabilityFixture(),
        report_reader=ReportFixture(),
        automation_reader=AutomationFixture(),
    )

    async with Client(server) as client:
        await context_reader.started.wait()
        result = await client.call_tool("action1_get_connection_info", {})

    assert not result.is_error
    assert closed


@pytest.mark.anyio
async def test_data_tools_fail_closed_after_readiness_stops() -> None:
    settings = server_settings()
    endpoint_reader = EndpointFixture()
    server = create_test_server(settings, endpoint_reader)

    async with Client(server):
        pass

    result = await server.call_tool("action1_list_endpoints", {"org_id": "org-1"})

    assert isinstance(result, CallToolResult)
    assert result.is_error
    assert cast(dict[str, object], result.structured_content) == {
        "error": {
            "code": "readiness",
            "operation": "action1_list_endpoints",
            "terminal": True,
        }
    }
    assert endpoint_reader.list_endpoints.await_count == 0


@pytest.mark.anyio
async def test_concurrent_data_tools_share_pending_readiness() -> None:
    settings = server_settings()
    context_reader = DelayedContextReader()
    endpoint_reader = EndpointFixture()
    results: list[CallToolResult] = []

    async def call_data_tool(client: Client) -> None:
        result = await client.call_tool("action1_list_endpoints", {"org_id": "org-1"})
        assert isinstance(result, CallToolResult)
        results.append(result)

    async with Client(create_test_server(settings, endpoint_reader, context_reader)) as client:
        await context_reader.started.wait()
        async with anyio.create_task_group() as task_group:
            task_group.start_soon(call_data_tool, client)
            task_group.start_soon(call_data_tool, client)
            await anyio.sleep(0)
            assert context_reader.calls == 1
            assert endpoint_reader.list_endpoints.await_count == 0
            context_reader.release.set()

    assert len(results) == 2
    assert endpoint_reader.list_endpoints.await_count == 2
    assert all(not result.is_error for result in results)


@pytest.mark.anyio
async def test_cancelling_one_data_tool_waiter_does_not_cancel_shared_readiness() -> None:
    settings = server_settings()
    context_reader = DelayedContextReader()
    endpoint_reader = EndpointFixture()

    async def wait_for_data_tool(client: Client) -> None:
        await client.call_tool("action1_list_endpoints", {"org_id": "org-1"})

    async with Client(create_test_server(settings, endpoint_reader, context_reader)) as client:
        await context_reader.started.wait()
        async with anyio.create_task_group() as task_group:
            task_group.start_soon(wait_for_data_tool, client)
            await anyio.sleep(0)
            task_group.cancel_scope.cancel()
        assert context_reader.calls == 1
        assert not context_reader.cancelled.is_set()
        context_reader.release.set()
        result = await client.call_tool("action1_list_endpoints", {"org_id": "org-1"})

    assert not result.is_error
    assert endpoint_reader.list_endpoints.await_count == 1


@pytest.mark.anyio
async def test_transient_readiness_failure_retries_without_restart() -> None:
    initial_error = UpstreamUnavailable("temporary startup outage")
    settings = server_settings()
    context_reader = TransientReadinessContextReader(initial_error)
    endpoint_reader = EndpointFixture()
    results: list[CallToolResult] = []

    async def call_data_tool(client: Client) -> None:
        result = await client.call_tool("action1_list_endpoints", {"org_id": "org-1"})
        assert isinstance(result, CallToolResult)
        results.append(result)

    async with Client(create_test_server(settings, endpoint_reader, context_reader)) as client:
        await context_reader.initial_started.wait()
        async with anyio.create_task_group() as task_group:
            task_group.start_soon(call_data_tool, client)
            await anyio.sleep(0)
            context_reader.release_initial.set()
        initial_result = results.pop()
        assert initial_result.is_error
        assert cast(dict[str, object], initial_result.structured_content) == {
            "error": {
                "code": "upstream_unavailable",
                "operation": "action1_list_endpoints",
                "retryable": True,
            }
        }
        assert context_reader.calls == 1
        assert endpoint_reader.list_endpoints.await_count == 0
        async with anyio.create_task_group() as task_group:
            task_group.start_soon(call_data_tool, client)
            task_group.start_soon(call_data_tool, client)
            with anyio.fail_after(2):
                await context_reader.replacement_started.wait()
            assert context_reader.calls == 2
            assert endpoint_reader.list_endpoints.await_count == 0
            context_reader.release_replacement.set()
    assert len(results) == 2
    assert endpoint_reader.list_endpoints.await_count == 2
    assert all(not result.is_error for result in results)


@pytest.mark.anyio
async def test_cursor_uses_validated_defaults_without_weakening_call_affinity() -> None:
    server = cast(Action1MCPServer, create_test_server(server_settings()))
    calls = 0

    async def page(
        ctx: Context[object, object],
        selection: OrganizationUpdates,
        org_id: str | None = None,
        query: str | None = None,
        include_details: bool = False,
        cursor: str | None = None,
        limit: int = 1,
    ) -> dict[str, str | int | None]:
        nonlocal calls
        calls += 1
        codec = CursorCodec.for_context(ctx)
        offset = codec.decode(cursor)
        return {"offset": offset, "next_cursor": codec.encode(offset + limit)}

    server.register(name="cursor_defaults")(page)
    server.register(name="other_cursor_tool")(page)
    async with Client(server) as client:
        first = await client.call_tool("cursor_defaults", {"selection": {"scope": "organization"}})
        assert not first.is_error and first.structured_content is not None
        cursor = first.structured_content["next_cursor"]
        equivalent = {
            "selection": {"scope": "organization", "sla_start_day": None, "only_latest": None},
            "org_id": None,
            "query": None,
            "include_details": False,
            "limit": 5,
            "cursor": cursor,
        }
        resumed = await client.call_tool("cursor_defaults", equivalent)
        assert not resumed.is_error and resumed.structured_content is not None
        assert resumed.structured_content["offset"] == 1
        omitted_again = await client.call_tool(
            "cursor_defaults",
            {
                "selection": {"scope": "organization"},
                "cursor": resumed.structured_content["next_cursor"],
            },
        )
        assert not omitted_again.is_error and omitted_again.structured_content is not None
        assert omitted_again.structured_content["offset"] == 6
        for changed in (
            {"org_id": "org-2"},
            {"query": "different"},
            {"include_details": True},
            {"selection": {"scope": "organization", "sla_start_day": 2}},
        ):
            assert (await client.call_tool("cursor_defaults", equivalent | changed)).is_error
        assert (await client.call_tool("other_cursor_tool", equivalent)).is_error
    assert calls == 3


@pytest.mark.anyio
async def test_terminal_readiness_failure_remains_blocking() -> None:
    settings = server_settings()
    context_reader = DelayedContextReader(
        ReadinessValidationFailed("configured organization is not accessible")
    )
    endpoint_reader = EndpointFixture()

    async with Client(create_test_server(settings, endpoint_reader, context_reader)) as client:
        await context_reader.started.wait()
        context_reader.release.set()
        first_result = await client.call_tool("action1_list_endpoints", {"org_id": "org-1"})
        second_result = await client.call_tool("action1_list_endpoints", {"org_id": "org-1"})

    assert first_result.is_error
    assert second_result.is_error
    assert context_reader.calls == 1
    assert endpoint_reader.list_endpoints.await_count == 0


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("raised_error", "expected_code", "expected_disposition"),
    [
        (Action1ObjectAmbiguous("sensitive internal detail"), "ambiguous", {"terminal": True}),
        (RateLimited(), "rate_limited", {"retryable": True}),
    ],
)
async def test_mcp_transport_exposes_safe_failure_categories_and_dispositions(
    raised_error: Exception,
    expected_code: str,
    expected_disposition: dict[str, object],
) -> None:
    settings = server_settings()
    endpoint_reader = make_failing_endpoint_reader(raised_error)

    async with Client(create_test_server(settings, endpoint_reader)) as client:
        result = await client.call_tool("action1_list_endpoints", {"org_id": "org-1"})

    assert result.is_error
    assert endpoint_reader.list_endpoints.await_count == 1
    error = cast(TextContent, result.content[0])
    assert error.text
    assert cast(dict[str, object], result.structured_content) == {
        "error": {
            "operation": "action1_list_endpoints",
            "code": expected_code,
            **expected_disposition,
        }
    }
    assert "sensitive internal detail" not in error.text


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("automatic", "name", "arguments"),
    [
        (
            False,
            "action1_list_endpoints",
            {"org_id": "org-1", "cursor": CursorCodec.for_call("other", {}).encode(1)},
        ),
        (False, "action1_list_endpoints", {"org_id": "org-2"}),
        (False, "action1_get_fleet_brief", {"org_ids": ["org-1", "org-2"]}),
        (
            True,
            "action1_list_endpoints",
            {"org_id": "org-1", "cursor": CursorCodec.for_call("other", {}).encode(1)},
        ),
    ]
    + [
        (automatic, name, arguments)
        for automatic in (False, True)
        for name, arguments in (
            (
                "action1_list_audit_events",
                {"time_from": "2026-02-30_00-00-00", "time_to": "2026-03-01_00-00-00"},
            ),
            (
                "action1_get_patch_readiness",
                {"group_ids": ["group-1"], "deadline": "2026-11-12"},
            ),
            ("action1_get_fleet_brief", {"org_ids": ["org-1", "org-1"]}),
        )
    ],
)
async def test_invalid_request_fails_before_readiness(
    automatic: bool, name: str, arguments: dict[str, object]
) -> None:
    settings = server_settings().model_copy(
        update={"allowed_org_ids": () if automatic else ("org-1",)}
    )
    context_reader = DelayedContextReader()
    endpoint_reader = EndpointFixture()

    async with Client(create_test_server(settings, endpoint_reader, context_reader)) as client:
        await context_reader.started.wait()
        with anyio.fail_after(3):
            result = await client.call_tool(name, arguments)
        context_reader.release.set()

    assert result.is_error
    assert endpoint_reader.list_endpoints.await_count == 0
    error = cast(dict[str, object], cast(dict[str, object], result.structured_content)["error"])
    assert error["operation"] == name
    assert error["code"] == "caller_input"
    assert error["terminal"] is True


@pytest.mark.anyio
async def test_omitted_organization_in_multi_org_scope_fails_before_readiness() -> None:
    settings = server_settings().model_copy(update={"allowed_org_ids": ("org-1", "org-2")})
    context_reader = DelayedContextReader()
    endpoint_reader = EndpointFixture()

    async with Client(create_test_server(settings, endpoint_reader, context_reader)) as client:
        await context_reader.started.wait()
        with anyio.fail_after(3):
            result = await client.call_tool("action1_list_endpoints", {})
        context_reader.release.set()

    assert result.is_error
    assert endpoint_reader.list_endpoints.await_count == 0
    assert cast(dict[str, object], result.structured_content) == {
        "error": {
            "operation": "action1_list_endpoints",
            "code": "caller_input",
            "terminal": True,
        }
    }


@pytest.mark.anyio
async def test_unexpected_tool_failure_remains_generic(
    caplog: pytest.LogCaptureFixture, capsys: pytest.CaptureFixture[str]
) -> None:
    error = CallerInputError("sensitive internal detail")
    settings = server_settings()

    async with Client(create_test_server(settings, make_failing_endpoint_reader(error))) as client:
        result = await client.call_tool("action1_list_endpoints", {"org_id": "org-1"})

    assert result.is_error
    error_content = cast(TextContent, result.content[0])
    assert error_content.text == "Error executing tool action1_list_endpoints"
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "sensitive internal detail" not in result.model_dump_json() + caplog.text + captured.err
    assert any(
        getattr(record, "operation", None) == "action1_list_endpoints"
        and getattr(record, "error_category", None) == "CallerInputError"
        and record.exc_info is None
        for record in caplog.records
    )


@pytest.mark.anyio
async def test_unexpected_request_validator_error_remains_generic(
    caplog: pytest.LogCaptureFixture, capsys: pytest.CaptureFixture[str]
) -> None:
    settings = server_settings()
    server = cast(Action1MCPServer, create_test_server(settings, EndpointFixture()))

    def broken_validator(_arguments: Mapping[str, object]) -> None:
        raise ValueError("sensitive internal detail")

    async def custom_tool() -> str:
        return "unreachable"

    server.register(name="action1_test_validator", validate_request=broken_validator)(custom_tool)
    async with Client(server) as client:
        result = await client.call_tool("action1_test_validator", {})

    assert result.is_error
    content = cast(TextContent, result.content[0])
    assert content.text == "Error executing tool action1_test_validator"
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "sensitive internal detail" not in result.model_dump_json() + caplog.text + captured.err
    assert any(
        getattr(record, "operation", None) == "action1_test_validator"
        and getattr(record, "error_category", None) == "ValueError"
        and record.exc_info is None
        for record in caplog.records
    )


@pytest.mark.anyio
@pytest.mark.parametrize("organization_count", [1, 2])
async def test_automatic_scope_is_resolved_before_connection_and_data_tools(
    organization_count: int,
) -> None:
    from action1_mcp.adapters.context import ContextAdapter

    configuration = server_settings().model_copy(update={"allowed_org_ids": ()})
    ids = [f"org-{index}" for index in range(organization_count)]
    context = ContextAdapter(OrganizationCatalog(ids), configuration)
    endpoints = EndpointFixture()
    async with Client(create_test_server(configuration, endpoints, context)) as client:
        connection = await client.call_tool("action1_get_connection_info", {})
        assert not connection.is_error
        assert connection.structured_content is not None
        assert connection.structured_content["allowed_org_ids"] == ids
        implicit = await client.call_tool("action1_list_endpoints", {})
        assert implicit.is_error == (organization_count != 1)
        explicit = await client.call_tool("action1_list_endpoints", {"org_id": ids[-1]})
        assert not explicit.is_error
        denied = await client.call_tool("action1_list_endpoints", {"org_id": "outside"})
        assert denied.is_error
        denied_fleet = await client.call_tool("action1_get_fleet_brief", {"org_ids": ["outside"]})
        assert denied_fleet.is_error
        assert endpoints.list_endpoints.await_count == (2 if organization_count == 1 else 1)
    assert configuration.allowed_org_ids == ()


@pytest.mark.anyio
async def test_failed_automatic_discovery_never_exposes_empty_scope_or_private_errors() -> None:
    from action1_mcp.adapters.context import ContextAdapter

    configuration = server_settings().model_copy(update={"allowed_org_ids": ()})
    source = OrganizationCatalog(["all"])
    endpoints = EndpointFixture()
    context = ContextAdapter(source, configuration)
    async with Client(create_test_server(configuration, endpoints, context)) as client:
        for name in ("action1_get_connection_info", "action1_list_endpoints"):
            result = await client.call_tool(name, {})
            assert result.is_error
            assert result.structured_content == {
                "error": {"code": "readiness", "operation": name, "terminal": True}
            }
        assert endpoints.list_endpoints.await_count == 0
