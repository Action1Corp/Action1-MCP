"""Resource boundaries preserve evidence, continuation, and safe failure behavior."""

import gzip
import json
from collections.abc import AsyncIterator
from typing import cast
from uuid import UUID

import anyio
import httpx2
import pytest
from mcp import Client
from mcp.types import Implementation, TextContent
from pydantic import JsonValue

from action1_mcp.action1_api.response_body import bounded_response, response_object
from action1_mcp.action1_api.transport import Action1Transport
from action1_mcp.adapters.automations import AutomationAdapter
from action1_mcp.adapters.context import ContextAdapter
from action1_mcp.exceptions import InvalidUpstreamResponse
from action1_mcp.limits import (
    MAX_EVIDENCE_MEMBERS,
    MAX_EVIDENCE_TEXT,
    MAX_HTTP_BYTES,
    MAX_INPUT_TEXT,
    MAX_RESULT_BYTES,
    json_size,
)
from action1_mcp.mcp_models.automations import AutomationDefinition
from action1_mcp.mcp_models.context import Action1ConnectionInfo
from action1_mcp.mcp_models.endpoints import EndpointSummary
from action1_mcp.mcp_models.reports import ReportFilters, ReportRunEvidence
from action1_mcp.mcp_models.results import ToolResult
from action1_mcp.mcp_models.vulnerabilities import VulnerabilitySeverityFilter
from action1_mcp.mcp_models.workflows import (
    Finding,
    FleetBrief,
    FleetEndpoints,
    FleetOrganizationBrief,
)
from action1_mcp.mcp_output import bounded_result
from action1_mcp.pagination import Page, bounded_page
from action1_mcp.workflows import OperationalWorkflowService
from tests.support.api_version import versioned_api
from tests.support.endpoints import make_endpoints_client
from tests.support.http import mock_api
from tests.support.public_contracts import settings
from tests.support.reports import make_reports_client
from tests.support.server import (
    DelayedContextReader,
    OrganizationCatalog,
    create_test_server,
    make_partial_inventory_reader,
)


class BodyStream(httpx2.AsyncByteStream):
    def __init__(self, chunks: list[bytes]) -> None:
        self.chunks = chunks
        self.consumed = 0
        self.closed = False

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for chunk in self.chunks:
            self.consumed += 1
            yield chunk

    async def aclose(self) -> None:
        self.closed = True


@pytest.mark.anyio
async def test_http_budget_accepts_its_limit_and_closes_the_first_oversized_chunk() -> None:
    accepted = BodyStream([b"x" * MAX_HTTP_BYTES])
    oversized = BodyStream([b"x" * (MAX_HTTP_BYTES + 1), b"do-not-read"])
    responses = iter((accepted, oversized))
    async with httpx2.AsyncClient(
        base_url="https://example.test",
        transport=httpx2.MockTransport(lambda _: httpx2.Response(200, stream=next(responses))),
    ) as client:
        response = await bounded_response(client, "GET", "/")
        assert len(response.content) == MAX_HTTP_BYTES and accepted.closed
        with pytest.raises(InvalidUpstreamResponse):
            await bounded_response(client, "GET", "/")
    assert oversized.closed and oversized.consumed == 1


@pytest.mark.anyio
async def test_compressed_response_cannot_bypass_decoded_budget() -> None:
    stream = BodyStream([gzip.compress(b"x" * (MAX_HTTP_BYTES + 1))])
    async with httpx2.AsyncClient(
        base_url="https://example.test",
        transport=httpx2.MockTransport(
            lambda _: httpx2.Response(200, headers={"content-encoding": "gzip"}, stream=stream)
        ),
    ) as client:
        with pytest.raises(InvalidUpstreamResponse):
            await bounded_response(client, "GET", "/")
    assert stream.closed


@pytest.mark.anyio
@pytest.mark.parametrize("encoding", ["gzip", "deflate"])
async def test_compressed_json_is_decoded_across_chunk_boundaries(encoding: str) -> None:
    import zlib

    encoded = (
        gzip.compress(b'{"items":[]}') if encoding == "gzip" else zlib.compress(b'{"items":[]}')
    )
    stream = BodyStream([encoded[:5], encoded[5:]])
    async with httpx2.AsyncClient(
        base_url="https://example.test",
        transport=httpx2.MockTransport(
            lambda _: httpx2.Response(200, headers={"content-encoding": encoding}, stream=stream)
        ),
    ) as client:
        assert response_object(await bounded_response(client, "GET", "/")) == {"items": []}
    assert stream.closed


@pytest.mark.anyio
@pytest.mark.parametrize("oversized_auth", [True, False])
async def test_production_oversized_response_is_terminal_and_value_free(
    oversized_auth: bool, caplog: pytest.LogCaptureFixture
) -> None:
    calls = 0
    stream = BodyStream([b"private-payload-marker" + b"x" * MAX_HTTP_BYTES])

    def handle(request: httpx2.Request) -> httpx2.Response:
        nonlocal calls
        calls += 1
        if request.url.path.endswith("/oauth2/token") and not oversized_auth:
            return httpx2.Response(200, json={"access_token": "token", "expires_in": 3_600})
        return httpx2.Response(200, stream=stream)

    async with httpx2.AsyncClient(
        base_url=str(settings().url), transport=versioned_api(handle)
    ) as http_client:
        api = Action1Transport(settings(), http_client)
        with pytest.raises(InvalidUpstreamResponse) as rejected:
            await api.get_json_object("/me")
    assert calls == (1 if oversized_auth else 2)
    assert stream.closed
    assert "private-payload-marker" not in str(rejected.value) + caplog.text


@pytest.mark.parametrize("field", ["text", "collection"])
def test_decoded_structure_is_bounded_before_wire_models(field: str) -> None:
    value = "x" * 65_536 if field == "text" else [0] * 2_000
    assert response_object(httpx2.Response(200, json={"value": value})) == {"value": value}
    oversized = "x" * 65_537 if field == "text" else [0] * 2_001
    with pytest.raises(InvalidUpstreamResponse):
        response_object(httpx2.Response(200, json={"value": oversized}))


def test_excessive_json_depth_and_node_count_fail_safely() -> None:
    deep = httpx2.Response(200, content=b"[" * 2_000 + b"0" + b"]" * 2_000)
    with pytest.raises(InvalidUpstreamResponse):
        response_object(deep)
    with pytest.raises(InvalidUpstreamResponse):
        response_object(httpx2.Response(200, json={"rows": [[0] * 1_000 for _ in range(21)]}))


@pytest.mark.parametrize("bound", ["bytes", "rows"])
def test_byte_prefix_preserves_filtered_source_offsets(bound: str) -> None:
    row = EndpointSummary(id="one", name="é" * 30)
    size = json_size([row])
    with pytest.raises(InvalidUpstreamResponse):
        bounded_page([row], offset=0, has_next=False, max_bytes=size - 1)
    page = bounded_page(
        [None, row, None, EndpointSummary(id="two", name="two")],
        offset=7,
        has_next=False,
        max_bytes=size if bound == "bytes" else size * 3,
        limit=1 if bound == "rows" else 100,
    )
    assert page.items == [row] and page.next_offset == 10


@pytest.mark.anyio
async def test_chat_connection_pages_preserve_the_full_effective_scope() -> None:
    ids = [str(UUID(int=i)) for i in range(1_000)]
    configuration = settings().model_copy(update={"allowed_org_ids": ()})
    server = create_test_server(
        configuration,
        make_partial_inventory_reader(),
        ContextAdapter(OrganizationCatalog(ids), configuration),
    )
    chat = Implementation(name="claude-ai", version="1")
    async with Client(server, client_info=chat, mode="legacy") as client:
        received: list[str] = []
        arguments: dict[str, JsonValue] = {}
        while True:
            result = await client.call_tool("action1_get_connection_info", arguments)
            assert not result.is_error
            (block,) = result.content
            assert (
                isinstance(block, TextContent)
                and json.loads(block.text) == result.structured_content
            )
            info = Action1ConnectionInfo.model_validate_json(block.text)
            assert info.allowed_org_ids
            received.extend(info.allowed_org_ids)
            if info.next_cursor is None:
                break
            assert len(received) < len(ids)
            arguments["cursor"] = info.next_cursor
        assert arguments and received == ids
        audit = await client.call_tool(
            "action1_list_audit_events",
            {"time_from": "2026-08-01_00-00-00", "time_to": "2026-08-28_23-59-59"},
        )
        assert not audit.is_error and audit.structured_content
        assert audit.structured_content["org_ids"] == [ids[0]]
        assert str(len(ids)) in str(audit.structured_content["warnings"])


@pytest.mark.anyio
async def test_chat_text_preserves_paginated_evidence() -> None:
    rows = [EndpointSummary(id=str(i), name='節"' * 300) for i in range(25)]

    async def inventory(_org: str, *, offset: int, **_filters: object) -> Page[EndpointSummary]:
        return bounded_page(rows[offset:], offset=offset, has_next=False, total_items=len(rows))

    reader = make_partial_inventory_reader()
    reader.list_endpoints.side_effect = inventory
    server = create_test_server(settings(), reader)
    chat = Implementation(name="claude-ai", version="0.1.0")
    async with Client(server, client_info=chat, mode="legacy") as client:
        received: list[EndpointSummary] = []
        arguments: dict[str, JsonValue] = {}
        for _ in range(3):
            result = await client.call_tool("action1_list_endpoints", arguments)
            assert not result.is_error
            assert (
                len(result.model_dump_json(by_alias=True, exclude_none=True).encode())
                <= MAX_RESULT_BYTES
            )
            (block,) = result.content
            assert isinstance(block, TextContent)
            assert json.loads(block.text) == result.structured_content
            page = ToolResult[list[EndpointSummary]].model_validate_json(block.text)
            received.extend(page.data)
            if page.next_cursor is None:
                break
            arguments["cursor"] = page.next_cursor
        else:
            pytest.fail("chat continuation did not terminate")
        assert arguments and received == rows


@pytest.mark.anyio
async def test_chat_report_preserves_filters_and_every_row_across_byte_limits() -> None:
    rows = [{"id": str(i), "fields": {"Name": "x" * 900}} for i in range(50)]
    query = "節" * MAX_INPUT_TEXT

    def respond(request: httpx2.Request) -> httpx2.Response:
        offset = int(request.url.params["from"])
        return httpx2.Response(200, json={"items": rows[offset:], "total_items": str(len(rows))})

    async with (
        make_reports_client(mock_api(respond)) as reader,
        Client(
            create_test_server(settings(), report_reader=reader),
            client_info=Implementation(name="claude-ai", version="1"),
            mode="legacy",
        ) as client,
    ):
        received: list[str] = []
        arguments: dict[str, JsonValue] = {"report_id": "r", "query": query}
        while True:
            result = await client.call_tool("action1_get_report_snapshot", arguments)
            assert not result.is_error
            (block,) = result.content
            assert (
                isinstance(block, TextContent)
                and json.loads(block.text) == result.structured_content
            )
            page = ToolResult[ReportRunEvidence].model_validate_json(block.text)
            assert page.data.applied_filters.query == query
            assert page.data.rows and page.total_items == len(rows)
            received.extend(row.row_id for row in page.data.rows)
            if page.next_cursor is None:
                break
            assert len(received) < len(rows)
            arguments["cursor"] = page.next_cursor
        assert received == [row["id"] for row in rows]


@pytest.mark.anyio
async def test_chat_definition_keeps_settings_and_marks_capped_collections() -> None:
    schedule = "節" * MAX_EVIDENCE_TEXT
    actions: list[dict[str, JsonValue]] = [
        {"id": str(i), "name": "x" * 1900, "template_id": "reboot", "params": []} for i in range(7)
    ]
    targets = [{"id": str(i) + "g" * 1900, "type": "EndpointGroup"} for i in range(7)]

    def respond(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(
            200,
            json={
                "id": "a",
                "name": "Patch",
                "settings": schedule,
                "actions": actions,
                "endpoints": targets,
            },
        )

    async with httpx2.AsyncClient(transport=mock_api(respond)) as http:
        reader = AutomationAdapter(Action1Transport(settings(), http))
        server = create_test_server(settings(), automation_reader=reader)
        chat = Implementation(name="claude-ai", version="1")
        async with Client(server, client_info=chat, mode="legacy") as client:
            result = await client.call_tool(
                "action1_get_automation_definition", {"automation_id": "a"}
            )
    assert not result.is_error
    page = ToolResult[AutomationDefinition].model_validate(result.structured_content)
    assert page.completeness == "partial" and page.next_cursor is None
    assert page.data.settings == schedule
    assert page.data.actions_partial and 0 < len(page.data.actions) < len(actions)
    assert page.data.targets_partial and 0 < len(page.data.targets) < len(targets)


@pytest.mark.anyio
async def test_code_client_receives_evidence_only_in_structured_content() -> None:
    server = create_test_server(settings(), make_partial_inventory_reader())
    code = Implementation(name="claude-code", version="1")
    async with Client(server, client_info=code, mode="legacy") as client:
        result = await client.call_tool("action1_list_endpoints", {})
    assert result.structured_content is not None
    page = ToolResult[list[EndpointSummary]].model_validate(result.structured_content)
    (block,) = result.content
    assert isinstance(block, TextContent)
    assert page.result_id in block.text and page.data[0].name not in block.text
    assert page.next_cursor and page.next_cursor not in block.text


def test_complete_result_budget_includes_protocol_and_text() -> None:
    evidence = ToolResult[dict[str, JsonValue]](
        data={"rows": ["é" * 2_000 for _ in range(16)], "padding": ""},
    )
    result = bounded_result("test", evidence)
    size = len(result.model_dump_json(by_alias=True, exclude_none=True).encode())
    padding = "x" * (MAX_RESULT_BYTES - size)
    evidence.data["padding"] = padding
    result = bounded_result("test", evidence)
    assert (
        len(result.model_dump_json(by_alias=True, exclude_none=True).encode()) == MAX_RESULT_BYTES
    )
    evidence.data["padding"] = padding + "x"
    with pytest.raises(InvalidUpstreamResponse):
        bounded_result("test", evidence)


@pytest.mark.anyio
@pytest.mark.parametrize("kind", ["software", "report"])
async def test_filtered_final_pages_resume_without_losing_evidence(kind: str) -> None:
    rows: list[dict[str, JsonValue]] = [
        {
            "id": str(index),
            "fields": {"Name": "é" * 1_900},
            "response_type": ("cache", "live", None)[index % 3],
        }
        for index in range(30)
    ]

    def handle(request: httpx2.Request) -> httpx2.Response:
        if request.url.path.endswith("/oauth2/token"):
            return httpx2.Response(200, json={"access_token": "token", "expires_in": 3_600})
        assert request.url.params["limit"] == ("20" if kind == "software" else "50")
        assert request.url.params["live_only"] == "yes"
        offset = int(request.url.params.get("from", "0"))
        return httpx2.Response(200, json={"items": rows[offset:], "total_items": "30"})

    offset: int | None = 0
    identities: list[str] = []
    async with (
        make_endpoints_client(versioned_api(handle)) as endpoints,
        make_reports_client(versioned_api(handle)) as reports,
    ):
        for _ in range(10):
            assert offset is not None
            if kind == "software":
                page = await endpoints.list_software_inventory(
                    "org-1", live_only=True, offset=offset
                )
                identities.extend(item.row_id for item in page.items)
                assert page.total_items is None
                offset = page.next_offset
            else:
                snapshot = await reports.run_report(
                    "org-1", "r", filters=ReportFilters(live_only=True), offset=offset
                )
                identities.extend(item.row_id for item in snapshot.data.rows)
                assert snapshot.data.returned.live == len(snapshot.data.rows)
                assert snapshot.total_items is None
                offset = snapshot.next_offset
            if offset is None:
                break
        else:
            pytest.fail("bounded continuation failed to finish")
    assert identities == [str(i) for i in range(30) if i % 3 == 1]


@pytest.mark.anyio
async def test_oversized_input_is_rejected_before_readiness_without_value_echo() -> None:
    context = DelayedContextReader()
    async with Client(
        create_test_server(settings(), make_partial_inventory_reader(), context)
    ) as client:
        with anyio.fail_after(1):
            rejected = await client.call_tool(
                "action1_get_endpoint",
                {"selection": {"kind": "name", "endpoint_name": "private" * MAX_INPUT_TEXT}},
            )
        assert rejected.is_error
        assert "private" not in str(rejected)
        context.release.set()


@pytest.mark.anyio
async def test_nonpaginated_snapshot_marks_unreturned_organizations_partial(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def brief(
        _self: OperationalWorkflowService,
        org_ids: tuple[str, ...],
        *,
        window_days: int,
        severity: VulnerabilitySeverityFilter,
        include_unknown: bool,
    ) -> FleetBrief:
        return FleetBrief(
            window_days=window_days,
            organizations=tuple(
                FleetOrganizationBrief(
                    org_id=org_id,
                    endpoints=FleetEndpoints(
                        total=20,
                        sampled=20,
                        disconnected=Finding(
                            count=20, ids=tuple(f"{i}:" + "x" * 1_000 for i in range(20))
                        ),
                        stale=Finding(count=0, ids=()),
                        reboot=Finding(count=0, ids=()),
                        unknown=Finding(count=0, ids=()),
                    ),
                )
                for org_id in org_ids
            ),
        )

    monkeypatch.setattr(OperationalWorkflowService, "get_fleet_brief", brief)
    configured = settings().model_copy(update={"allowed_org_ids": ("org-1", "org-2")})
    async with Client(
        create_test_server(configured, make_partial_inventory_reader()),
        client_info=Implementation(name="claude-ai", version="1"),
        mode="legacy",
    ) as client:
        result = await client.call_tool("action1_get_fleet_brief", {"org_ids": ["org-1", "org-2"]})
    assert not result.is_error
    evidence = cast(dict[str, JsonValue], result.structured_content)
    (block,) = result.content
    assert isinstance(block, TextContent) and json.loads(block.text) == evidence
    assert evidence["completeness"] == "partial"
    assert evidence["next_cursor"] is None
    assert evidence["org_ids"] == ["org-1"]
    data = cast(dict[str, JsonValue], evidence["data"])
    assert data["partial"] is True
    organizations = cast(list[dict[str, JsonValue]], data["organizations"])
    assert len(organizations) == 1
    endpoints = FleetEndpoints.model_validate(organizations[0]["endpoints"])
    assert endpoints.disconnected.count == 20


def test_protocol_result_enforces_evidence_field_and_collection_bounds() -> None:
    rows: list[JsonValue] = [None] * MAX_EVIDENCE_MEMBERS
    evidence = ToolResult[dict[str, JsonValue]](
        data={"text": "x" * MAX_EVIDENCE_TEXT, "rows": rows},
    )
    bounded_result("test", evidence)
    evidence.data["text"] = "x" * (MAX_EVIDENCE_TEXT + 1)
    with pytest.raises(InvalidUpstreamResponse, match="field budget"):
        bounded_result("test", evidence)
    evidence.data["text"] = "x" * MAX_EVIDENCE_TEXT
    evidence.data["rows"] = [*rows, None]
    with pytest.raises(InvalidUpstreamResponse, match="field budget"):
        bounded_result("test", evidence)
