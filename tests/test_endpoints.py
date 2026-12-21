import httpx2
import pytest
from mcp import Client
from mcp.types import TextContent
from pydantic import JsonValue

from action1_mcp.action1_api.transport import Action1Transport
from action1_mcp.exceptions import (
    Action1ObjectAmbiguous,
    Action1ObjectNotFound,
    InvalidAction1Request,
    InvalidUpstreamResponse,
)
from action1_mcp.limits import MAX_HTTP_BYTES
from action1_mcp.mcp_models.endpoints import EndpointSummary, GroupMember
from action1_mcp.mcp_models.results import ToolResult
from action1_mcp.server import create_server
from tests.support.endpoints import make_endpoints_client
from tests.support.http import mock_api, readiness_response, use_api
from tests.support.public_contracts import settings
from tests.support.server import create_test_server


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("tool", "filters"),
    [
        ("action1_list_endpoints", {"query": "Node"}),
        ("action1_list_endpoints", {"query": "Node", "group_id": "group-1"}),
        ("action1_list_group_members", {"group_id": "group-1"}),
    ],
)
async def test_dense_endpoint_pages_resume_at_first_unreturned_row(
    tool: str, filters: dict[str, JsonValue]
) -> None:
    groups: list[JsonValue] = [f"Group{i}" for i in range(210)]
    rows: list[dict[str, JsonValue]] = [
        {"id": str(i), "name": f"Node{i}", "AD_security_groups": groups, "added_via": "manual"}
        for i in range(99)
    ]
    rows.append(
        {
            "id": "99",
            "name": "Node99",
            "added_via": "manual",
            "agent_install_date": 0,
            "last_seen": "",
            "last_boot_time": "",
            "online_status": "UNDEFINED",
            "reboot_required": "",
        }
    )
    args = {**filters, "limit": 1}
    reads = 0

    def respond(request: httpx2.Request) -> httpx2.Response:
        nonlocal reads
        if request.url.path.endswith("/group-1"):
            return httpx2.Response(200, json={"id": "group-1", "name": "Group"})
        reads += 1
        assert request.url.path.endswith("/contents" if "group_id" in filters else "/managed/org-1")
        params = request.url.params
        offset, limit = int(params["from"]), int(params["limit"])
        assert limit == args["limit"]
        if "query" in filters:
            assert params["filter"] == "Node"
        return httpx2.Response(
            200,
            json={
                "items": rows[offset : offset + limit],
                "source_count": 0,
                "total_items": "100",
                "next_page": "/next" if offset + limit < len(rows) else "",
            },
        )

    async with (
        make_endpoints_client(mock_api(respond)) as reader,
        Client(create_test_server(settings(), reader)) as client,
    ):

        async def read_page() -> ToolResult[list[EndpointSummary]] | ToolResult[list[GroupMember]]:
            before = reads
            result = await client.call_tool(tool, args)
            assert not result.is_error
            assert reads == before + 1
            if tool == "action1_list_group_members":
                members = ToolResult[list[GroupMember]].model_validate(result.structured_content)
                assert all(row.added_via == "manual" for row in members.data)
                return members
            return ToolResult[list[EndpointSummary]].model_validate(result.structured_content)

        single = await read_page()
        assert [row.id for row in single.data] == ["0"]
        args["limit"] = 100
        ids: list[str] = []
        while True:
            page = await read_page()
            assert page.total_items == 100 and page.data
            ids.extend(row.id for row in page.data)
            if page.next_cursor is None:
                break
            assert len(ids) < len(rows)
            args["cursor"] = page.next_cursor
        assert "cursor" in args
        assert ids == [str(i) for i in range(100)]
        last = page.data[-1]
        assert last.agent_install_date is last.last_seen is last.last_boot_time is None
        assert last.online_status is last.reboot_required is None


@pytest.mark.anyio
async def test_endpoint_total_includes_rows_deferred_by_the_node_budget() -> None:
    def respond(request: httpx2.Request) -> httpx2.Response:
        rows = [
            {"id": str(i), "name": "Node", "AD_security_groups": ["Group"] * 1000}
            for i in range(20)
        ]
        return httpx2.Response(200, json={"items": rows, "total_items": "19"})

    async with make_endpoints_client(mock_api(respond)) as reader:
        with pytest.raises(InvalidUpstreamResponse):
            await reader.list_endpoints("org-1")


@pytest.mark.anyio
@pytest.mark.parametrize(
    "invalid",
    [
        {"AD_security_groups": "Support"},
        {"extra": [[0] * 1000] * 21},
        {"last_seen": False},
        {"agent_install_date": 1},
        {"last_boot_time": 0.0},
        {"online_status": "Unavailable"},
        {"reboot_required": "Unknown"},
    ],
)
async def test_invalid_first_endpoint_cannot_be_skipped(invalid: dict[str, object]) -> None:
    def respond(request: httpx2.Request) -> httpx2.Response:
        row = {"id": "one", "name": "First", **invalid}
        return httpx2.Response(200, json={"items": [row, {"id": "two", "name": "Second"}]})

    async with make_endpoints_client(mock_api(respond)) as reader:
        with pytest.raises(InvalidUpstreamResponse):
            await reader.list_endpoints("org-1")


@pytest.mark.anyio
async def test_online_filter_continues_past_unconfirmed_status() -> None:
    def respond(request: httpx2.Request) -> httpx2.Response:
        offset = int(request.url.params["from"])
        assert request.url.params["online_status"] == "ERROR"
        row = {"id": str(offset), "name": "Node", "online_status": "ERROR"}
        if offset == 0:
            row["last_seen"] = "0"
        return httpx2.Response(
            200,
            json={"items": [row], "total_items": "2", "next_page": "/next" if not offset else ""},
        )

    async with (
        make_endpoints_client(mock_api(respond)) as reader,
        Client(create_test_server(settings(), reader)) as client,
    ):
        args = {"online_status": "ERROR", "limit": 1}
        first = await client.call_tool("action1_list_endpoints", args)
        page = ToolResult[list[EndpointSummary]].model_validate(first.structured_content)
        assert not page.data and page.next_cursor and page.total_items is None
        last = await client.call_tool(
            "action1_list_endpoints", {**args, "cursor": page.next_cursor}
        )
        page = ToolResult[list[EndpointSummary]].model_validate(last.structured_content)
        assert [row.id for row in page.data] == ["1"]
        assert page.next_cursor is None and page.total_items is None and page.warnings


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("during_discovery", "limit", "can_reduce"),
    [(False, 100, True), (False, 1, False), (True, 100, False)],
)
async def test_oversized_inventory_recommends_only_reducible_limits(
    monkeypatch: pytest.MonkeyPatch, during_discovery: bool, limit: int, can_reduce: bool
) -> None:
    def respond(request: httpx2.Request) -> httpx2.Response:
        if not (during_discovery and request.url.path.endswith("/organizations")):
            if ready := readiness_response(request):
                return ready
        return httpx2.Response(200, content=b"x" * (MAX_HTTP_BYTES + 1))

    configuration = settings()
    async with httpx2.AsyncClient(transport=mock_api(respond)) as http:
        use_api(monkeypatch, Action1Transport(configuration, http))
        async with Client(create_server(configuration)) as client:
            result = await client.call_tool("action1_list_endpoints", {"limit": limit})
    assert result.is_error and result.structured_content
    error = result.structured_content["error"]
    assert isinstance(error, dict) and error["code"] == "upstream_contract"
    assert error["terminal"] and ("recovery" in error) == can_reduce
    if can_reduce:
        (block,) = result.content
        assert isinstance(block, TextContent) and error["recovery"] in block.text


@pytest.mark.anyio
async def test_list_endpoints_uses_documented_filters_and_group_route() -> None:
    observed_path = ""
    observed_query: dict[str, str] = {}

    def handle_request(request: httpx2.Request) -> httpx2.Response:
        nonlocal observed_path, observed_query
        if request.url.path.endswith("/group-1"):
            return httpx2.Response(200, json={"id": "group-1", "name": "Group"})
        observed_path = request.url.path
        observed_query = dict(request.url.params)
        return httpx2.Response(200, json={"items": [], "next_page": ""})

    async with make_endpoints_client(mock_api(handle_request)) as client:
        await client.list_endpoints(
            "org-1",
            status="Disconnected",
            platform="Windows",
            online_status="ERROR",
            update_status="WARNING",
            vulnerability_status="ERROR",
            reboot_required="Yes",
            group_id="group-1",
            name_query=" server ",
        )

    assert observed_path.endswith("/endpoints/groups/org-1/group-1/contents")
    assert observed_query == {
        "from": "0",
        "limit": "50",
        "status": "Disconnected",
        "OS": "Windows",
        "online_status": "ERROR",
        "update_status": "WARNING",
        "vulnerability_status": "ERROR",
        "reboot_required": "Yes",
        "filter": "server",
    }


@pytest.mark.anyio
async def test_resolve_endpoint_name_returns_one_exact_match() -> None:
    def handle_request(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(
            200,
            json={
                "items": [
                    {"id": "endpoint-1", "name": "WS-104", "status": "Connected"},
                    {"id": "endpoint-2", "name": "WS-104-old", "status": "Disconnected"},
                ],
                "next_page": "",
            },
        )

    async with make_endpoints_client(mock_api(handle_request)) as client:
        endpoint = await client.resolve_endpoint_name("org-1", "ws-104")

    assert endpoint.id == "endpoint-1"


@pytest.mark.parametrize(
    ("items", "next_page", "expected_exception", "expected_message"),
    [
        ([], "", Action1ObjectNotFound, "not found"),
        (
            [{"id": "endpoint-2", "name": "WS-104-old"}],
            "/next",
            Action1ObjectAmbiguous,
            "ambiguous",
        ),
        (
            [
                {"id": "endpoint-1", "name": "WS-104"},
                {"id": "endpoint-2", "name": "ws-104"},
            ],
            "",
            Action1ObjectAmbiguous,
            "ambiguous",
        ),
    ],
)
@pytest.mark.anyio
async def test_resolve_endpoint_name_rejects_missing_or_ambiguous(
    items: list[dict[str, str]],
    next_page: str,
    expected_exception: type[Exception],
    expected_message: str,
) -> None:
    def handle_request(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(200, json={"items": items, "next_page": next_page})

    async with make_endpoints_client(mock_api(handle_request)) as client:
        with pytest.raises(expected_exception, match=expected_message):
            await client.resolve_endpoint_name("org-1", "WS-104")


@pytest.mark.anyio
async def test_get_endpoint_rejects_mismatched_upstream_id() -> None:
    def handle_request(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(200, json={"id": "wrong-endpoint", "name": "Wrong"})

    async with make_endpoints_client(mock_api(handle_request)) as client:
        with pytest.raises(InvalidUpstreamResponse, match="does not match"):
            await client.get_endpoint("org-1", "requested-endpoint")


@pytest.mark.anyio
async def test_software_source_labels_outside_mcp_vocabulary_remain_unknown() -> None:
    status = "Calculating..."

    def respond(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(
            200,
            json={
                "items": [
                    {
                        "id": "row",
                        "fields": {
                            "Name": "Example",
                            "Platform": "",
                            "Update Status": status,
                        },
                    }
                ]
            },
        )

    async with make_endpoints_client(mock_api(respond)) as client:
        page = await client.list_software_inventory("org-1")
        status = "unsupported-status"
        with pytest.raises(InvalidUpstreamResponse):
            await client.list_software_inventory("org-1")
    assert page.items[0].platform is page.items[0].update_status is None


@pytest.mark.anyio
async def test_critical_update_status_does_not_block_installed_software() -> None:
    def respond(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(
            200,
            json={
                "items": [
                    {
                        "id": status,
                        "fields": {
                            "Name": "Browser",
                            "Version": "1.0",
                            "Vendor": "Vendor",
                            "Install Type": "MSIX",
                            "Update Status": status,
                        },
                    }
                    for status in (
                        "Critical Update Available",
                        "Important Update Available",
                        "Moderate Update Available",
                    )
                ],
                "total_items": "3",
                "next_page": "",
            },
        )

    async with make_endpoints_client(mock_api(respond)) as reader:
        page = await reader.list_installed_software("org-1", "endpoint-1")
        aggregate = await reader.list_software_inventory("org-1")
    for rows in (page.items, aggregate.items):
        assert [(item.name, item.version, item.vendor, item.install_type) for item in rows] == [
            ("Browser", "1.0", "Vendor", "MSIX")
        ] * 3
    assert all(item.update_status is None for item in aggregate.items)
    assert page.total_items == aggregate.total_items == 3
    assert page.next_offset is aggregate.next_offset is None


@pytest.mark.anyio
@pytest.mark.parametrize("limits", [(1, 1), (2, 2), (1, 2)])
async def test_overfull_endpoint_page_preserves_limit_and_continuation(
    limits: tuple[int, int],
) -> None:
    rows = [{"id": f"endpoint-{i}", "name": str(i)} for i in range(5)]

    def respond(request: httpx2.Request) -> httpx2.Response:
        offset = int(request.url.params["from"])
        limit = int(request.url.params["limit"])
        return httpx2.Response(
            200,
            json={
                "items": rows[offset:],
                "total_items": str(len(rows)),
                "next_page": f"/endpoints/managed/org-1?from={offset + limit}&limit={limit}"
                if offset + limit < len(rows)
                else "",
            },
        )

    ids: list[str] = []
    offset = 0
    async with make_endpoints_client(mock_api(respond)) as reader:
        for index in range(len(rows)):
            limit = limits[0 if index == 0 else 1]
            page = await reader.list_endpoints("org-1", offset=offset, limit=limit)
            assert 0 < len(page.items) <= limit
            assert page.total_items == len(rows)
            ids.extend(item.id for item in page.items)
            if page.next_offset is None:
                break
            assert page.next_offset > offset
            offset = page.next_offset
        else:
            pytest.fail("Pagination did not terminate")
    assert ids == [row["id"] for row in rows]


@pytest.mark.anyio
@pytest.mark.parametrize("read", ["members", "filtered-endpoints"])
@pytest.mark.parametrize("exists", [False, True], ids=["missing-group", "empty-group"])
async def test_empty_group_contents_require_a_resolved_group_identity(
    read: str,
    exists: bool,
) -> None:
    def respond(request: httpx2.Request) -> httpx2.Response:
        if request.url.path.endswith("/contents"):
            return httpx2.Response(200, json={"items": [], "total_items": "0", "next_page": ""})
        if request.url.path.endswith("/group-1"):
            if exists:
                return httpx2.Response(200, json={"id": "group-1", "name": "Empty group"})
            return httpx2.Response(400, json={"message": "The endpoint group was not found"})
        if request.url.path.endswith("/org-1"):
            return httpx2.Response(
                200,
                json={
                    "items": [{"id": "group-1", "name": "Empty group"}] if exists else [],
                    "total_items": "1" if exists else "0",
                    "next_page": "",
                },
            )
        raise AssertionError("Unexpected synthetic API route")

    async with make_endpoints_client(mock_api(respond)) as reader:

        async def read_page() -> None:
            if read == "members":
                page = await reader.list_group_members("org-1", "group-1")
            else:
                page = await reader.list_endpoints("org-1", group_id="group-1")
            assert page.items == []
            assert page.total_items == 0 and page.next_offset is None

        if exists:
            await read_page()
        else:
            with pytest.raises((Action1ObjectNotFound, InvalidAction1Request)):
                await read_page()


@pytest.mark.anyio
async def test_one_group_per_page_preserves_the_filtered_population() -> None:
    def respond(request: httpx2.Request) -> httpx2.Response:
        params = request.url.params
        assert params["filter"] == "Ring"
        offset, limit = int(params["from"]), int(params["limit"])
        groups = [{"id": str(i), "name": f"Ring {i}"} for i in range(2)]
        rows = [] if limit == 1 else groups[offset : offset + limit]
        return httpx2.Response(200, json={"items": rows, "total_items": "2", "next_page": ""})

    async with make_endpoints_client(mock_api(respond)) as reader:
        first = await reader.list_groups("org-1", query="Ring", limit=1)
        assert [row.id for row in first.items] == ["0"]
        assert first.next_offset is not None
        last = await reader.list_groups("org-1", query="Ring", limit=1, offset=first.next_offset)
    assert [row.id for row in last.items] == ["1"]
    assert last.next_offset is None and first.total_items == last.total_items == 2


@pytest.mark.anyio
async def test_group_page_cannot_end_before_its_reported_total() -> None:
    def respond(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(200, json={"items": [], "total_items": "1", "next_page": ""})

    async with make_endpoints_client(mock_api(respond)) as reader:
        with pytest.raises(InvalidUpstreamResponse):
            await reader.list_groups("org-1")


@pytest.mark.anyio
@pytest.mark.parametrize("read", ["members", "filtered-endpoints"])
async def test_group_discovery_cannot_hide_deletion_or_identity_mismatch(read: str) -> None:
    identity: str | None = "group-1"

    def respond(request: httpx2.Request) -> httpx2.Response:
        if request.url.path.endswith("/org-1"):
            return httpx2.Response(
                200, json={"items": [{"id": "group-1", "name": "Group"}], "total_items": "1"}
            )
        if request.url.path.endswith("/group-1"):
            return (
                httpx2.Response(400)
                if identity is None
                else httpx2.Response(200, json={"id": identity, "name": "Group"})
            )
        return httpx2.Response(200, json={"items": [], "total_items": "0", "next_page": ""})

    async with make_endpoints_client(mock_api(respond)) as reader:
        assert (await reader.list_groups("org-1")).items[0].id == "group-1"

        async def members() -> None:
            if read == "members":
                await reader.list_group_members("org-1", "group-1")
            else:
                await reader.list_endpoints("org-1", group_id="group-1")

        await members()
        identity = None
        with pytest.raises(InvalidAction1Request):
            await members()
        identity = "different-group"
        with pytest.raises(InvalidUpstreamResponse):
            await members()
