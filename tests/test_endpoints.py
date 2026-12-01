import httpx2
import pytest

from action1_mcp.exceptions import (
    Action1ObjectAmbiguous,
    Action1ObjectNotFound,
    InvalidAction1Request,
    InvalidUpstreamResponse,
)
from tests.support.endpoints import make_endpoints_client
from tests.support.http import mock_api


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
