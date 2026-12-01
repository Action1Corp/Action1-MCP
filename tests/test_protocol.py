"""Protocol acceptance and upstream isolation over SDK-owned transport."""

import httpx2
import pytest
from mcp.shared.message import SessionMessage
from mcp.types import (
    CallToolResult,
    DiscoverResult,
    InitializeResult,
    JSONRPCError,
    JSONRPCNotification,
    JSONRPCResponse,
    ListToolsResult,
)
from pydantic import JsonValue

from action1_mcp.server import create_server
from tests.support.protocol import (
    wire,
)
from tests.support.public_contracts import settings
from tests.support.server import (
    EXPECTED_TOOL_NAMES,
    DelayedContextReader,
    EndpointFixture,
    create_test_server,
)


@pytest.mark.anyio
@pytest.mark.parametrize("version", ["2025-06-18", "2026-07-28"])
async def test_supported_protocols_discover_while_readiness_is_pending(version: str) -> None:
    context = DelayedContextReader()
    server = create_test_server(settings(), EndpointFixture(), context)
    async with wire(server) as client:
        if version != "2026-07-28":
            response = await client.initialize(version)
            assert isinstance(response, JSONRPCResponse)
            assert InitializeResult.model_validate(response.result).protocol_version == version
            await client.send.send(
                SessionMessage(
                    JSONRPCNotification(method="notifications/initialized", jsonrpc="2.0")
                )
            )
            meta: dict[str, JsonValue] = {}
        else:
            meta = {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": version,
                    "io.modelcontextprotocol/clientInfo": {"name": "protocol-test", "version": "1"},
                    "io.modelcontextprotocol/clientCapabilities": {},
                }
            }
            discovery = await client.request("server/discover", meta)
            assert isinstance(discovery, JSONRPCResponse)
            assert DiscoverResult.model_validate(discovery.result).supported_versions == [version]
        await context.started.wait()
        response = await client.request("tools/list", meta)
        assert isinstance(response, JSONRPCResponse)
        assert (
            tuple(tool.name for tool in ListToolsResult.model_validate(response.result).tools)
            == EXPECTED_TOOL_NAMES
        )
        result = await client.request(
            "tools/call", {**meta, "name": "action1_get_connection_info", "arguments": {}}
        )
        assert isinstance(result, JSONRPCResponse)
        assert not CallToolResult.model_validate(result.result).is_error
    assert context.calls == 1
    assert context.cancelled.is_set()


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("version", "envelope"), [("unknown-secret", False), ("2025-06-18", True), ("2026-07-28", True)]
)
async def test_rejected_protocol_requests_cannot_discover_or_access_action1(
    version: str, envelope: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    requests: list[httpx2.Request] = []

    async def forbid_http(
        _transport: httpx2.AsyncHTTPTransport, request: httpx2.Request
    ) -> httpx2.Response:
        requests.append(request)
        raise AssertionError("Unsupported clients must not access Action1")

    monkeypatch.setattr(httpx2.AsyncHTTPTransport, "handle_async_request", forbid_http)
    async with wire(create_server(settings())) as client:
        if envelope:
            meta: dict[str, JsonValue] = {
                "io.modelcontextprotocol/protocolVersion": version,
                "io.modelcontextprotocol/clientInfo": {"name": "protocol-test", "version": "1"},
            }
            if version != "2026-07-28":
                meta["io.modelcontextprotocol/clientCapabilities"] = {}
            response = await client.request("server/discover", {"_meta": meta})
        else:
            response = await client.initialize(version)
        assert isinstance(response, JSONRPCError)
        assert response.error.code == (-32602 if envelope and version == "2026-07-28" else -32022)
        assert "unknown-secret" not in response.model_dump_json()
        if not envelope:
            assert response.error.data == {"supported": ["2025-06-18", "2025-11-25", "2026-07-28"]}
        assert isinstance(await client.request("tools/list", {}), JSONRPCError)
    assert requests == []
