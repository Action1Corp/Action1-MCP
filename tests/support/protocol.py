"""Shared synthetic application test support."""

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from dataclasses import dataclass

import anyio
from mcp.client._memory import InMemoryTransport
from mcp.server import MCPServer
from mcp.shared._stream_protocols import ReadStream, WriteStream
from mcp.shared.message import SessionMessage
from mcp.types import (
    JSONRPCError,
    JSONRPCRequest,
    JSONRPCResponse,
)
from pydantic import JsonValue


@dataclass
class Wire:
    receive: ReadStream[SessionMessage | Exception]
    send: WriteStream[SessionMessage]
    request_id: int = 0

    async def request(
        self, method: str, params: dict[str, JsonValue]
    ) -> JSONRPCResponse | JSONRPCError:
        self.request_id += 1
        await self.send.send(
            SessionMessage(
                JSONRPCRequest(id=self.request_id, method=method, params=params, jsonrpc="2.0")
            )
        )
        response = await self.receive.receive()
        assert isinstance(response, SessionMessage)
        result = response.message
        assert isinstance(result, (JSONRPCResponse, JSONRPCError))
        assert result.id == self.request_id
        return result

    async def initialize(self, version: str) -> JSONRPCResponse | JSONRPCError:
        return await self.request(
            "initialize",
            {
                "protocolVersion": version,
                "capabilities": {},
                "clientInfo": {"name": "protocol-test", "version": "1"},
            },
        )


@asynccontextmanager
async def wire(server: MCPServer[object]) -> AsyncGenerator[Wire]:
    with anyio.fail_after(5):
        async with InMemoryTransport(server) as client:
            yield Wire(*client)
