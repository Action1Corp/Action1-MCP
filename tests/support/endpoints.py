"""Shared synthetic application test support."""

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

import httpx2

from action1_mcp.action1_api.transport import Action1Transport
from action1_mcp.adapters.endpoints import EndpointAdapter
from tests.support.action1_client import make_settings


@asynccontextmanager
async def make_endpoints_client(
    transport: httpx2.AsyncBaseTransport,
) -> AsyncGenerator[EndpointAdapter]:
    """Build the endpoint reader with an isolated Action1 transport."""
    settings = make_settings()
    async with httpx2.AsyncClient(
        base_url=str(settings.url),
        transport=transport,
    ) as http_client:
        yield EndpointAdapter(Action1Transport(settings, http_client))
