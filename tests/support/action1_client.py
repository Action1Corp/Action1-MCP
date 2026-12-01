"""Shared synthetic application test support."""

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

import httpx2
from pydantic import HttpUrl, SecretStr

from action1_mcp.action1_api.transport import Action1Transport
from action1_mcp.config import Settings


def make_settings() -> Settings:
    """Return valid settings for isolated HTTP client tests."""
    return Settings(
        url=HttpUrl("https://app.eu.action1.com"),
        client_id="client@example.com",
        client_secret=SecretStr("secret"),
    )


@asynccontextmanager
async def make_action1_client(
    transport: httpx2.AsyncBaseTransport,
) -> AsyncGenerator[Action1Transport]:
    """Build an Action1 client backed by a caller-controlled mock transport."""
    async with httpx2.AsyncClient(
        base_url=str(make_settings().url),
        transport=transport,
    ) as http_client:
        yield Action1Transport(make_settings(), http_client)
