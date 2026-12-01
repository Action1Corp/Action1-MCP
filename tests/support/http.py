"""Synthetic OAuth setup for adapter behavior tests."""

from collections.abc import AsyncGenerator, Callable
from contextlib import asynccontextmanager
from unittest.mock import patch

import httpx2
import pytest
from mcp import Client
from pydantic import JsonValue

from action1_mcp.action1_api.transport import Action1Transport
from action1_mcp.config import Settings
from action1_mcp.server import create_server
from tests.support.action1_client import make_settings
from tests.support.api_version import versioned_api


def mock_api(
    respond: Callable[[httpx2.Request], httpx2.Response], *, version: str = "3.0"
) -> httpx2.MockTransport:
    def handle(request: httpx2.Request) -> httpx2.Response:
        if request.url.path.endswith("/oauth2/token"):
            return httpx2.Response(200, json={"access_token": "token", "expires_in": 3_600})
        return respond(request)

    return versioned_api(handle, version=version)


@asynccontextmanager
async def mock_mcp(
    route: str,
    payload: dict[str, JsonValue],
    *,
    query: dict[str, str] | None = None,
    version: str = "3.0",
    related: dict[str, dict[str, JsonValue]] | None = None,
) -> AsyncGenerator[Client]:
    configuration = make_settings().model_copy(update={"allowed_org_ids": ("org-1",)})
    reads = 0

    def respond(request: httpx2.Request) -> httpx2.Response:
        nonlocal reads
        readiness = readiness_response(request)
        if readiness is not None:
            return readiness
        if related is not None and request.url.path in related:
            return httpx2.Response(200, json=related[request.url.path])
        reads += 1
        assert request.method == "GET"
        assert request.url.path == f"/api/{version}" + route
        if query is not None:
            assert dict(request.url.params) == query
        return httpx2.Response(200, json=payload)

    async with httpx2.AsyncClient(
        base_url=str(configuration.url), transport=mock_api(respond, version=version)
    ) as http:
        with patch(
            "action1_mcp.server.Action1Transport",
            return_value=Action1Transport(configuration, http),
        ):
            async with Client(create_server(configuration)) as client:
                yield client
    assert reads == 1


def readiness_response(request: httpx2.Request) -> httpx2.Response | None:
    if request.url.path.endswith("/me"):
        return httpx2.Response(200, json={"id": "synthetic-user"})
    if request.url.path.endswith("/organizations"):
        return httpx2.Response(200, json={"items": [{"id": "org-1", "name": "Example"}]})
    return None


def use_api(monkeypatch: pytest.MonkeyPatch, api: Action1Transport) -> None:
    def configured_api(_settings: Settings) -> Action1Transport:
        return api

    monkeypatch.setattr("action1_mcp.server.Action1Transport", configured_api)
