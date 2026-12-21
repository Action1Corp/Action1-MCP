"""Selectable enterprise API discovery responses for HTTP fixtures."""

import inspect
from collections.abc import Awaitable, Callable

import httpx2


def versioned_api(
    respond: Callable[[httpx2.Request], httpx2.Response | Awaitable[httpx2.Response]],
    *,
    version: str = "3.0",
) -> httpx2.MockTransport:
    async def handle(request: httpx2.Request) -> httpx2.Response:
        if request.method == "GET" and request.url.path == "/api/4.0/enterprise":
            return httpx2.Response(200, json={"etp_enabled": "yes" if version == "4.0" else "no"})
        result = respond(request)
        return await result if inspect.isawaitable(result) else result

    return httpx2.MockTransport(handle)
