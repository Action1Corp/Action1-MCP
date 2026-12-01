"""Selectable anonymous API discovery responses for HTTP fixtures."""

import inspect
from collections.abc import Awaitable, Callable

import httpx2


def versioned_api(
    respond: Callable[[httpx2.Request], httpx2.Response | Awaitable[httpx2.Response]],
    *,
    version: str = "3.0",
) -> httpx2.MockTransport:
    async def handle(request: httpx2.Request) -> httpx2.Response:
        if request.method == "GET" and "Authorization" not in request.headers:
            if request.url.path == "/api/4.0/me" and version == "3.0":
                return httpx2.Response(404)
            if request.url.path == f"/api/{version}/me":
                return httpx2.Response(
                    401,
                    json={
                        "id": "0",
                        "type": "Error",
                        "status": 401,
                        "developer_message": "Unauthorized",
                        "user_message": "Unauthorized",
                    },
                )
        result = respond(request)
        return await result if inspect.isawaitable(result) else result

    return httpx2.MockTransport(handle)
