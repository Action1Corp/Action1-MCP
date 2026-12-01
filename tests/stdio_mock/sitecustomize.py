"""Replace subprocess HTTP access with deterministic, network-free Action1 responses."""

import atexit
import os
import socket
import sys
from contextvars import ContextVar
from pathlib import Path
from unittest.mock import patch

import httpx2

creating_socketpair = ContextVar("creating_socketpair", default=False)
original_socketpair = socket.socketpair


def internal_socketpair(
    family: int = socket.AF_INET, kind: int = socket.SOCK_STREAM, proto: int = 0
) -> tuple[socket.socket, socket.socket]:
    with creating_socketpair.set(True):
        return original_socketpair(family, kind, proto)


def deny_network(event: str, _arguments: tuple[object, ...]) -> None:
    if event == "socket.connect" and not creating_socketpair.get():
        raise AssertionError("The installed stdio smoke check must not access the network")


if sys.platform == "win32":
    patch.object(socket, "socketpair", internal_socketpair).start()
sys.addaudithook(deny_network)


async def mock_response(
    _transport: httpx2.AsyncHTTPTransport, request: httpx2.Request
) -> httpx2.Response:
    if request.method == "GET" and "Authorization" not in request.headers:
        if request.url.path == "/api/4.0/me":
            return httpx2.Response(404)
        if request.url.path == "/api/3.0/me":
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
    match (request.method, request.url.path):
        case ("POST", "/api/3.0/oauth2/token"):
            return httpx2.Response(
                200, json={"access_token": "synthetic-token", "expires_in": 3600}
            )
        case ("GET", "/api/3.0/me"):
            return httpx2.Response(200, json={"id": "synthetic-user"})
        case ("GET", "/api/3.0/organizations"):
            return httpx2.Response(
                200, json={"items": [{"id": "org-1", "name": "Synthetic organization"}]}
            )
        case _:
            raise AssertionError("Unexpected upstream request in installed stdio smoke check")


patch.object(httpx2.AsyncHTTPTransport, "handle_async_request", mock_response).start()


@atexit.register
def record_shutdown() -> None:
    Path(os.environ["ACTION1_STDIO_EVIDENCE"]).write_text(
        str(sys.modules["action1_mcp"].__file__),
        encoding="utf-8",
    )
