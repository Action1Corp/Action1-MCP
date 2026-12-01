"""Version discovery uses the same bounded transport as authenticated reads."""

import anyio
import httpx2
import pytest

from action1_mcp.action1_api.transport import Action1Transport
from action1_mcp.exceptions import (
    Action1RequestRejected,
    AuthenticationFailed,
    InvalidUpstreamResponse,
    PermissionDenied,
    RateLimited,
    UpstreamUnavailable,
)
from tests.support.action1_client import make_settings


def unauthorized() -> httpx2.Response:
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


@pytest.mark.anyio
@pytest.mark.parametrize("version", ["3.0", "4.0"])
async def test_concurrent_reads_discover_once_and_authenticate_selected_version(
    version: str,
) -> None:
    probes: list[str] = []
    tokens: list[str] = []

    async def respond(request: httpx2.Request) -> httpx2.Response:
        assert request.url.host == "app.eu.action1.com"
        if request.method == "POST":
            tokens.append(request.url.path)
            assert request.url.path == f"/api/{version}/oauth2/token"
            return httpx2.Response(200, json={"access_token": "token", "expires_in": 3600})
        if "Authorization" not in request.headers:
            probes.append(request.url.path)
            assert not request.content and not request.url.query
            await anyio.sleep(0)
            return (
                unauthorized() if request.url.path == f"/api/{version}/me" else httpx2.Response(404)
            )
        assert request.url.path == f"/api/{version}/me"
        return httpx2.Response(200, json={"id": "user"})

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(respond)) as http:
        api = Action1Transport(make_settings(), http)

        async def read() -> None:
            assert await api.get_json_object("/me") == {"id": "user"}

        async with anyio.create_task_group() as group:
            for _ in range(3):
                group.start_soon(read)
        assert api.api_base_url.endswith(f"/api/{version}")
    assert probes == (["/api/4.0/me"] if version == "4.0" else ["/api/4.0/me", "/api/3.0/me"])
    assert len(tokens) == 1


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("status", "error"),
    [
        (403, PermissionDenied),
        (429, RateLimited),
        (503, UpstreamUnavailable),
        (302, Action1RequestRejected),
        (200, InvalidUpstreamResponse),
        (401, InvalidUpstreamResponse),
    ],
)
async def test_ambiguous_or_failed_probe_never_sends_credentials_or_falls_back(
    status: int, error: type[Exception]
) -> None:
    calls = 0

    def respond(request: httpx2.Request) -> httpx2.Response:
        nonlocal calls
        calls += 1
        assert request.method == "GET" and request.url.path == "/api/4.0/me"
        assert "Authorization" not in request.headers and not request.content
        return httpx2.Response(status, headers={"Retry-After": "120"}, json={"status": status})

    settings = make_settings().model_copy(update={"get_max_attempts": 1})
    async with httpx2.AsyncClient(transport=httpx2.MockTransport(respond)) as http:
        with pytest.raises(error) as caught:
            await Action1Transport(settings, http).get_json_object("/me")
        if isinstance(caught.value, RateLimited):
            assert caught.value.retry_after_seconds == 120
    assert calls == 1


@pytest.mark.anyio
async def test_missing_v4_requires_identifiable_v3_and_discovery_can_recover() -> None:
    healthy = False
    paths: list[str] = []

    def respond(request: httpx2.Request) -> httpx2.Response:
        paths.append(request.url.path)
        if request.url.path == "/api/4.0/me":
            return httpx2.Response(404)
        if request.method == "POST":
            return httpx2.Response(200, json={"access_token": "token", "expires_in": 3600})
        if "Authorization" in request.headers:
            return httpx2.Response(200, json={"id": "user"})
        return unauthorized() if healthy else httpx2.Response(404)

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(respond)) as http:
        api = Action1Transport(make_settings(), http)
        with pytest.raises(InvalidUpstreamResponse):
            await api.get_json_object("/me")
        assert paths == ["/api/4.0/me", "/api/3.0/me"]
        healthy = True
        assert await api.get_json_object("/me") == {"id": "user"}


@pytest.mark.anyio
async def test_rejected_credentials_do_not_downgrade_a_detected_api() -> None:
    def respond(request: httpx2.Request) -> httpx2.Response:
        assert request.url.path.startswith("/api/4.0/")
        return unauthorized()

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(respond)) as http:
        api = Action1Transport(make_settings(), http)
        with pytest.raises(AuthenticationFailed):
            await api.get_json_object("/me")


@pytest.mark.anyio
async def test_discovery_retry_and_deadline_do_not_select_legacy_api() -> None:
    calls = 0
    slow = False

    async def respond(request: httpx2.Request) -> httpx2.Response:
        nonlocal calls
        calls += 1
        assert request.url.path == "/api/4.0/me"
        if slow:
            await anyio.sleep(1)
        if calls < 3:
            return httpx2.Response(503)
        raise httpx2.ConnectError("private upstream diagnostic")

    settings = make_settings().model_copy(
        update={
            "request_timeout_seconds": 0.05,
            "retry_base_delay_seconds": 0.001,
            "retry_max_delay_seconds": 0.001,
            "retry_jitter_seconds": 0,
        }
    )
    async with httpx2.AsyncClient(transport=httpx2.MockTransport(respond)) as http:
        api = Action1Transport(settings, http)
        with pytest.raises(UpstreamUnavailable, match="connection failed"):
            await api.get_json_object("/me")
        assert calls == 3
        slow = True
        with pytest.raises(UpstreamUnavailable, match="total deadline"):
            await api.get_json_object("/me")
        assert calls == 4
