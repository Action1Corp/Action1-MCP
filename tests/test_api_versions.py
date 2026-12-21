"""Version discovery uses the same bounded transport as authenticated reads."""

import anyio
import httpx2
import pytest

from action1_mcp.action1_api.transport import Action1Transport
from action1_mcp.exceptions import (
    Action1ObjectNotFound,
    Action1RequestRejected,
    AuthenticationFailed,
    InvalidUpstreamResponse,
    PermissionDenied,
    RateLimited,
    UpstreamUnavailable,
)
from tests.support.action1_client import make_settings


def token() -> httpx2.Response:
    return httpx2.Response(200, json={"access_token": "token", "expires_in": 3600})


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("payload", "version"),
    [
        ({"etp_enabled": "yes"}, "4.0"),
        ({"etp_enabled": "no"}, "3.0"),
        ({"type": "Enterprise", "id": "org"}, "3.0"),
        ({"type": "Enterprise", "id": "org", "etp_enabled": None}, "3.0"),
        (None, "3.0"),
    ],
)
async def test_concurrent_reads_share_enterprise_selection_and_token(
    payload: dict[str, str | None] | None,
    version: str,
) -> None:
    probes = tokens = 0

    async def respond(request: httpx2.Request) -> httpx2.Response:
        nonlocal probes, tokens
        assert request.url.host == "app.eu.action1.com"
        if request.method == "POST":
            tokens += 1
            assert request.url.path == "/api/3.0/oauth2/token"
            return token()
        assert request.method == "GET"
        assert request.headers["Authorization"] == "Bearer token"
        if request.url.path == "/api/4.0/enterprise":
            probes += 1
            assert not request.content and not request.url.query
            await anyio.sleep(0)
            if payload is None:
                return httpx2.Response(404)
            return httpx2.Response(200, json=payload)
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
    assert probes == tokens == 1


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("status", "error"),
    [
        (403, PermissionDenied),
        (429, RateLimited),
        (503, UpstreamUnavailable),
        (302, Action1RequestRejected),
        (200, InvalidUpstreamResponse),
        (401, AuthenticationFailed),
    ],
)
async def test_failed_enterprise_request_never_selects_a_version(
    status: int, error: type[Exception]
) -> None:
    calls = 0

    def respond(request: httpx2.Request) -> httpx2.Response:
        nonlocal calls
        if request.method == "POST":
            return token()
        calls += 1
        assert request.url.path == "/api/4.0/enterprise"
        return httpx2.Response(status, headers={"Retry-After": "120"}, json={"status": status})

    settings = make_settings().model_copy(update={"get_max_attempts": 1})
    async with httpx2.AsyncClient(transport=httpx2.MockTransport(respond)) as http:
        with pytest.raises(error) as caught:
            await Action1Transport(settings, http).get_json_object("/me")
        if isinstance(caught.value, RateLimited):
            assert caught.value.retry_after_seconds == 120
    assert calls == (2 if status == 401 else 1)


@pytest.mark.anyio
async def test_unknown_etp_value_fails_and_discovery_can_recover() -> None:
    flag = "unknown"

    def respond(request: httpx2.Request) -> httpx2.Response:
        if request.method == "POST":
            return token()
        if request.url.path == "/api/4.0/enterprise":
            return httpx2.Response(
                200, json={"type": "Enterprise", "id": "org", "etp_enabled": flag}
            )
        assert request.url.path == "/api/4.0/me"
        return httpx2.Response(200, json={"id": "user"})

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(respond)) as http:
        api = Action1Transport(make_settings(), http)
        with pytest.raises(InvalidUpstreamResponse):
            await api.get_json_object("/me")
        flag = "yes"
        assert await api.get_json_object("/me") == {"id": "user"}


@pytest.mark.anyio
async def test_missing_token_endpoint_cannot_select_legacy_api() -> None:
    def respond(request: httpx2.Request) -> httpx2.Response:
        assert request.method == "POST"
        return httpx2.Response(404)

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(respond)) as http:
        api = Action1Transport(make_settings(), http)
        with pytest.raises(Action1ObjectNotFound):
            await api.get_json_object("/me")


@pytest.mark.anyio
async def test_discovery_retry_and_deadline_do_not_select_legacy_api() -> None:
    calls = 0
    slow = False

    async def respond(request: httpx2.Request) -> httpx2.Response:
        nonlocal calls
        if request.method == "POST":
            return token()
        calls += 1
        assert request.url.path == "/api/4.0/enterprise"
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
