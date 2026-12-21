import ssl

import anyio
import httpx2
import pytest
from pydantic import HttpUrl, SecretStr

from action1_mcp.action1_api.rate_limit import Action1RateLimiter
from action1_mcp.action1_api.transport import Action1Transport
from action1_mcp.config import Settings
from action1_mcp.exceptions import (
    Action1RequestRejected,
    AuthenticationFailed,
    InvalidRequestPath,
    UpstreamUnavailable,
)
from action1_mcp.failure_disposition import failure_disposition
from tests.support.action1_client import (
    make_action1_client,
    make_settings,
)
from tests.support.api_version import versioned_api


class CountingRequestGate(Action1RateLimiter):
    """Count authentication and API admissions without waiting."""

    def __init__(self) -> None:
        super().__init__()
        self.count = 0

    async def acquire(self) -> None:
        self.count += 1


@pytest.mark.anyio
async def test_custom_server_origin_routes_authentication_and_api_reads(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    requests: list[str] = []

    def respond(request: httpx2.Request) -> httpx2.Response:
        requests.append(str(request.url))
        if request.url.path.endswith("/oauth2/token"):
            return httpx2.Response(
                200, json={"access_token": "synthetic-token", "expires_in": 3600}
            )
        assert request.headers["Authorization"] == "Bearer synthetic-token"
        return httpx2.Response(200, json={"id": "synthetic-user"})

    client_type = httpx2.AsyncClient
    created: list[httpx2.AsyncClient] = []

    def mock_client(
        *, base_url: str, timeout: httpx2.Timeout, follow_redirects: bool, verify: ssl.SSLContext
    ) -> httpx2.AsyncClient:
        owned = client_type(
            base_url=base_url,
            timeout=timeout,
            follow_redirects=follow_redirects,
            verify=verify,
            transport=versioned_api(respond),
        )
        created.append(owned)
        return owned

    monkeypatch.setattr("action1_mcp.action1_api.transport.httpx2.AsyncClient", mock_client)
    settings = Settings(
        url=HttpUrl("https://action1.example.test:8443"),
        client_id="synthetic-client",
        client_secret=SecretStr("synthetic-secret"),
    )
    client = Action1Transport(settings)
    try:
        assert await client.get_json_object("/me") == {"id": "synthetic-user"}
    finally:
        await client.close()
    assert len(created) == 1 and created[0].is_closed
    assert requests == [
        "https://action1.example.test:8443/api/3.0/oauth2/token",
        "https://action1.example.test:8443/api/3.0/me",
    ]


@pytest.mark.anyio
async def test_client_uses_configured_url_and_does_not_follow_redirects() -> None:
    requested_paths: list[str] = []

    def handle_request(request: httpx2.Request) -> httpx2.Response:
        requested_paths.append(str(request.url))
        if request.url.path.endswith("/oauth2/token"):
            return httpx2.Response(200, json={"access_token": "token", "expires_in": 3600})
        return httpx2.Response(302, headers={"Location": "https://example.invalid/escaped"})

    async with make_action1_client(versioned_api(handle_request)) as client:
        with pytest.raises(Action1RequestRejected):
            await client.get_json_object("/endpoints")

    assert requested_paths[-1] == "https://app.eu.action1.com/api/3.0/endpoints"
    assert len(requested_paths) == 2


@pytest.mark.anyio
async def test_close_preserves_the_caller_owned_http_client() -> None:
    settings = make_settings()
    injected_client = httpx2.AsyncClient(base_url=str(settings.url))
    client_with_injected_transport = Action1Transport(settings, injected_client)

    await client_with_injected_transport.close()

    assert not injected_client.is_closed
    await injected_client.aclose()


@pytest.mark.anyio
async def test_get_json_object_maps_exhausted_connection_failures() -> None:
    get_attempts = 0

    def handle_request(request: httpx2.Request) -> httpx2.Response:
        nonlocal get_attempts
        if request.url.path.endswith("/oauth2/token"):
            return httpx2.Response(200, json={"access_token": "token", "expires_in": 3600})
        get_attempts += 1
        raise httpx2.ConnectError("safe test failure", request=request)

    settings = Settings(
        url=HttpUrl("https://app.eu.action1.com"),
        client_id="client@example.com",
        client_secret=SecretStr("secret"),
        get_max_attempts=1,
        retry_base_delay_seconds=0.001,
        retry_max_delay_seconds=0.001,
        retry_jitter_seconds=0,
    )
    async with httpx2.AsyncClient(
        base_url=str(settings.url),
        transport=versioned_api(handle_request),
    ) as http_client:
        client = Action1Transport(settings, http_client)
        with pytest.raises(UpstreamUnavailable, match="connection failed"):
            await client.get_json_object("/status")

    assert get_attempts == 1


@pytest.mark.anyio
async def test_get_json_object_enforces_total_deadline() -> None:
    async def handle_request(request: httpx2.Request) -> httpx2.Response:
        if request.url.path.endswith("/oauth2/token"):
            return httpx2.Response(200, json={"access_token": "token", "expires_in": 3600})
        await anyio.sleep(0.05)
        return httpx2.Response(200, json={})

    settings = Settings(
        url=HttpUrl("https://app.eu.action1.com"),
        client_id="client@example.com",
        client_secret=SecretStr("secret"),
        request_timeout_seconds=0.01,
        connect_timeout_seconds=0.005,
        read_timeout_seconds=0.005,
        write_timeout_seconds=0.005,
        pool_timeout_seconds=0.005,
    )
    async with httpx2.AsyncClient(
        base_url=str(settings.url),
        transport=versioned_api(handle_request),
    ) as http_client:
        client = Action1Transport(settings, http_client)
        with pytest.raises(UpstreamUnavailable, match="total deadline"):
            await client.get_json_object("/slow")


@pytest.mark.parametrize(
    "path",
    [
        "https://example.invalid/api/3.0/me",
        "//example.invalid/me",
        "/../me",
        "/me?secret=value",
    ],
)
@pytest.mark.anyio
async def test_get_json_object_rejects_unsafe_paths_before_network(path: str) -> None:
    requests = 0

    def handle_request(_request: httpx2.Request) -> httpx2.Response:
        nonlocal requests
        requests += 1
        return httpx2.Response(500)

    async with make_action1_client(versioned_api(handle_request)) as client:
        with pytest.raises(
            InvalidRequestPath, match="relative API path|configured API prefix"
        ) as caught:
            await client.get_json_object(path)
        disposition = failure_disposition(caught.value)
        assert disposition is not None and disposition.category == "caller_input"

    assert requests == 0


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("statuses", "budget", "expected_error", "expected_gets", "expected_tokens"),
    [
        ((503, 503, 401, 200), 3, None, 4, 2),
        ((503, 503, 401, 401), 3, AuthenticationFailed, 4, 2),
        ((503, 503, 401, 503, 200), 3, UpstreamUnavailable, 4, 2),
    ],
)
async def test_authorization_replay_has_one_separate_bounded_slot(
    statuses: tuple[int, ...],
    budget: int,
    expected_error: type[Exception] | None,
    expected_gets: int,
    expected_tokens: int,
) -> None:
    get_calls = 0
    token_calls = 0

    def handle(request: httpx2.Request) -> httpx2.Response:
        nonlocal get_calls, token_calls
        if request.url.path.endswith("/oauth2/token"):
            token_calls += 1
            return httpx2.Response(
                200, json={"access_token": f"token-{token_calls}", "expires_in": 3600}
            )
        assert request.headers["Authorization"] == f"Bearer token-{token_calls}"
        status = statuses[get_calls]
        get_calls += 1
        return httpx2.Response(status, json={"status": "connected"})

    settings = make_settings().model_copy(
        update={
            "get_max_attempts": budget,
            "retry_base_delay_seconds": 0.001,
            "retry_max_delay_seconds": 0.001,
            "retry_jitter_seconds": 0,
        }
    )
    gate = CountingRequestGate()
    async with httpx2.AsyncClient(
        base_url=str(settings.url), transport=versioned_api(handle)
    ) as http_client:
        api = Action1Transport(settings, http_client, request_gate=gate)
        if expected_error is None:
            assert await api.get_json_object("/me") == {"status": "connected"}
        else:
            with pytest.raises(expected_error):
                await api.get_json_object("/me")
    assert get_calls == expected_gets
    assert token_calls == expected_tokens
    assert gate.count == get_calls + token_calls + 1
