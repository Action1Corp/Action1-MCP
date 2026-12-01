import anyio
import httpx2
import pytest
from pydantic import SecretStr

from action1_mcp.action1_api.authentication import Action1AccessTokenProvider
from action1_mcp.exceptions import InvalidUpstreamResponse, UpstreamUnavailable


@pytest.mark.anyio
async def test_rejecting_an_old_token_does_not_clear_a_newer_token() -> None:
    issued_tokens: list[str] = []

    def handle_request(request: httpx2.Request) -> httpx2.Response:
        token = f"token-{len(issued_tokens) + 1}"
        issued_tokens.append(token)
        return httpx2.Response(200, json={"access_token": token, "expires_in": 3600})

    async with httpx2.AsyncClient(
        base_url="https://app.eu.action1.com/api/3.0",
        transport=httpx2.MockTransport(handle_request),
    ) as http_client:
        provider = Action1AccessTokenProvider(
            http_client,
            "client@example.com",
            SecretStr("secret"),
        )
        old_token = await provider.get_access_token()
        await provider.invalidate_access_token(old_token)
        new_token = await provider.get_access_token()

        await provider.invalidate_access_token(old_token)
        token_after_delayed_rejection = await provider.get_access_token()

    assert new_token == "token-2"
    assert token_after_delayed_rejection == new_token
    assert issued_tokens == ["token-1", "token-2"]


@pytest.mark.anyio
async def test_concurrent_token_requests_share_one_authentication() -> None:
    token_requests = 0

    def handle_request(_request: httpx2.Request) -> httpx2.Response:
        nonlocal token_requests
        token_requests += 1
        return httpx2.Response(200, json={"access_token": "token", "expires_in": 3600})

    async with httpx2.AsyncClient(
        base_url="https://app.eu.action1.com/api/3.0",
        transport=httpx2.MockTransport(handle_request),
    ) as http_client:
        provider = Action1AccessTokenProvider(
            http_client,
            "client@example.com",
            SecretStr("secret"),
        )
        results: list[str] = []

        async def collect_token() -> None:
            results.append(await provider.get_access_token())

        async with anyio.create_task_group() as task_group:
            task_group.start_soon(collect_token)
            task_group.start_soon(collect_token)

        assert await provider.get_access_token() == "token"

    assert results == ["token", "token"]
    assert token_requests == 1


@pytest.mark.anyio
async def test_token_request_rejects_malformed_payload() -> None:
    async with httpx2.AsyncClient(
        base_url="https://app.eu.action1.com/api/3.0",
        transport=httpx2.MockTransport(
            lambda _request: httpx2.Response(200, json={"access_token": "", "expires_in": 0})
        ),
    ) as http_client:
        provider = Action1AccessTokenProvider(
            http_client,
            "client@example.com",
            SecretStr("secret"),
        )

        with pytest.raises(InvalidUpstreamResponse, match="documented contract"):
            await provider.get_access_token()


@pytest.mark.anyio
async def test_token_transport_failure_is_sanitized() -> None:
    def fail_transport(request: httpx2.Request) -> httpx2.Response:
        raise httpx2.ConnectError("sensitive transport detail", request=request)

    async with httpx2.AsyncClient(
        base_url="https://app.eu.action1.com/api/3.0",
        transport=httpx2.MockTransport(fail_transport),
    ) as http_client:
        provider = Action1AccessTokenProvider(
            http_client,
            "client@example.com",
            SecretStr("secret"),
        )

        with pytest.raises(UpstreamUnavailable) as exception_info:
            await provider.get_access_token()

    assert "sensitive" not in str(exception_info.value)
    assert exception_info.value.__cause__ is None
